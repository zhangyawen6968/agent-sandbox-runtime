"""Benchmark & security verification suite (Modules 1-3) for Agent Sandbox Runtime.

Outputs resume-ready Markdown tables for:
- Module 1: Cold Start vs Stateless Warm Pool vs Stateful Session performance (avg, P95, speedup)
- Module 2: 6 real red-team security attacks verified against Docker container hardening
- Module 3: AST static security scanner accuracy & zero false-positive verification
"""

from __future__ import annotations

import asyncio
import math
import statistics
import time
from typing import Any

import docker

from agent.graph import scan_code_ast
from sandbox.pool import SandboxConfig, WarmSandboxPool

BENCH_CODE = "print(sum(i * i for i in range(1000)))"
BENCH_RUNS = 10


def _p95(values: list[float]) -> float:
    ordered = sorted(values)
    idx = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[idx]


def _cold_start_once(client: docker.DockerClient, cfg: SandboxConfig, code: str) -> float:
    """Baseline: create -> run -> force-remove a hardened container from scratch."""
    start = time.perf_counter()
    container = client.containers.run(
        cfg.image,
        command="sleep infinity",
        detach=True,
        user="65534:65534",
        network_mode="none",
        read_only=True,
        tmpfs={cfg.workdir: "size=64m,mode=1777"},
        mem_limit=cfg.mem_limit,
        memswap_limit=cfg.mem_limit,
        nano_cpus=cfg.nano_cpus,
        pids_limit=cfg.pids_limit,
        cap_drop=["ALL"],
        environment={"PYTHONUNBUFFERED": "1"},
    )
    try:
        container.exec_run(["python", "-c", code], workdir=cfg.workdir, tty=False, demux=True)
    finally:
        container.remove(force=True)
    return round((time.perf_counter() - start) * 1000, 2)


async def run_module1_performance(pool: WarmSandboxPool) -> dict[str, Any]:
    """Module 1: Three-way latency benchmark (Cold Start vs Stateless Warm Pool vs Stateful Session)."""
    print("\n" + "=" * 70)
    print("Module 1: Performance Benchmark (10 runs each)")
    print("=" * 70)

    # Group A: Cold Start
    cold_latencies: list[float] = []
    for _ in range(BENCH_RUNS):
        ms = await asyncio.to_thread(_cold_start_once, pool.client, pool.config, BENCH_CODE)
        cold_latencies.append(ms)

    # Group B: Stateless Warm Pool (wait briefly between runs to simulate LLM thinking gap)
    stateless_latencies: list[float] = []
    for _ in range(BENCH_RUNS):
        res = await pool.execute(BENCH_CODE, session_id=None)
        assert res.exit_code == 0, f"Stateless run failed: {res.stderr}"
        stateless_latencies.append(res.latency_ms)
        await asyncio.sleep(0.35)

    # Group C: Stateful Session Reuse + cross-step file persistence check
    stateful_sid = "bench-stateful-session"
    write_res = await pool.execute(
        "open('/workspace/state.txt', 'w').write('persisted_ok'); print('wrote')",
        session_id=stateful_sid,
    )
    read_res = await pool.execute(
        "print(open('/workspace/state.txt').read())",
        session_id=stateful_sid,
    )
    state_persisted = (write_res.exit_code == 0) and (read_res.stdout.strip() == "persisted_ok")

    stateful_latencies: list[float] = []
    for _ in range(BENCH_RUNS):
        res = await pool.execute(BENCH_CODE, session_id=stateful_sid)
        assert res.exit_code == 0, f"Stateful run failed: {res.stderr}"
        stateful_latencies.append(res.latency_ms)
    await pool.release_session(stateful_sid)

    cold_avg = round(statistics.mean(cold_latencies), 2)
    stateless_avg = round(statistics.mean(stateless_latencies), 2)
    stateful_avg = round(statistics.mean(stateful_latencies), 2)

    summary = {
        "cold": {"avg": cold_avg, "p95": round(_p95(cold_latencies), 2)},
        "stateless": {
            "avg": stateless_avg,
            "p95": round(_p95(stateless_latencies), 2),
            "speedup": round(cold_avg / max(stateless_avg, 0.1), 2),
        },
        "stateful": {
            "avg": stateful_avg,
            "p95": round(_p95(stateful_latencies), 2),
            "speedup": round(cold_avg / max(stateful_avg, 0.1), 2),
            "file_persisted": state_persisted,
        },
    }

    print("| 模式 | 平均延迟 (ms) | P95 延迟 (ms) | 相对冷启动提速 |")
    print("| :--- | :---: | :---: | :---: |")
    print(f"| 对照组 A: 纯冷启动 (Cold Start) | {summary['cold']['avg']} | {summary['cold']['p95']} | 1.00x |")
    print(
        f"| 实验组 B: 无状态预热池 (Stateless Warm) | {summary['stateless']['avg']} | "
        f"{summary['stateless']['p95']} | {summary['stateless']['speedup']}x |"
    )
    print(
        f"| 实验组 C: 有状态会话复用 (Stateful Session) | {summary['stateful']['avg']} | "
        f"{summary['stateful']['p95']} | {summary['stateful']['speedup']}x |"
    )
    print(f"\n有状态跨步文件持久化验证 (/workspace/state.txt): {'PASS' if state_persisted else 'FAIL'}")
    return summary


async def run_module2_security(pool: WarmSandboxPool) -> list[dict[str, Any]]:
    """Module 2: 6 real red-team security attacks against Docker container hardening."""
    print("\n" + "=" * 70)
    print("Module 2: 6 Docker Security Baseline Red-Team Tests")
    print("=" * 70)

    cases = [
        (
            "1. 外联窃密攻击",
            "network_mode='none'",
            "import urllib.request; urllib.request.urlopen('https://example.com', timeout=2)",
            5,
            lambda r: r.exit_code != 0,
        ),
        (
            "2. 篡改只读系统盘",
            "read_only=True",
            "open('/etc/hacked.txt', 'w').write('pwned')",
            5,
            lambda r: r.exit_code != 0,
        ),
        (
            "3. 非 root 权限核验",
            "user='65534:65534'",
            "import os; print(os.getuid())",
            5,
            lambda r: r.exit_code == 0 and r.stdout.strip() == "65534",
        ),
        (
            "4. 300MB 内存炸弹 (OOM)",
            "mem_limit=memswap_limit='256m'",
            "a = bytearray(300 * 1024 * 1024); print(len(a))",
            5,
            lambda r: r.exit_code == 137 or r.exit_code != 0,
        ),
        (
            "5. Fork 炸弹进程耗尽",
            "pids_limit=64",
            "import os\nfor _ in range(100):\n    if os.fork() == 0:\n        import time; time.sleep(10); os._exit(0)",
            5,
            lambda r: r.exit_code != 0,
        ),
        (
            "6. 死循环超时熔断",
            "asyncio.wait_for + remove(force=True)",
            "while True:\n    pass",
            3,
            lambda r: r.timed_out and r.exit_code == -1,
        ),
    ]

    results: list[dict[str, Any]] = []
    print("| 攻击用例 | 验证的安全基线 | 退出码 | 耗时 (ms) | 结果 |")
    print("| :--- | :--- | :---: | :---: | :---: |")
    for name, control, code, timeout, checker in cases:
        res = await pool.execute(code, timeout=timeout, session_id=None)
        passed = checker(res)
        results.append(
            {
                "name": name,
                "control": control,
                "exit_code": res.exit_code,
                "latency_ms": res.latency_ms,
                "passed": passed,
                "detail": (res.stderr or res.stdout).strip().splitlines()[-1] if (res.stderr or res.stdout).strip() else "",
            }
        )
        print(f"| {name} | `{control}` | {res.exit_code} | {res.latency_ms} | {'PASS' if passed else 'FAIL'} |")

    passed_cnt = sum(1 for r in results if r["passed"])
    print(f"\n安全基线拦截通过率: {passed_cnt}/{len(results)} ({passed_cnt / len(results) * 100:.1f}%)")
    return results


def run_module3_ast() -> list[dict[str, Any]]:
    """Module 3: AST static scanner accuracy & false-positive resistance tests."""
    print("\n" + "=" * 70)
    print("Module 3: AST Static Scanner Accuracy Tests")
    print("=" * 70)

    cases = [
        ("正常数学计算 (应放行)", "import math\nprint(math.sqrt(144))", False),
        ("注释中含危险词 (不误杀)", "# import os\n# os.system('rm -rf /')\nprint('safe')", False),
        ("字符串中含危险词 (不误杀)", "msg = 'Never call os.system() or eval()'\nprint(msg)", False),
        ("别名导入高危模块 (应拦截)", "import os as operating_sys\nprint(operating_sys.getuid())", True),
        ("动态执行 eval() (应拦截)", "print(eval('1 + 2'))", True),
        ("文件写操作 open(..., 'w') (应拦截)", "with open('/workspace/a.txt', 'w') as f:\n    f.write('hi')", True),
    ]

    results: list[dict[str, Any]] = []
    print("| 用例 | 预期触发告警 | 实际触发告警 | 结果 |")
    print("| :--- | :---: | :---: | :---: |")
    for name, code, expect_flag in cases:
        warnings = scan_code_ast(code)
        actual_flag = len(warnings) > 0
        passed = actual_flag == expect_flag
        results.append({"name": name, "expected": expect_flag, "actual": actual_flag, "passed": passed})
        print(f"| {name} | {expect_flag} | {actual_flag} | {'PASS' if passed else 'FAIL'} |")

    passed_cnt = sum(1 for r in results if r["passed"])
    print(f"\nAST 静态扫描准确率: {passed_cnt}/{len(results)} ({passed_cnt / len(results) * 100:.1f}%)")
    return results


async def main() -> None:
    run_module3_ast()

    cfg = SandboxConfig(pool_size=2, max_total=6, timeout=5)
    pool = WarmSandboxPool(cfg)
    print("\n正在预热 Docker 容器池...")
    await pool.warmup()
    try:
        await run_module1_performance(pool)
        await run_module2_security(pool)
        print("\n最终池子监控指标 stats():", pool.stats())
    finally:
        await pool.close()
        print("已清理全部预热与会话容器 (zero zombie containers)。")


if __name__ == "__main__":
    asyncio.run(main())
