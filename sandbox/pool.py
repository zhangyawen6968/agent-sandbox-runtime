"""Asynchronous warm Docker sandbox pool with security baseline and session binding."""

from __future__ import annotations

import asyncio
import time
from dataclasses import asdict, dataclass
from typing import Any

import docker
from docker.errors import APIError, NotFound
from docker.models.containers import Container


@dataclass
class SandboxConfig:
    """Centralized configuration for the warm Docker sandbox pool."""

    image: str = "python:3.11-slim"
    pool_size: int = 2               # 预热池常驻空闲容器数
    max_total: int = 6               # 宿主机最大存活容器总数（Semaphore 背压上限，防容器雪崩）
    timeout: int = 5                 # 默认单次代码执行超时（秒）
    session_ttl: int = 300           # 有状态 session_id 空闲自动回收时间（秒）
    mem_limit: str = "256m"          # 内存硬上限（防 OOM 拖垮宿主机）
    nano_cpus: int = 500_000_000     # 限制 0.5 核 CPU
    pids_limit: int = 64             # 限制最大进程数（防 Fork 炸弹）
    workdir: str = "/workspace"      # 容器内纯内存临时工作区


@dataclass
class ExecutionResult:
    """Structured execution result returned by the sandbox."""

    exit_code: int
    stdout: str
    stderr: str
    latency_ms: float
    timed_out: bool = False
    session_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class _SessionEntry:
    """Tracks a stateful container bound to a specific session_id."""

    container: Container
    last_used_at: float
    lock: asyncio.Lock


class WarmSandboxPool:
    """Async Docker container pool supporting both stateless and session-bound execution.

    Key properties:
    - Security baseline: non-root (65534), network disabled, read-only rootfs, tmpfs /workspace,
      CPU/memory/PIDs hard limits, all Linux capabilities dropped, PYTHONUNBUFFERED=1.
    - Non-blocking asyncio design: all synchronous docker-py calls run via asyncio.to_thread.
    - Backpressure: asyncio.Semaphore(max_total) caps total alive containers across the host.
    - Dual mode:
      * session_id=None -> stateless (execute once, destroy immediately, refill in background).
      * session_id=<id> -> stateful (reuse across turns, TTL auto-reap, destroy on timeout/close).
    """

    def __init__(self, config: SandboxConfig | None = None) -> None:
        self.config = config or SandboxConfig()
        if self.config.pool_size > self.config.max_total:
            raise ValueError(
                f"pool_size ({self.config.pool_size}) cannot exceed max_total ({self.config.max_total})"
            )

        self.client = docker.from_env()
        self.queue: asyncio.Queue[Container] = asyncio.Queue(maxsize=self.config.pool_size)
        self.sem: asyncio.Semaphore = asyncio.Semaphore(self.config.max_total)

        self.sessions: dict[str, _SessionEntry] = {}
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._reaper_task: asyncio.Task[Any] | None = None
        self._closed: bool = False

        # Runtime metrics for stats()
        self._total_executions: int = 0
        self._timeout_count: int = 0
        self._total_created: int = 0
        self._total_destroyed: int = 0

    def _spawn_secure_container(self) -> Container:
        """Spawn one hardened Docker container in idle sleep state."""
        return self.client.containers.run(
            self.config.image,
            command="sleep infinity",
            detach=True,
            user="65534:65534",                              # nobody 非 root 运行
            network_mode="none",                             # 彻底断网（防提示词注入外联）
            read_only=True,                                  # 根文件系统只读
            tmpfs={self.config.workdir: "size=64m,mode=1777"},  # 仅允许 64MB 内存临时工作区读写
            mem_limit=self.config.mem_limit,                 # 内存硬上限
            memswap_limit=self.config.mem_limit,             # 禁用 Swap 溢出，强制总内存硬顶 256m
            nano_cpus=self.config.nano_cpus,                 # CPU 硬上限
            pids_limit=self.config.pids_limit,               # 进程数硬上限（防 Fork 炸弹）
            cap_drop=["ALL"],                                # 移除全部 Linux Capabilities
            environment={"PYTHONUNBUFFERED": "1"},           # 关闭输出缓冲，防超时丢日志
            labels={"managed_by": "agent-sandbox-runtime"},
        )

    async def _create_one_container(self) -> Container:
        """Acquire a Semaphore permit and create a new secure container."""
        await self.sem.acquire()
        try:
            container = await asyncio.to_thread(self._spawn_secure_container)
            self._total_created += 1
            return container
        except Exception:
            self.sem.release()
            raise

    async def _destroy_container(self, container: Container) -> None:
        """Force-remove a container immediately and release its Semaphore permit."""
        try:
            await asyncio.to_thread(container.remove, force=True)
        except NotFound:
            pass
        except APIError:
            pass
        finally:
            self._total_destroyed += 1
            self.sem.release()

    def _schedule_refill(self) -> None:
        """Schedule a background refill task if the pool is still open."""
        if self._closed:
            return
        task = asyncio.create_task(self._refill())
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    async def _refill(self) -> None:
        """Create one fresh container in the background and put it into the warm queue."""
        if self._closed:
            return
        try:
            container = await self._create_one_container()
            if self._closed:
                await self._destroy_container(container)
                return
            await self.queue.put(container)
        except asyncio.CancelledError:
            return
        except Exception:
            # Keep background refill resilient without crashing the event loop
            return

    async def warmup(self) -> None:
        """Pre-warm pool_size containers concurrently and start the session TTL reaper."""
        self._closed = False

        async def _warm_one() -> None:
            container = await self._create_one_container()
            await self.queue.put(container)

        await asyncio.gather(*(_warm_one() for _ in range(self.config.pool_size)))

        if self._reaper_task is None or self._reaper_task.done():
            self._reaper_task = asyncio.create_task(self._ttl_reaper_loop())

    async def _ttl_reaper_loop(self) -> None:
        """Periodically reclaim idle session-bound containers that exceed session_ttl."""
        try:
            while not self._closed:
                await asyncio.sleep(30)
                now = time.monotonic()
                expired_ids = [
                    sid
                    for sid, entry in list(self.sessions.items())
                    if (now - entry.last_used_at) > self.config.session_ttl and not entry.lock.locked()
                ]
                for sid in expired_ids:
                    await self.release_session(sid)
        except asyncio.CancelledError:
            return

    def _decode_demux_output(self, raw_output: Any) -> tuple[str, str]:
        """Decode Docker exec_run(demux=True) output into (stdout, stderr)."""
        if isinstance(raw_output, tuple) and len(raw_output) == 2:
            stdout_bytes, stderr_bytes = raw_output
            stdout = stdout_bytes.decode("utf-8", errors="ignore") if stdout_bytes else ""
            stderr = stderr_bytes.decode("utf-8", errors="ignore") if stderr_bytes else ""
            return stdout, stderr
        if isinstance(raw_output, bytes):
            return raw_output.decode("utf-8", errors="ignore"), ""
        return "", ""

    async def _run_in_container(
        self, container: Container, code: str, timeout: int, session_id: str | None
    ) -> ExecutionResult:
        """Execute Python code inside the given container with hard timeout enforcement."""
        start = time.perf_counter()
        try:
            exec_res = await asyncio.wait_for(
                asyncio.to_thread(
                    container.exec_run,
                    ["python", "-c", code],
                    workdir=self.config.workdir,
                    tty=False,
                    stdout=True,
                    stderr=True,
                    demux=True,
                ),
                timeout=timeout,
            )
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
            stdout, stderr = self._decode_demux_output(exec_res.output)
            exit_code = exec_res.exit_code if exec_res.exit_code is not None else -1
            return ExecutionResult(
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                latency_ms=elapsed_ms,
                timed_out=False,
                session_id=session_id,
            )
        except asyncio.TimeoutError:
            self._timeout_count += 1
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
            return ExecutionResult(
                exit_code=-1,
                stdout="",
                stderr=f"Execution killed: exceeded {timeout}s timeout",
                latency_ms=elapsed_ms,
                timed_out=True,
                session_id=session_id,
            )

    async def execute(
        self,
        code: str,
        timeout: int | None = None,
        session_id: str | None = None,
    ) -> ExecutionResult:
        """Execute Python code in either stateless mode (session_id=None) or stateful mode."""
        if self._closed:
            raise RuntimeError("WarmSandboxPool is closed")

        effective_timeout = timeout if timeout is not None else self.config.timeout
        self._total_executions += 1

        if session_id is None:
            return await self._execute_stateless(code, effective_timeout)
        return await self._execute_stateful(code, effective_timeout, session_id)

    async def _execute_stateless(self, code: str, timeout: int) -> ExecutionResult:
        """Borrow one warm container, run code once, force-remove it, and refill in background."""
        container = await self.queue.get()
        self._schedule_refill()
        try:
            return await self._run_in_container(container, code, timeout, session_id=None)
        finally:
            await self._destroy_container(container)

    async def _execute_stateful(self, code: str, timeout: int, session_id: str) -> ExecutionResult:
        """Reuse a container bound to session_id; destroy and evict immediately on timeout/error."""
        entry = self.sessions.get(session_id)
        if entry is None:
            container = await self.queue.get()
            self._schedule_refill()
            entry = _SessionEntry(
                container=container,
                last_used_at=time.monotonic(),
                lock=asyncio.Lock(),
            )
            self.sessions[session_id] = entry

        async with entry.lock:
            entry.last_used_at = time.monotonic()
            try:
                result = await self._run_in_container(entry.container, code, timeout, session_id=session_id)
            except Exception as exc:
                # Container crashed or became unreachable: evict and destroy
                self.sessions.pop(session_id, None)
                await self._destroy_container(entry.container)
                return ExecutionResult(
                    exit_code=-1,
                    stdout="",
                    stderr=f"Session container error (destroyed for recovery): {exc}",
                    latency_ms=0.0,
                    timed_out=False,
                    session_id=session_id,
                )

            if result.timed_out:
                # Kill poisoned/hung session container immediately to prevent leaked processes
                self.sessions.pop(session_id, None)
                await self._destroy_container(entry.container)

            return result

    async def release_session(self, session_id: str) -> bool:
        """Explicitly destroy the container bound to session_id."""
        entry = self.sessions.pop(session_id, None)
        if entry is None:
            return False
        await self._destroy_container(entry.container)
        return True

    def stats(self) -> dict[str, Any]:
        """Return live pool metrics for monitoring and benchmarking."""
        return {
            "ready_containers": self.queue.qsize(),
            "active_sessions": len(self.sessions),
            "pool_size": self.config.pool_size,
            "max_total": self.config.max_total,
            "total_executions": self._total_executions,
            "timeout_count": self._timeout_count,
            "total_created": self._total_created,
            "total_destroyed": self._total_destroyed,
            "closed": self._closed,
        }

    async def close(self) -> None:
        """Stop background tasks and force-remove all remaining warm and session containers."""
        if self._closed:
            return
        self._closed = True

        if self._reaper_task and not self._reaper_task.done():
            self._reaper_task.cancel()
            await asyncio.gather(self._reaper_task, return_exceptions=True)

        for task in list(self._bg_tasks):
            task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
        self._bg_tasks.clear()

        # Drain all idle pre-warmed containers
        destroy_coros = []
        while not self.queue.empty():
            try:
                container = self.queue.get_nowait()
                destroy_coros.append(self._destroy_container(container))
            except asyncio.QueueEmpty:
                break

        # Destroy all active session containers
        for sid in list(self.sessions.keys()):
            entry = self.sessions.pop(sid, None)
            if entry is not None:
                destroy_coros.append(self._destroy_container(entry.container))

        if destroy_coros:
            await asyncio.gather(*destroy_coros, return_exceptions=True)
