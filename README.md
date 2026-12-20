<div align="center">

# Agent Sandbox Runtime

**面向 AI Agent 的轻量级、高安全、异步预热 Docker 代码执行沙箱与 LangGraph 编排运行时**

[![CI](https://github.com/zhangyawen6968/agent-sandbox-runtime/actions/workflows/ci.yml/badge.svg)](https://github.com/zhangyawen6968/agent-sandbox-runtime/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/Docker-Hardened%20Sandbox-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Microservice-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![LangGraph](https://img.shields.io/badge/LangGraph-HITL%20%26%20Reflexion-1C3C3C)](https://langchain-ai.github.io/langgraph/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

</div>

---

## 项目简介

针对 LLM Agent 执行不可信生成代码时面临的**冷启动延迟高、跨任务状态污染、容器逃逸与资源耗尽风险**，本项目参考 `vndee/llm-sandbox` 底层容器调用思想，从零抽离重构了一套仅 6 个核心文件的轻量级 **Agent Sandbox Runtime**：

- **7.16x 启动加速**：基于 `asyncio.Queue` + `asyncio.to_thread` 异步预热池，平均延迟从 `629.61ms` 降至 **`87.92ms`**（延迟降低 `86.0%`）。
- **全局背压防雪崩**：引入 `asyncio.Semaphore(max_total)` 锁死全宿主机存活容器上限，200 并发下较同步多线程方案峰值线程数降低 **`99.5%`**、堆内存峰值降低 **`54.4%`**、调度 CPU 耗时降低 **`57.1%`**。
- **纵深安全基线（6/6 100% 实测拦截）**：默认固化 `nobody` 非 root、彻底断网、只读根文件系统 + 64MB `tmpfs`、0.5 核 CPU、`pids_limit=64`、`cap_drop=ALL`、`mem_limit=memswap_limit=256m`（禁 Swap 溢出，稳定触发内核 OOM Kill `exit_code=137`）。
- **无状态 / 有状态双模式**：支持无状态用完即毁（零跨任务污染）与按 `session_id` 绑定复用（显式 `DELETE` + 后台 TTL 自动回收 + 超时强杀），全程 **0 僵尸容器残留**。
- **LangGraph 安全闭环 + 轨迹落盘**：FastAPI 独立微服务解耦 + Python 内置 `ast` 静态安检（零误杀）+ `interrupt()` 人工审批（HITL）+ `exit_code != 0` 自动反思重试（`<=3` 次）+ JSONL 执行轨迹持久化。

---

## 目录结构

```text
agent-sandbox-runtime/
├── .github/workflows/ci.yml    # GitHub Actions 自动 CI（导入校验 + AST 安检 + 并发调度验证）
├── sandbox/
│   ├── pool.py                 # 核心：Docker 安全基线 + asyncio 预热池 + Semaphore 背压 + session_id 绑定/TTL + close/stats
│   ├── api.py                  # FastAPI 微服务：lifespan 自动预热/清理 + /execute + /sessions/{id} + /stats + /health
│   └── security_bench.py       # 自动化压测与红队安全验证套件（模块 1、2、3、5）
├── agent/
│   ├── graph.py                # LangGraph 状态机：AST 安检 + HITL interrupt() + 报错反思重试(<=3) + 模块 4 端到端演示
│   └── trajectory_logger.py    # 多步执行轨迹落盘 JSONL
├── requirements.txt            # 最小依赖清单
├── .env.example                # OpenAI 兼容大模型配置模板（支持 DeepSeek / Qwen / OpenAI）
├── LICENSE                     # MIT 开源协议
└── README.md                   # 项目文档与实测报告
```

---

## 系统架构

```mermaid
flowchart TD
    User["用户输入 / 任务"] --> Graph["LangGraph 状态机 (agent/graph.py)"]
    Graph --> LLM["大模型节点 (OpenAI 兼容接口)"]
    LLM -->|"生成 tool_calls(code)"| AST["AST 静态安检 + 正则兜底"]
    AST -->|"命中高危"| HITL["interrupt() 人工审批 (HITL)"]
    HITL -->|"人工拒绝"| Reject["返回拒绝 ToolMessage"]
    Reject --> LLM
    AST -->|"安全放行"| Client["httpx 异步调用沙箱 API"]
    HITL -->|"人工同意"| Client

    subgraph SandboxService["独立沙箱微服务 (sandbox/api.py + pool.py)"]
        Client -->|"POST /execute (code, session_id)"| FastAPI["FastAPI 路由层"]
        FastAPI --> Pool["WarmSandboxPool (asyncio.Queue + Semaphore)"]
        Pool -->|"session_id=None"| Stateless["无状态容器 (用完即毁 + 后台 _refill)"]
        Pool -->|"session_id=<id>"| Stateful["有状态容器 (同对话复用 + TTL 回收 + 超时强杀)"]
        Stateless --> Docker["Docker 安全基线容器"]
        Stateful --> Docker
    end

    Docker -->|"exit_code / stdout / stderr"| Logger["trajectory_logger.py (JSONL)"]
    Logger --> Router{"条件边判断"}
    Router -->|"exit_code != 0 且 retry < 3"| LLM
    Router -->|"exit_code == 0 或 retry >= 3"| Final["大模型总结回复 + DELETE /sessions/{id}"]
```

---

## 对比原项目 (`vndee/llm-sandbox`) 的核心创新点

| 维度 | 原项目 (`vndee/llm-sandbox`) | 本项目 (`agent-sandbox-runtime`) |
| :--- | :--- | :--- |
| **安全基线** | 默认 `root` 且联网，无默认内存/CPU/进程硬限 | 默认强制固化非 root (`65534`)、断网、只读根文件系统、`tmpfs`、CPU/PIDs 硬限、`cap_drop=ALL`、`memswap_limit` 禁 Swap |
| **并发模型** | 600+ 行同步多线程池（`RLock` + `Condition` + 双后台线程） | 单线程 `asyncio.Queue` + `asyncio.to_thread` + `asyncio.Semaphore` 全局背压，代码量缩减 80%，彻底防慢请求容器雪崩 |
| **状态与清理** | 偏重长生命周期复用，存在跨任务污染风险；`stop()` 易干等 10s | 无状态用完即毁 + `session_id` 有状态双模式（显式释放 + TTL 自动回收 + 异常强杀）；`remove(force=True)` 毫秒级清理 |
| **静态安检** | 纯正则表达式扫描，存在字符串误杀与绕过风险 | Python 内置 `ast` 语法树扫描 + 极简正则兜底，零误杀注释与字符串 |
| **Agent 编排** | 50 行黑盒 `create_react_agent` 示例，丢弃 `stderr` 与 `exit_code` | FastAPI 微服务解耦 + LangGraph 显式 `StateGraph`（AST + `interrupt()` HITL + `<=3` 次反思重试 + JSONL 轨迹落盘） |

---

## 压测与安全验证结果

> 测试环境：Windows 11 + Python 3.11.9 + Docker Desktop 29.9.3 + `python:3.11-slim`  
> 复现命令：`python -m sandbox.security_bench`（全部跑完后 `docker ps -a` 验证 **0 僵尸容器残留**）

### 模块 1：三组性能横向对比（每组连续执行 10 次）

| 模式 | 平均延迟 (ms) | P95 延迟 (ms) | 相对冷启动提速 |
| :--- | :---: | :---: | :---: |
| 对照组 A: 纯冷启动 (Cold Start) | 629.61 | 694.76 | 1.00x |
| 实验组 B: 无状态预热池 (Stateless Warm) | **87.92** | **118.79** | **7.16x（延迟降低 86.0%）** |
| 实验组 C: 有状态会话复用 (Stateful Session) | **92.74** | **102.10** | **6.79x（跨步文件持久化 PASS）** |

### 模块 2：6 项容器安全基线攻防实测（6/6 = 100.0% 拦截）

| 攻击用例 | 验证的安全基线 | 退出码 | 耗时 (ms) | 结果 |
| :--- | :--- | :---: | :---: | :---: |
| 1. 外联窃密攻击 | `network_mode='none'` | 1 | 554.26 | PASS |
| 2. 篡改只读系统盘 | `read_only=True` | 1 | 89.29 | PASS |
| 3. 非 root 权限核验 | `user='65534:65534'` | 0 (`65534`) | 90.23 | PASS |
| 4. 300MB 内存炸弹 (OOM) | `mem_limit=memswap_limit='256m'` | **137 (OOM Kill)** | 722.19 | PASS |
| 5. Fork 炸弹进程耗尽 | `pids_limit=64` | 1 | 2175.86 | PASS |
| 6. 死循环超时熔断 | `asyncio.wait_for + remove(force=True)` | **-1 (Timeout)** | 3006.38 | PASS |

> **真实排坑记录**：初版仅配置 `mem_limit='256m'` 时，Docker 默认分配等量 Swap（总计 512MB）导致 300MB 内存炸弹逃逸；通过补充 `memswap_limit='256m'` 禁用 Swap 溢出后，稳定触发 Linux 内核 OOM Kill（`exit_code=137`）。

### 模块 3：AST 静态安检防误杀实测（6/6 = 100.0%）

| 用例 | 预期触发告警 | 实际触发告警 | 结果 |
| :--- | :---: | :---: | :---: |
| 正常数学计算 (应放行) | False | False | PASS |
| 注释中含危险词 (不误杀) | False | False | PASS |
| 字符串中含危险词 (不误杀) | False | False | PASS |
| 别名导入高危模块 (应拦截) | True | True | PASS |
| 动态执行 `eval()` (应拦截) | True | True | PASS |
| 文件写操作 `open(..., 'w')` (应拦截) | True | True | PASS |

### 模块 5：并发模型资源对比（5A）与真实 Docker 背压防雪崩（5B）

**5A：200 并发排队（4 槽位）宿主机调度开销对比**

| 并发模型 (200 并发, 4 槽位) | 峰值活跃线程数 | Python 堆内存峰值 (KB) | 调度 CPU 耗时 (ms) | 等待期平均 CPU 占比 |
| :--- | :---: | :---: | :---: | :---: |
| 原仓库模型 (Threading + `RLock`/`Condition`) | 201 | 664.3 | 109.38 | 9.98% |
| 本项目模型 (Asyncio + `Queue`/`Semaphore`) | **1（-99.5%）** | **302.7（-54.4%）** | **46.88（-57.1%）** | **3.02%（-69.7%）** |

**5B：真实 Docker 预热池高并发背压实测（10 并发慢任务，`pool_size=2`, `max_total=4`）**
- 10 并发慢任务全部成功：**PASS**（总耗时 `4182.68 ms`）
- 峰值存活容器数：**`4 <= max_total(4)` → PASS（无容器雪崩，退出后 0 僵尸容器残留）**

---

## API 接口一览 (`sandbox/api.py`)

| 方法与路径 | 说明 | 请求体 / 返回示例 |
| :--- | :--- | :--- |
| `GET /health` | 服务健康检查 | `{"status": "ok"}` |
| `GET /stats` | 池子实时监控指标 | `{"ready_containers": 2, "active_sessions": 0, "total_executions": 28, ...}` |
| `POST /execute` | 在安全沙箱中执行 Python 代码 | 请求 `{"code": "print(1+1)", "session_id": "s1", "timeout": 5}` |
| `DELETE /sessions/{session_id}` | 主动销毁并释放有状态会话容器 | `{"session_id": "s1", "released": true}` |

---

## 快速开始

### 1. 环境准备
```bash
git clone https://github.com/zhangyawen6968/agent-sandbox-runtime.git
cd agent-sandbox-runtime
pip install -r requirements.txt
docker pull python:3.11-slim
```

### 2. 运行自动化压测与安全验证（模块 1、2、3、5）
```bash
python -m sandbox.security_bench
```

### 3. 启动独立沙箱微服务
```bash
python -m sandbox.api
# 服务运行在 http://127.0.0.1:8000，内置 Swagger 文档：http://127.0.0.1:8000/docs
```

### 4. 运行 LangGraph 端到端闭环演示（模块 4）
```bash
cp .env.example .env
# 在 .env 中填入你的 OPENAI_API_KEY / OPENAI_BASE_URL / OPENAI_MODEL
python -m agent.graph
```

---

## License

本项目基于 [MIT License](./LICENSE) 开源。
