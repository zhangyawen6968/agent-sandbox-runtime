# Agent Sandbox Runtime

基于 `vndee/llm-sandbox` 底层容器调用思想抽离重构的轻量级 **AI Agent 代码执行沙箱运行时**：集成了 **Docker 安全加固基线**、**异步预热容器池（`asyncio.Queue` + `Semaphore` 背压）**、**无状态 / `session_id` 有状态双模式**、**FastAPI 独立微服务**、**LangGraph（AST 静态安检 + `interrupt()` HITL 人工审批 + 报错自动反思重试）** 以及 **JSONL 执行轨迹落盘**。

---

## 一、项目目录结构（6 个核心文件）

```text
agent-sandbox-runtime/
├── sandbox/
│   ├── pool.py                 # 核心：Docker 安全基线 + asyncio 预热池 + Semaphore 背压 + session_id 绑定/TTL + close/stats
│   ├── api.py                  # FastAPI 微服务：lifespan 预热/清理 + /execute + /sessions/{id} + /stats
│   └── security_bench.py       # 压测与安全验证脚本（模块 1~3）
├── agent/
│   ├── graph.py                # LangGraph 状态机：AST 安检 + HITL interrupt() + 报错重试(<=3) + httpx 调 API + 模块 4 演示
│   └── trajectory_logger.py    # 多步执行轨迹落盘 JSONL
├── .env.example                # OpenAI 兼容大模型配置模板
├── .gitignore                  # 忽略 .env、缓存与日志
└── README.md                   # 架构图 + 压测对比表 + 运行指南
```

---

## 二、系统架构图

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

## 三、对比原项目 (`vndee/llm-sandbox`) 的核心创新点

1. **安全基线强制默认化**：原项目默认 `root` 且联网；本项目默认固化 `user=65534:65534`（非 root）、`network_mode="none"`（断网）、`read_only=True`（只读系统盘）、`tmpfs` 64MB 内存工作区、`mem_limit=256m`、`nano_cpus=0.5 核`、`pids_limit=64`、`cap_drop=["ALL"]`、`PYTHONUNBUFFERED=1`。
2. **异步预热池 + `Semaphore` 全局背压**：用 `asyncio.Queue` + `asyncio.to_thread` 替代 600+ 行同步多线程锁，并引入 `asyncio.Semaphore(max_total)` 锁死全宿主机存活容器总数，彻底防止慢请求下的容器雪崩膨胀。
3. **无状态 / 有状态双模式 + 极速销毁**：支持 `session_id=None` 用完即毁（零跨任务状态污染）与 `session_id=<id>` 同对话复用（显式 `DELETE` + 后台 TTL 自动回收 + 超时/异常立刻强杀）；使用 `remove(force=True)` 毫秒级清理，避免 `stop()` 干等 10 秒。
4. **AST 语法树级静态安检 + HITL**：用 Python 内置 `ast` 替代纯正则扫描，杜绝注释/字符串误杀，无缝对接 LangGraph `interrupt()` 人工审批。
5. **微服务解耦 + 执行轨迹落盘**：FastAPI 独立提供沙箱执行能力，LangGraph 完整透传 `exit_code`/`stderr` 实现 `<=3` 次自动反思修错重试，并将全链路轨迹写入 `trajectories.jsonl`。

---

## 四、压测与安全验证结果（Windows 11 + Docker Desktop 29.9.3 实测）

通过 `python -m sandbox.security_bench` 实测产出以下量化结果（结束后 `docker ps -a` 验证 **0 僵尸容器残留**）：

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

> **真实排坑记录**：初版仅配置 `mem_limit='256m'` 时，Docker 默认开启等量 Swap（总计 512MB）导致 300MB 内存炸弹逃逸；通过补充 `memswap_limit='256m'` 禁用 Swap 溢出后，成功触发内核 OOM Kill（`exit_code=137`）。

### 模块 3：AST 静态安检防误杀实测（已通过 6/6 = 100.0%）
| 用例 | 预期触发告警 | 实际触发告警 | 结果 |
| :--- | :---: | :---: | :---: |
| 正常数学计算 (应放行) | False | False | PASS |
| 注释中含危险词 (不误杀) | False | False | PASS |
| 字符串中含危险词 (不误杀) | False | False | PASS |
| 别名导入高危模块 (应拦截) | True | True | PASS |
| 动态执行 `eval()` (应拦截) | True | True | PASS |
| 文件写操作 `open(..., 'w')` (应拦截) | True | True | PASS |

### 模块 5：并发模型资源对比（5A）与真实 Docker 背压防雪崩实测（5B）

**5A：200 并发排队（4 槽位）宿主机调度开销对比**
| 并发模型 (200 并发, 4 槽位) | 峰值活跃线程数 | Python 堆内存峰值 (KB) | 调度 CPU 耗时 (ms) | 等待期平均 CPU 占比 |
| :--- | :---: | :---: | :---: | :---: |
| 原仓库模型 (Threading + `RLock`/`Condition`) | 201 | 664.3 | 109.38 | 9.98% |
| 本项目模型 (Asyncio + `Queue`/`Semaphore`) | **1（-99.5%）** | **302.7（-54.4%）** | **46.88（-57.1%）** | **3.02%（-69.7%）** |

**5B：真实 Docker 预热池高并发背压验证（10 并发慢任务，`pool_size=2`, `max_total=4`）**
- 10 并发慢任务全部成功：**PASS**（总耗时 `4182.68 ms`）
- 峰值存活容器数：**`4 <= max_total(4)` → PASS（彻底防容器雪崩，退出后 0 僵尸容器残留）**

---

## 五、快速运行指南

1. **启动 Docker Desktop**，并确保已拉取基础镜像：`docker pull python:3.11-slim`
2. **运行模块 1~3 压测与安全验证**：
   ```powershell
   cd agent-sandbox-runtime
   python -m sandbox.security_bench
   ```
3. **启动独立沙箱 FastAPI 服务**：
   ```powershell
   python -m sandbox.api
   ```
4. **配置 `.env` 并运行模块 4 LangGraph 端到端闭环演示**：
   ```powershell
   copy .env.example .env
   # 在 .env 中填入你的 OPENAI_API_KEY / OPENAI_BASE_URL / OPENAI_MODEL
   python -m agent.graph
   ```
