"""LangGraph Agent with AST static security scanning, HITL interrupt(), retry loop, and FastAPI sandbox."""

from __future__ import annotations

import ast
import asyncio
import os
import re
import uuid
from typing import Annotated, Any, TypedDict

import httpx
from dotenv import load_dotenv
from langchain_core.messages import AIMessage, AnyMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, StateGraph
from langgraph.graph.message import add_messages
from langgraph.types import Command, interrupt

from agent.trajectory_logger import TrajectoryLogger

load_dotenv()

SANDBOX_API_URL = os.getenv("SANDBOX_API_URL", "http://127.0.0.1:8000").rstrip("/")
MAX_RETRIES = 3

HIGH_RISK_MODULES = {"os", "subprocess", "socket", "shutil", "ctypes", "sys"}
HIGH_RISK_CALLS = {"eval", "exec", "__import__", "compile"}
FALLBACK_PATTERNS = [
    (re.compile(r"\brm\s+-rf\b"), "Dangerous shell deletion pattern: rm -rf"),
    (re.compile(r"\bos\.system\s*\("), "Direct OS command execution: os.system("),
]


def scan_code_ast(code: str) -> list[str]:
    """Static security check using Python's built-in AST + minimal regex fallback.

    Ignores comments and plain string literals when code parses cleanly, while accurately
    catching aliased imports, dangerous built-in calls, and file write/append operations.
    """
    warnings: list[str] = []
    try:
        tree = ast.parse(code)
    except SyntaxError:
        for pattern, desc in FALLBACK_PATTERNS:
            if pattern.search(code):
                warnings.append(desc)
        return warnings

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod in HIGH_RISK_MODULES:
                    warnings.append(f"High-risk module import: {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_mod = node.module.split(".")[0]
            if root_mod in HIGH_RISK_MODULES:
                warnings.append(f"High-risk module import: from {node.module} import ...")
        elif isinstance(node, ast.Call):
            func_name = node.func.id if isinstance(node.func, ast.Name) else None
            if func_name in HIGH_RISK_CALLS:
                warnings.append(f"High-risk dynamic call: {func_name}()")
            elif func_name == "open":
                mode_arg = None
                if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                    mode_arg = str(node.args[1].value)
                for kw in node.keywords:
                    if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                        mode_arg = str(kw.value.value)
                if mode_arg and any(flag in mode_arg for flag in ("w", "a", "x", "+")):
                    warnings.append(f"File write operation: open(..., mode='{mode_arg}')")

    return list(dict.fromkeys(warnings))


@tool
def run_python_sandbox(code: str) -> str:
    """在安全隔离的 Docker 沙箱中执行 Python 代码，返回 exit_code、stdout 和 stderr。

    当需要进行计算、数据处理、验证逻辑或读写 /workspace 临时文件时，必须调用此工具。
    参数 code: 需要执行的完整 Python 代码字符串。
    """
    # Schema placeholder for llm.bind_tools; actual execution is routed through sandbox_node.
    return code


class AgentState(TypedDict):
    messages: Annotated[list[AnyMessage], add_messages]
    session_id: str
    retry_count: int
    last_exit_code: int
    step_count: int


SYSTEM_PROMPT = (
    "你是一个严谨的 Python 工程助手。遇到任何需要计算、验证程序或操作数据的任务时，"
    "不要口算，必须调用 `run_python_sandbox` 工具执行 Python 代码，并根据真实输出结果回答。"
    "如果代码报错（exit_code != 0），请仔细分析 stderr 错误原因并修复代码后重新执行。"
)


def build_agent_graph(
    sandbox_api_url: str = SANDBOX_API_URL,
    logger: TrajectoryLogger | None = None,
):
    """Compile the LangGraph StateGraph with AST scanning, HITL interrupt(), and retry loop."""
    traj_logger = logger or TrajectoryLogger("trajectories.jsonl")
    llm = ChatOpenAI(
        api_key=os.getenv("OPENAI_API_KEY"),
        base_url=os.getenv("OPENAI_BASE_URL") or None,
        model=os.getenv("OPENAI_MODEL", "deepseek-chat"),
        temperature=0,
    ).bind_tools([run_python_sandbox])

    async def llm_node(state: AgentState) -> dict[str, Any]:
        messages = [SystemMessage(content=SYSTEM_PROMPT), *state["messages"]]
        response = await llm.ainvoke(messages)
        return {"messages": [response]}

    async def sandbox_node(state: AgentState) -> dict[str, Any]:
        last_msg = state["messages"][-1]
        if not isinstance(last_msg, AIMessage) or not last_msg.tool_calls:
            return {}

        session_id = state["session_id"]
        retry_count = state.get("retry_count", 0)
        step_count = state.get("step_count", 0)
        tool_messages: list[ToolMessage] = []
        last_exit_code = 0

        async with httpx.AsyncClient(timeout=30.0) as client:
            for call in last_msg.tool_calls:
                step_count += 1
                code = str(call["args"].get("code", ""))
                warnings = scan_code_ast(code)
                hitl_decision = "auto_allowed"

                if warnings:
                    # Trigger LangGraph Human-in-the-Loop approval before touching Docker
                    approved = interrupt(
                        {
                            "event": "high_risk_code_approval",
                            "session_id": session_id,
                            "warnings": warnings,
                            "code": code,
                            "question": "AST 安检发现高危操作，是否批准在 Docker 沙箱中执行？(True/False)",
                        }
                    )
                    if not approved:
                        hitl_decision = "rejected"
                        traj_logger.log_step(
                            session_id=session_id,
                            step=step_count,
                            code=code,
                            ast_warnings=warnings,
                            hitl_decision=hitl_decision,
                            exit_code=-2,
                            stdout="",
                            stderr="Rejected by human reviewer (HITL).",
                            latency_ms=0.0,
                            retry_count=retry_count,
                        )
                        tool_messages.append(
                            ToolMessage(
                                tool_call_id=call["id"],
                                content=(
                                    "执行已被人工管理员拒绝（HITL）。"
                                    f"触发的高危规则: {warnings}。请停止该高危操作并向用户说明。"
                                ),
                            )
                        )
                        last_exit_code = 0
                        continue
                    hitl_decision = "approved"

                resp = await client.post(
                    f"{sandbox_api_url}/execute",
                    json={"code": code, "session_id": session_id},
                )
                resp.raise_for_status()
                data = resp.json()

                last_exit_code = int(data["exit_code"])
                if last_exit_code != 0:
                    retry_count += 1
                else:
                    retry_count = 0

                traj_logger.log_step(
                    session_id=session_id,
                    step=step_count,
                    code=code,
                    ast_warnings=warnings,
                    hitl_decision=hitl_decision,
                    exit_code=last_exit_code,
                    stdout=data.get("stdout", ""),
                    stderr=data.get("stderr", ""),
                    latency_ms=float(data.get("latency_ms", 0.0)),
                    retry_count=retry_count,
                )

                content = (
                    f"exit_code: {last_exit_code}\n"
                    f"latency_ms: {data.get('latency_ms')}\n"
                    f"stdout:\n{data.get('stdout', '')}\n"
                    f"stderr:\n{data.get('stderr', '')}"
                )
                if last_exit_code != 0 and retry_count >= MAX_RETRIES:
                    content += (
                        f"\n[SYSTEM] 已连续报错达到最大重试次数（{MAX_RETRIES} 次），"
                        "请停止继续调用代码执行工具，直接向用户汇报最终失败原因。"
                    )

                tool_messages.append(ToolMessage(tool_call_id=call["id"], content=content))

        return {
            "messages": tool_messages,
            "retry_count": retry_count,
            "last_exit_code": last_exit_code,
            "step_count": step_count,
        }

    def route_after_llm(state: AgentState) -> str:
        last_msg = state["messages"][-1]
        if isinstance(last_msg, AIMessage) and last_msg.tool_calls:
            return "sandbox"
        return END

    def route_after_sandbox(state: AgentState) -> str:
        # Both retry (exit_code != 0 and retry < MAX_RETRIES) and final summary route back to LLM.
        return "llm"

    builder = StateGraph(AgentState)
    builder.add_node("llm", llm_node)
    builder.add_node("sandbox", sandbox_node)
    builder.set_entry_point("llm")
    builder.add_conditional_edges("llm", route_after_llm, {"sandbox": "sandbox", END: END})
    builder.add_conditional_edges("sandbox", route_after_sandbox, {"llm": "llm"})

    return builder.compile(checkpointer=MemorySaver())


async def release_sandbox_session(session_id: str, sandbox_api_url: str = SANDBOX_API_URL) -> None:
    """Explicitly release the session-bound container when the conversation ends."""
    async with httpx.AsyncClient(timeout=10.0) as client:
        await client.delete(f"{sandbox_api_url}/sessions/{session_id}")


async def run_interactive_e2e_demo() -> None:
    """Module 4: End-to-End Agent demonstration (retry loop + HITL approval + JSONL logging)."""
    if not os.getenv("OPENAI_API_KEY"):
        print("请先在 .env 中配置 OPENAI_API_KEY（可参考 .env.example）后再运行端到端演示。")
        return

    graph = build_agent_graph()
    session_id = f"demo-{uuid.uuid4().hex[:8]}"
    config = {"configurable": {"thread_id": session_id}}
    print(f"启动端到端演示，session_id={session_id}（对话结束自动释放容器）\n")

    demo_prompts = [
        "请用 Python 写代码计算列表 [10, 20, '30', 40] 的平均值并把结果写入 /workspace/avg.txt，然后再读取打印出来。",
        "请用 Python 帮我查看当前容器用户的 UID（提示：使用 os.getuid()）。",
    ]

    try:
        for idx, prompt in enumerate(demo_prompts, start=1):
            print(f"\n{'=' * 60}\n[任务 {idx}] 用户: {prompt}\n{'=' * 60}")
            state_input: Any = {
                "messages": [HumanMessage(content=prompt)],
                "session_id": session_id,
                "retry_count": 0,
                "last_exit_code": 0,
                "step_count": 0,
            }

            result = await graph.ainvoke(state_input, config=config)

            # Handle HITL interrupt() loop if triggered
            while "__interrupt__" in result:
                payload = result["__interrupt__"][0].value
                print("\n[HITL 人工审批拦截]")
                print(f"告警原因: {payload['warnings']}")
                print(f"待执行代码:\n{payload['code']}")
                ans = input("是否批准在 Docker 沙箱中执行？(y/n): ").strip().lower()
                result = await graph.ainvoke(Command(resume=(ans == "y")), config=config)

            print(f"\n[Agent 最终回复]\n{result['messages'][-1].content}")
    finally:
        await release_sandbox_session(session_id)
        print(f"\n已释放会话容器 {session_id}，执行轨迹已追加写入 trajectories.jsonl。")


if __name__ == "__main__":
    asyncio.run(run_interactive_e2e_demo())
