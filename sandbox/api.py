"""FastAPI microservice exposing WarmSandboxPool over HTTP."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from sandbox.pool import SandboxConfig, WarmSandboxPool

pool: WarmSandboxPool | None = None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Pre-warm Docker container pool on startup and clean up all containers on shutdown."""
    global pool
    pool = WarmSandboxPool(SandboxConfig())
    await pool.warmup()
    try:
        yield
    finally:
        if pool is not None:
            await pool.close()
            pool = None


app = FastAPI(
    title="Agent Sandbox Runtime API",
    description="Hardened, async pre-warmed Docker sandbox service for AI Agents.",
    version="0.1.0",
    lifespan=lifespan,
)


class ExecuteRequest(BaseModel):
    code: str = Field(..., description="Python code snippet to execute inside the sandbox.")
    session_id: str | None = Field(
        default=None,
        description="Optional session ID for stateful container reuse. Omit for stateless one-shot execution.",
    )
    timeout: int | None = Field(
        default=None,
        ge=1,
        le=60,
        description="Optional execution timeout override in seconds.",
    )


class ExecuteResponse(BaseModel):
    exit_code: int
    stdout: str
    stderr: str
    latency_ms: float
    timed_out: bool
    session_id: str | None = None


def _get_pool() -> WarmSandboxPool:
    if pool is None:
        raise HTTPException(status_code=503, detail="Sandbox pool is not initialized")
    return pool


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/stats")
async def stats() -> dict[str, Any]:
    return _get_pool().stats()


@app.post("/execute", response_model=ExecuteResponse)
async def execute_code(req: ExecuteRequest) -> ExecuteResponse:
    result = await _get_pool().execute(
        code=req.code,
        timeout=req.timeout,
        session_id=req.session_id,
    )
    return ExecuteResponse(**result.to_dict())


@app.delete("/sessions/{session_id}")
async def delete_session(session_id: str) -> dict[str, Any]:
    released = await _get_pool().release_session(session_id)
    return {"session_id": session_id, "released": released}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("sandbox.api:app", host="127.0.0.1", port=8000, reload=False)
