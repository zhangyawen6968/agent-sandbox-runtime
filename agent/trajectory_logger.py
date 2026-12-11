"""JSONL trajectory logger for recording multi-step Agent sandbox executions."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class TrajectoryLogger:
    """Append-only JSONL logger that persists each sandbox execution step."""

    def __init__(self, log_path: str | Path = "trajectories.jsonl") -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log_step(
        self,
        *,
        session_id: str,
        step: int,
        code: str,
        ast_warnings: list[str],
        hitl_decision: str,
        exit_code: int,
        stdout: str,
        stderr: str,
        latency_ms: float,
        retry_count: int,
    ) -> dict[str, Any]:
        """Serialize one execution record and append it as a JSONL line."""
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "session_id": session_id,
            "step": step,
            "code": code,
            "ast_warnings": ast_warnings,
            "hitl_decision": hitl_decision,
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "latency_ms": latency_ms,
            "retry_count": retry_count,
        }
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record
