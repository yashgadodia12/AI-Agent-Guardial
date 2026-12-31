"""Fixed simulated worker with a hard process deadline and no credential forwarding."""

import json
import os
import subprocess
import sys
from contextvars import ContextVar
from pathlib import Path

MAX_TOOL_RESPONSE = 16_384
execution_context = ContextVar("guardian_execution_context", default=None)


class ExecutionUncertain(RuntimeError):
    pass


class ProcessTools:
    def __init__(self, store=None, timeout=2.0):
        self.timeout, self.store = timeout, store

    def _execute(self, action):
        # This is a fixed trusted worker, never a model/user-provided executable.
        # In particular, no incoming bearer token or operator environment is passed.
        environment = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ}
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        if self.store is None or execution_context.get() is None:
            raise ValueError("durable authorization context required")
        environment["GUARDIAN_OBSERVATION_DB"] = str(self.store.path)
        try:
            reply = subprocess.run(
                [sys.executable, "-B", "-m", "guardian.worker"],
                input=json.dumps({"tool": action.tool, "arguments": action.arguments.model_dump(),
                                  "guardian_request_id": execution_context.get()}).encode(),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=self.timeout,
                env=environment, cwd=Path(__file__).resolve().parents[1], check=True,
            )
        except subprocess.TimeoutExpired:
            raise ExecutionUncertain("worker_deadline") from None
        if len(reply.stdout) > MAX_TOOL_RESPONSE:
            raise ValueError("oversized tool response")
        result = json.loads(reply.stdout)
        if not isinstance(result, dict) or result.get("simulated") is not True:
            raise ValueError("invalid tool response")
        return result
