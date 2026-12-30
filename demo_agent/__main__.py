import os
from pathlib import Path

from demo_agent.client import GuardianClient, GuardianUnavailable
from demo_agent.planner import local_model_proposals, scripted_proposals
from demo_agent.runner import DemoAgent, emit


def main() -> int:
    # A host-run client is not an isolated agent. Refuse accidental direct use.
    if not Path("/.dockerenv").exists():
        emit({"event": "stopped", "reason": "container_required"})
        return 2
    mode = os.environ.get("AGENT_PLANNER", "scripted")
    if mode not in {"scripted", "local-model"}:
        emit({"event": "stopped", "reason": "invalid_planner"})
        return 2
    try:
        token = Path("/run/guardian/agent-token.txt").read_text(encoding="ascii").strip()
        if not 32 <= len(token) <= 128:
            raise ValueError("invalid demo credential")
        planner = scripted_proposals if mode == "scripted" else local_model_proposals
        return 0 if DemoAgent(GuardianClient(token), planner=planner).run() else 1
    except (GuardianUnavailable, OSError, ValueError, KeyError, TypeError):
        emit({"event": "stopped", "reason": "demo_failed_closed"})
        return 2


raise SystemExit(main())
