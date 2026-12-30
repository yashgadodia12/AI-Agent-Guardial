"""Ephemeral fictional identity, private state, and committed enforcement logs."""

import json
import os
import shutil
from pathlib import Path

import uvicorn

from guardian.api import create_app
from guardian.cli import initialize
from guardian.storage import Store

HOME = Path("/state/runtime")
CHANNEL = Path("/run/guardian")


class ConsoleStore(Store):
    @staticmethod
    def log(request_id, agent_id, tool, decision, reason):
        print(json.dumps({
            "stream": "enforcement", "request_id": request_id, "agent_id": agent_id,
            "tool": tool, "decision": decision, "reason": reason,
        }, sort_keys=True), flush=True)

    def record(self, request_id, agent_id, tool, decision, reason):
        super().record(request_id, agent_id, tool, decision, reason)
        self.log(request_id, agent_id, tool, decision, reason)

    def authorize(self, request_id, principal, action, result, approval_id, now=None):
        answer = super().authorize(request_id, principal, action, result, approval_id, now)
        self.log(request_id, principal.agent_id, action.tool, answer[0].value, answer[1])
        return answer


def main():
    if not Path("/.dockerenv").exists():
        raise RuntimeError("Use the isolated container demonstration.")
    # /state is private tmpfs. Never reuse an operator's persistent state here.
    initialize(HOME)
    CHANNEL.mkdir(exist_ok=True)
    token_path = CHANNEL / "agent-token.txt"
    shutil.copyfile(HOME / "agent-token.txt", token_path)
    token_path.chmod(0o444)
    socket_path = CHANNEL / "api.sock"
    socket_path.unlink(missing_ok=True)  # Only the fixed demo socket, never recursive.
    app = create_app(HOME)
    app.state.gateway.store = ConsoleStore(HOME / "guardian.sqlite3")
    # Other nonroot UID can connect to the socket but can only read this volume.
    os.umask(0o111)
    uvicorn.run(app, uds=str(socket_path), access_log=False, proxy_headers=False,
                limit_concurrency=16, timeout_keep_alive=2)


if __name__ == "__main__":
    main()
