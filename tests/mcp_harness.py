"""Trusted test-only subprocess fixture. Never copied into runtime images."""

import json
import os
import time
from pathlib import Path

import anyio

from guardian import mcp_gateway
from guardian.storage import Store
from guardian.tools import SimulatedTools


def main():
    home = Path(os.environ["MCP_TEST_HOME"])
    token = os.environ.pop("MCP_TEST_TOKEN")
    store = Store(home / "guardian.sqlite3")
    store.requests_per_minute = int(os.environ.get("MCP_TEST_RATE", "60"))

    class ObservedTools:
        def _execute(self, action):
            with (home / "observed.jsonl").open("a", encoding="utf-8") as stream:
                stream.write(json.dumps({"tool": action.tool, "arguments": action.arguments.model_dump()}) + "\n")
                stream.flush()
            if os.environ.get("MCP_TEST_WAIT") == "1":
                time.sleep(60)
            return SimulatedTools()._execute(action)

    if os.environ.get("MCP_TEST_POLICY_FAIL") == "1":
        original = mcp_gateway.create_server
        def create(*args, **kwargs):
            server, gateway, registry, session_id = original(*args, **kwargs)
            class Broken:
                def evaluate(self, *args):
                    raise RuntimeError("fictional private exception")
            gateway._policy = Broken()
            return server, gateway, registry, session_id
        mcp_gateway.create_server = create
    anyio.run(lambda: mcp_gateway.serve_stdio(store, token, tools=ObservedTools()))


if __name__ == "__main__":
    main()
