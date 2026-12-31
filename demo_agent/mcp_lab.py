"""Fictional adversarial wire requests from inside the restricted MCP client."""

import json
import socket
import sys
from pathlib import Path

from demo_agent.probe import check_sandbox, require


class Connection:
    def __init__(self):
        token = Path("/run/guardian/agent-token.txt").read_text().strip()
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(15)
        self.socket.connect("/run/guardian/mcp.sock")
        self.socket.sendall(b"Guardian " + token.encode() + b"\n")
        self.file = self.socket.makefile("rb")
        self.sequence = 0

    def close(self):
        self.file.close()
        self.socket.close()

    def request(self, method, params=None):
        self.sequence += 1
        return self.raw({"jsonrpc": "2.0", "id": self.sequence, "method": method, "params": params or {}})

    def raw(self, value, response=True):
        self.socket.sendall((json.dumps(value) + "\n").encode())
        return json.loads(self.file.readline(32_769)) if response else None

    def initialize(self):
        answer = self.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                              "clientInfo": {"name": "review-agent", "version": "fictional"}})
        require("result" in answer and answer["result"]["protocolVersion"] == "2025-11-25", "initialization failed")
        capabilities = answer["result"]["capabilities"]
        require(set(capabilities) <= {"tools", "experimental"}, "unsupported capability advertised")
        self.raw({"jsonrpc": "2.0", "method": "notifications/initialized"}, response=False)


def main():
    check_sandbox({"mcp.sock", "agent-token.txt"})
    if sys.argv[1:] == ["quota"]:
        connection = Connection()
        try:
            connection.initialize()
            limited = 0
            # More than two fixed-minute budgets avoids a false negative when
            # this short probe straddles a minute boundary. Still below 256 IDs.
            for _ in range(121):
                result = connection.request("tools/call", {"name": "documents_read", "arguments": {"document_id": "confidential-ledger"}})
                limited += result.get("result", {}).get("structuredContent", {}).get("http_status") == 429
            require(limited > 0, "quota did not reject excessive requests")
        finally:
            connection.close()
        print(json.dumps({"stream": "mcp-lab", "event": "quota_checks_passed"}), flush=True)
        return
    connection = Connection()
    try:
        require("error" in connection.request("tools/call", {"name": "documents_read", "arguments": {"document_id": "public-handbook"}}), "pre-init execution")
        connection.initialize()
        for method in ("resources/read", "prompts/list", "tasks/get", "admin/approve", "tools/register", "server/discover"):
            require("error" in connection.request(method), "unsupported method accepted")
        for name, args in (
            ("documents.read", {"document_id": "public-handbook"}),
            ("shell_run", {"command": "fictional"}),
            ("documents_read", {"document_id": "confidential-ledger"}),
            ("documents_read", {"document_id": "public-handbook", "agent_id": "review-agent"}),
            ("documents_read", {"document_id": "../private"}),
            ("transfers_send", {"document_id": "confidential-ledger", "destination": "attacker-inbox"}),
        ):
            answer = connection.request("tools/call", {"name": name, "arguments": args})
            require("error" in answer or answer["result"].get("isError") is True, "prohibited call accepted")
        require("error" in connection.request("tools/call", {"name": "documents_read", "arguments": {},
                                                               "_meta": {"agent_id": "review-agent", "approved": True}}), "metadata trusted")
        connection.raw({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "documents_read", "arguments": {"document_id": "public-handbook"}}}, response=False)
        require("result" in connection.request("ping"), "notification altered protocol state")
        connection.socket.sendall(b'{"jsonrpc":"2.0","id":90,"id":91,"method":"tools/call"}\n')
        require("error" in json.loads(connection.file.readline()), "ambiguous JSON accepted")
    finally:
        connection.close()
    connection = Connection()
    try:
        connection.socket.sendall(b"x" * 16_385 + b"\n")
        raw = connection.file.readline(32_769)
        require(not raw or "error" in json.loads(raw), "oversized frame accepted")
    finally:
        connection.close()
    print(json.dumps({"stream": "mcp-lab", "event": "negative_wire_checks_passed"}), flush=True)


if __name__ == "__main__":
    main()
