"""Real official SDK client -> isolated relay -> Guardian stdio integration.

All Docker control here is trusted operator code. It is never mounted into the
client, and no client-provided command or compose argument is accepted.
"""

import json
import shutil
import sys
import uuid
from pathlib import Path

from verify_isolation import ROOT, check_container, records, require, run


def main():
    docker = shutil.which("docker")
    if not docker:
        print("Docker required; actual MCP isolation NOT verified. No host fallback.", file=sys.stderr)
        return 2
    project = "guardian-mcp-check-" + uuid.uuid4().hex[:12]
    compose = [docker, "compose", "-p", project, "-f", str(ROOT / "compose.yaml"), "-f", str(ROOT / "compose.mcp.yaml")]

    def operator(*args):
        return run(compose + ["exec", "-T", "guardian-mcp", "python", "-B", "-m", "guardian", "--home", "/state/runtime", *args])

    def observations():
        return json.loads(operator("backend-observations").stdout)

    def client(*args, check=True):
        return run(compose + ["run", "--rm", "--no-deps", "mcp-agent", *args], check=check)

    try:
        run(compose + ["build", "guardian-mcp", "mcp-agent"], timeout=900)
        run(compose + ["up", "-d", "--wait", "guardian-mcp"], timeout=120)
        run(compose + ["create", "mcp-agent"])
        for service in ("guardian-mcp", "mcp-agent"):
            cid = run(compose + ["ps", "-a", "-q", service]).stdout.strip()
            check_container(json.loads(run([docker, "inspect", cid]).stdout)[0], max_memory=536870912)
        demo = client()
        replies = [event for event in records(demo.stdout) if event.get("event") == "observed_reply"]
        require([event["http_status"] for event in replies] == [200, 403, 200, 403, 403], "MCP demo failed")
        require(len(observations()) == 2, "backend count does not match two authorized reads")
        before = len(observations())
        probe = run(compose + ["run", "--rm", "--no-deps", "--entrypoint", "/usr/bin/python3", "mcp-agent", "-B", "-m", "demo_agent.mcp_lab"])
        require(any(event.get("event") == "negative_wire_checks_passed" for event in records(probe.stdout)), "lab did not complete")
        require(len(observations()) == before, "a prohibited raw MCP call entered the backend")
        pending = client("transfer")
        event = next(event for event in records(pending.stdout) if event.get("event") == "observed_reply")
        approval_id = event["approval_id"]
        require(event["http_status"] == 202 and len(observations()) == before, "pending request executed")
        operator("approve", approval_id, "--confirm")
        require(len(observations()) == before, "grant itself executed the tool")
        approved = client("transfer", "--approval-id", approval_id)
        require(any(event.get("http_status") == 200 for event in records(approved.stdout)), "approved MCP request failed")
        require(len(observations()) == before + 1, "approved backend call missing")
        replay = client("transfer", "--approval-id", approval_id)
        require(any(event.get("http_status") == 403 for event in records(replay.stdout)), "replay not denied")
        require(len(observations()) == before + 1, "replay entered backend")
        # Revoke while the server persists; a new connection cannot bypass it.
        credentials = json.loads(operator("credentials").stdout)
        cid = next(row["id"] for row in credentials if row["boundary"] == "mcp-stdio" and row["revoked_at"] is None)
        operator("credential-revoke", cid)
        denied = client(check=False)
        require(denied.returncode == 2 and len(observations()) == before + 1, "revoked credential executed")
        checkpoint = json.loads(operator("audit-verify").stdout)
        require(checkpoint["id"] > 0, "audit integrity was not verified")
        run(compose + ["stop", "guardian-mcp"])
        require(client(check=False).returncode == 2, "unreachable Guardian did not fail closed")
        print("PASS: actual MCP SDK, isolated stdio, independent backend counters, negative wire lab, approval/replay/revocation, integrity and unavailable-Guardian refusal")
        return 0
    except Exception as error:
        print("FAIL: " + str(error), file=sys.stderr)
        run(compose + ["logs", "--no-log-prefix", "guardian-mcp"], check=False)
        return 1
    finally:
        run(compose + ["down", "--volumes", "--remove-orphans"], check=False, timeout=60)


if __name__ == "__main__":
    raise SystemExit(main())
