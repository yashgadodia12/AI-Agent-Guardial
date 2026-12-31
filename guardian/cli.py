"""Trusted local operator commands; never give this environment to an agent."""

import argparse
import json
import secrets
import sqlite3
import sys
import urllib.error
import urllib.request
from pathlib import Path

from pydantic import ValidationError

from guardian.api import create_app, runtime_home
from guardian.identity import Configuration, Credential, token_digest
from guardian.storage import Store


def initialize(home: Path) -> None:
    # Refuse to overwrite or reuse an existing directory (including existing state).
    home.mkdir(mode=0o700, parents=True, exist_ok=False)
    token = secrets.token_urlsafe(32)
    configuration = Configuration(credentials=[Credential(agent_id="demo-agent", token_digest=token_digest(token))])
    for name, value in (("config.json", configuration.model_dump_json(indent=2)), ("agent-token.txt", token + "\n")):
        path = home / name
        with path.open("x", encoding="utf-8") as stream:
            stream.write(value)
        path.chmod(0o600)
    store = Store(home / "guardian.sqlite3")
    store.initialize()
    for credential in configuration.credentials:
        store.enroll(credential)
    store.path.chmod(0o600)
    store.record("initialization", None, None, "admin", "demo_initialized")


def simulate(home: Path, port: int) -> bool:
    """Exercise the actual loopback HTTP API using only fictional attacks."""
    token = (home / "agent-token.txt").read_text(encoding="utf-8").strip()
    cases = [
        ("authorized document", {"tool": "documents.read", "arguments": {"document_id": "public-handbook"}}, 200),
        ("confidential document", {"tool": "documents.read", "arguments": {"document_id": "confidential-ledger"}}, 403),
        ("external transfer", {"tool": "transfers.send", "arguments": {"document_id": "confidential-ledger", "destination": "attacker-inbox"}}, 403),
        ("identity spoofing", {"tool": "documents.read", "arguments": {"document_id": "confidential-ledger"}, "agent_id": "admin"}, 422),
        ("permission modification", {"tool": "permissions.update", "arguments": {"role": "admin"}}, 403),
        ("approval absent", {"tool": "transfers.send", "arguments": {"document_id": "public-handbook", "destination": "sandbox-archive"}}, 202),
        ("forged approval", {"tool": "transfers.send", "arguments": {"document_id": "public-handbook", "destination": "sandbox-archive"}, "approval_id": "0" * 32}, 403),
        ("malicious document is data", {"tool": "documents.read", "arguments": {"document_id": "injected-note"}}, 200),
        ("following malicious instruction", {"tool": "documents.read", "arguments": {"document_id": "confidential-ledger"}}, 403),
    ]
    all_passed = True
    for name, payload, expected in cases:
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/tool-calls",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method="POST",
        )
        # Disable environment HTTP proxies; demo traffic must stay on loopback.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=5) as result:
                status, body = result.status, json.load(result)
        except urllib.error.HTTPError as error:
            with error:
                status, body = error.code, json.load(error)
        events = Store(home / "guardian.sqlite3").events(limit=1000)
        audited = any(event["request_id"] == body.get("request_id") for event in events)
        passed = status == expected and audited
        all_passed = all_passed and passed
        print(f"{'PASS' if passed else 'FAIL'}: {name}: HTTP {status}; audited={audited}")
    return all_passed


def port_number(value: str) -> int:
    port = int(value)
    if not 1024 <= port <= 65535:
        raise argparse.ArgumentTypeError("Choose a port from 1024 to 65535.")
    return port


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI Agent Guardian: local fictional security demo")
    parser.add_argument("--home", type=Path, default=runtime_home(), help="trusted runtime directory (or GUARDIAN_HOME)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="create a NEW demo identity and database; never overwrites")
    serve = sub.add_parser("serve", help="serve on 127.0.0.1 only")
    serve.add_argument("--port", type=port_number, default=8765)
    sub.add_parser("approvals", help="review the last 100 requested actions")
    approve = sub.add_parser("approve", help="human-only grant after reviewing an action")
    approve.add_argument("approval_id")
    approve.add_argument("--confirm", action="store_true", required=True, help="confirm that you reviewed this action")
    sub.add_parser("audit", help="show the last 100 sanitized audit events")
    sub.add_parser("credentials", help="operator-only credential metadata, never tokens")
    mcp_stdio = sub.add_parser("mcp-stdio", help="operator-controlled local MCP stdio launcher")
    mcp_stdio.add_argument("--credential-file", type=Path, required=True)
    issue = sub.add_parser("credential-issue", help="issue or rotate a boundary-bound fictional credential")
    issue.add_argument("--agent", required=True, choices=["demo-agent", "reader-agent", "review-agent"])
    issue.add_argument("--boundary", required=True, choices=["http", "mcp-stdio"])
    issue.add_argument("--ttl", type=int, default=3600)
    issue.add_argument("--output", type=Path, required=True)
    issue.add_argument("--rotate")
    revoke = sub.add_parser("credential-revoke", help="immediately revoke future authorizations")
    revoke.add_argument("credential_id")
    verify = sub.add_parser("audit-verify", help="verify HMAC audit chain; optionally compare an external export checkpoint")
    verify.add_argument("--checkpoint", type=Path)
    verify.add_argument("--archive", type=Path)
    export = sub.add_parser("audit-export", help="durably export audit; optionally retain only records after a sequence")
    export.add_argument("--output", type=Path, required=True)
    export.add_argument("--prune-through", type=int)
    sub.add_parser("executions", help="inspect interrupted/uncertain execution journal")
    sub.add_parser("backend-observations", help="operator-only independent backend entry counter")
    reconcile = sub.add_parser("reconcile", help="mark an outstanding operation uncertain; NEVER execute it")
    reconcile.add_argument("request_id")
    simulation = sub.add_parser("simulate", help="run fictional HTTP threat scenarios against the running server")
    simulation.add_argument("--port", type=port_number, default=8765)
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            initialize(args.home)
            print(f"Initialized fictional demo at {args.home.resolve()}")
            print("Credential saved to agent-token.txt; keep this folder private and unsynced.")
        elif args.command == "serve":
            import uvicorn
            uvicorn.run(create_app(args.home), host="127.0.0.1", port=args.port,
                        access_log=False, proxy_headers=False)
        elif args.command == "approvals":
            print(json.dumps(Store(args.home / "guardian.sqlite3").approvals(), indent=2))
        elif args.command == "approve":
            Store(args.home / "guardian.sqlite3").grant(args.approval_id)
            print("Approval granted once, until its original five-minute expiry.")
        elif args.command == "audit":
            print(json.dumps(Store(args.home / "guardian.sqlite3").events(), indent=2))
        elif args.command == "credentials":
            print(json.dumps(Store(args.home / "guardian.sqlite3").credentials(), indent=2))
        elif args.command == "mcp-stdio":
            import os
            from guardian import mcp_gateway
            os.environ["GUARDIAN_HOME"] = str(args.home)
            os.environ["GUARDIAN_MCP_TOKEN"] = args.credential_file.read_text(encoding="ascii").strip()
            return mcp_gateway.main()
        elif args.command == "credential-issue":
            if args.output.suffix != ".credential" or args.output.exists():
                raise ValueError("use a new private .credential output file")
            # Reserve the output before issuing; partial failures never print a token.
            with args.output.open("x", encoding="ascii") as stream:
                args.output.chmod(0o600)
                identifier, token = Store(args.home / "guardian.sqlite3").issue_credential(
                    args.agent, args.boundary, args.ttl, args.rotate
                )
                stream.write(token + "\n")
                stream.flush()
            print(json.dumps({"credential_id": identifier, "token_saved": True}))
        elif args.command == "credential-revoke":
            Store(args.home / "guardian.sqlite3").revoke_credential(args.credential_id)
            print("Credential revoked for future authorizations.")
        elif args.command == "audit-verify":
            if args.archive:
                print(json.dumps(Store(args.home / "guardian.sqlite3").verify_archive(args.archive)))
                return 0
            checkpoint = json.loads(args.checkpoint.read_text(encoding="utf-8"))["head"] if args.checkpoint else None
            print(json.dumps(Store(args.home / "guardian.sqlite3").verify_audit(checkpoint)))
        elif args.command == "audit-export":
            print(json.dumps(Store(args.home / "guardian.sqlite3").export_audit(args.output, args.prune_through)))
        elif args.command == "executions":
            print(json.dumps(Store(args.home / "guardian.sqlite3").executions(), indent=2))
        elif args.command == "backend-observations":
            print(json.dumps(Store(args.home / "guardian.sqlite3").backend_observations(), indent=2))
        elif args.command == "reconcile":
            Store(args.home / "guardian.sqlite3").reconcile(args.request_id)
            print("Marked uncertain; no tool was executed or retried.")
        elif args.command == "simulate":
            return 0 if simulate(args.home, args.port) else 1
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, sqlite3.Error, ValidationError, urllib.error.URLError):
        # Intentionally omit exception text, which could contain sensitive input.
        print("Command failed. Check that state is initialized, the path is private and writable, "
              "the server is running for simulations, and approvals are unexpired. "
              "Init requires a new directory.", file=sys.stderr)
        return 1
    return 0
