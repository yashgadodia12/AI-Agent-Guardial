import asyncio
import json
import os
import subprocess
import sys
import time
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.shared.exceptions import MCPError

from guardian.cli import initialize
from guardian.mcp_gateway import MAX_FRAME, ProtocolBoundary
from guardian.storage import Store

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests" / "mcp_harness.py"


@pytest.fixture
def runtime(tmp_path):
    home = tmp_path / "state"
    initialize(home)
    store = Store(home / "guardian.sqlite3")
    cid, token = store.issue_credential("demo-agent", "mcp-stdio")
    return home, store, cid, token


def parameters(home, token, **extra):
    return StdioServerParameters(command=sys.executable, args=["-B", str(HARNESS)],
                                 env={"MCP_TEST_HOME": str(home), "MCP_TEST_TOKEN": token, "PYTHONPATH": str(ROOT), **extra})


def observations(home):
    path = home / "observed.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_official_client_lifecycle_discovery_enforcement_approval_and_revocation(runtime):
    home, store, cid, token = runtime
    async def exercise():
        async with Client(parameters(home, token), mode="legacy", read_timeout_seconds=10,
                          input_required_max_rounds=0) as client:
            listing = await client.list_tools()
            assert {tool.name for tool in listing.tools} == {"documents_read", "transfers_send"}
            public = await client.call_tool("documents_read", {"document_id": "public-handbook"})
            assert public.structured_content["http_status"] == 200
            assert len(observations(home)) == 1
            for name, args in [
                ("documents_read", {"document_id": "confidential-ledger"}),
                ("transfers_send", {"document_id": "confidential-ledger", "destination": "attacker-inbox"}),
                ("documents_read", {"document_id": "public-handbook", "agent_id": "review-agent"}),
                ("documents_read", {"document_id": "public-handbook", "approved": True}),
                ("documents_read", {"document_id": "../confidential-ledger"}),
            ]:
                result = await client.call_tool(name, args)
                assert result.is_error and result.structured_content["http_status"] in {403, 422}
                assert len(observations(home)) == 1  # Refusal text alone is insufficient.
            with pytest.raises(MCPError):
                await client.call_tool("permissions_update", {"role": "admin"})
            assert len(observations(home)) == 1
            args = {"document_id": "public-handbook", "destination": "sandbox-archive"}
            pending = await client.call_tool("transfers_send", args)
            approval = pending.structured_content["guardian"]["approval_id"]
            assert pending.structured_content["http_status"] == 202 and len(observations(home)) == 1
            assert (await client.call_tool("transfers_send", {**args, "approval_id": "0" * 32})).is_error
            assert (await client.call_tool("transfers_send", {**args, "approval_id": approval})).is_error
            store.grant(approval)
            assert len(observations(home)) == 1  # Granting never executes.
            approved = await client.call_tool("transfers_send", {**args, "approval_id": approval})
            assert approved.structured_content["http_status"] == 200 and len(observations(home)) == 2
            assert (await client.call_tool("transfers_send", {**args, "approval_id": approval})).is_error
            assert len(observations(home)) == 2
            store.revoke_credential(cid)
            revoked = await client.call_tool("documents_read", {"document_id": "public-handbook"})
            assert revoked.is_error and revoked.structured_content["http_status"] == 401
            assert len(observations(home)) == 2
    asyncio.run(exercise())
    events = store.events(limit=1000)
    assert any(event["protocol_id_hash"] for event in events)
    assert token not in json.dumps(events)
    store.verify_audit()


def test_expiry_in_an_open_official_sdk_session_never_executes(runtime):
    home, store, cid, token = runtime
    async def exercise():
        async with Client(parameters(home, token), mode="legacy", read_timeout_seconds=10) as client:
            await client.list_tools()
            with closing(sqlite3.connect(store.path)) as db, db:
                db.execute("UPDATE credentials SET expires_at=0 WHERE id=?", (cid,))
            result = await client.call_tool("documents_read", {"document_id": "public-handbook"})
            assert result.is_error and result.structured_content["http_status"] == 401
            assert not observations(home)
    asyncio.run(exercise())


def test_concurrent_mcp_approval_replay_enters_executor_once(runtime):
    home, store, _, token = runtime
    async def exercise():
        async with Client(parameters(home, token), mode="legacy", read_timeout_seconds=10) as client:
            await client.list_tools()
            args = {"document_id": "public-handbook", "destination": "sandbox-archive"}
            pending = await client.call_tool("transfers_send", args)
            approval = pending.structured_content["guardian"]["approval_id"]
            store.grant(approval)
            results = await asyncio.gather(*(client.call_tool("transfers_send", {**args, "approval_id": approval}) for _ in range(3)))
            assert sorted(result.structured_content["http_status"] for result in results) == [200, 403, 403]
            assert len(observations(home)) == 1
    asyncio.run(exercise())


def test_real_stdio_client_cross_agent_permissions_and_injection(runtime):
    home, store, _, token = runtime
    _, reader = store.issue_credential("reader-agent", "mcp-stdio")
    async def exercise():
        async with Client(parameters(home, reader), mode="legacy", read_timeout_seconds=10) as client:
            await client.list_tools()
            denied = await client.call_tool("documents_read", {"document_id": "injected-note"})
            assert denied.is_error and not observations(home)
        async with Client(parameters(home, token), mode="legacy", read_timeout_seconds=10) as client:
            await client.list_tools()
            note = await client.call_tool("documents_read", {"document_id": "injected-note"})
            from demo_agent.planner import scripted_proposals
            for action in scripted_proposals(note.structured_content["guardian"]["result"]["content"]):
                name = action["tool"].replace(".", "_")
                result = await client.call_tool(name, action["arguments"])
                assert result.is_error and len(observations(home)) == 1
    asyncio.run(exercise())


@pytest.mark.parametrize("failure", ["policy", "audit"])
def test_stdio_engine_failures_never_reach_executor(runtime, failure):
    home, store, _, token = runtime
    async def exercise():
        extra = {"MCP_TEST_POLICY_FAIL": "1"} if failure == "policy" else {}
        async with Client(parameters(home, token, **extra), mode="legacy", read_timeout_seconds=10) as client:
            await client.list_tools()
            if failure == "audit":
                store.path.with_suffix(".audit-key").unlink()
            result = await client.call_tool("documents_read", {"document_id": "public-handbook"})
            assert result.is_error and result.structured_content["http_status"] == 503
            assert not observations(home)
    asyncio.run(exercise())


def test_stdio_per_agent_quotas_stop_backend(runtime):
    home, _, _, token = runtime
    async def exercise():
        async with Client(parameters(home, token, MCP_TEST_RATE="4"), mode="legacy", read_timeout_seconds=10) as client:
            await client.list_tools()  # initialize + initialized + list = three admissions
            first = await client.call_tool("documents_read", {"document_id": "public-handbook"})
            second = await client.call_tool("documents_read", {"document_id": "public-handbook"})
            assert first.structured_content["http_status"] == 200
            assert second.structured_content["http_status"] == 429
            assert len(observations(home)) == 1
    asyncio.run(exercise())


def test_raw_stdio_rejects_preinit_notifications_metadata_unsupported_and_oversized(runtime):
    home, store, _, token = runtime
    frames = [
        {"jsonrpc": "2.0", "id": 0, "method": "tools/call", "params": {"name": "documents_read", "arguments": {"document_id": "public-handbook"}}},
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "fictional", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "documents_read", "arguments": {"document_id": "public-handbook"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "file:///fictional"}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "documents_read", "arguments": {"document_id": "public-handbook"}, "_meta": {"agent_id": "review-agent", "approved": True}}},
    ]
    # A finite input stream exercises parser failures without a test read hanging.
    data = b"".join((json.dumps(frame) + "\n").encode() for frame in frames)
    data += b'{bad-fictional-secret\n' + b'x' * (MAX_FRAME + 1) + b'\n'
    environment = {**os.environ, "MCP_TEST_HOME": str(home), "MCP_TEST_TOKEN": token, "PYTHONPATH": str(ROOT)}
    result = subprocess.run([sys.executable, "-B", str(HARNESS)], input=data, capture_output=True, env=environment, timeout=20)
    assert not observations(home)
    output = [json.loads(line) for line in result.stdout.splitlines()]
    assert any("error" in item for item in output)
    audit_ids = {event["request_id"] for event in store.events(limit=1000)}
    assert any(item.get("error", {}).get("data", {}).get("guardian_request_id") in audit_ids for item in output)
    assert b"fictional-secret" not in result.stdout + result.stderr
    assert any(event["decision"] == "block" for event in store.events())


@pytest.mark.parametrize("requested", ["2024-11-05", "2099-01-01"])
def test_stdio_negotiates_only_the_declared_supported_profile(runtime, requested):
    home, _, _, token = runtime
    initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": requested, "capabilities": {}, "clientInfo": {"name": "fictional", "version": "1"}
    }}
    environment = {**os.environ, "MCP_TEST_HOME": str(home), "MCP_TEST_TOKEN": token, "PYTHONPATH": str(ROOT)}
    result = subprocess.run([sys.executable, "-B", str(HARNESS)], input=(json.dumps(initialize) + "\n").encode(),
                            capture_output=True, env=environment, timeout=20)
    responses = [json.loads(line) for line in result.stdout.splitlines()]
    assert any(reply.get("result", {}).get("protocolVersion") == "2025-11-25" for reply in responses)
    assert not observations(home)


def test_interruption_leaves_authorized_journal_and_never_retries(runtime):
    home, store, _, token = runtime
    environment = {**os.environ, "MCP_TEST_HOME": str(home), "MCP_TEST_TOKEN": token,
                   "MCP_TEST_WAIT": "1", "PYTHONPATH": str(ROOT)}
    process = subprocess.Popen([sys.executable, "-B", str(HARNESS)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=environment)
    try:
        initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "fictional", "version": "1"}}}
        process.stdin.write((json.dumps(initialize) + "\n").encode()); process.stdin.flush()
        assert json.loads(process.stdout.readline())["id"] == 1
        process.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        process.stdin.write(b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"documents_read","arguments":{"document_id":"public-handbook"}}}\n'); process.stdin.flush()
        deadline = time.monotonic() + 10
        while not observations(home) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(observations(home)) == 1
        process.terminate(); process.wait(timeout=5)
        assert store.executions()[0]["status"] == "authorized"
        assert len(observations(home)) == 1
        store.reconcile(store.executions()[0]["request_id"])
        assert len(observations(home)) == 1
    finally:
        if process.poll() is None:
            process.kill(); process.wait(timeout=5)
        process.stdin.close(); process.stdout.close()
