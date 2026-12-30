import asyncio
import json

import httpx

from guardian.api import create_app
from guardian.cli import initialize
from guardian.identity import Principal
from guardian.models import ToolCall
from guardian.policy import Decision, PolicyResult
from guardian.service import Gateway
from guardian.storage import MAX_OUTSTANDING_APPROVALS_PER_AGENT, Store


def test_slow_request_body_times_out_before_execution(tmp_path, monkeypatch):
    home = tmp_path / "runtime"
    initialize(home)
    app = create_app(home)
    token = (home / "agent-token.txt").read_text().strip()
    monkeypatch.setattr("guardian.api.BODY_READ_TIMEOUT_SECONDS", 0.01)
    calls = []
    monkeypatch.setattr(app.state.gateway._tools, "_execute", lambda action: calls.append(action))

    async def exercise():
        async def body():
            yield b'{"tool":'
            await asyncio.sleep(0.1)
            yield b'"documents.read","arguments":{"document_id":"public-handbook"}}'

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
            return await client.post("/v1/tool-calls", content=body(), headers={
                "Authorization": f"Bearer {token}", "Content-Type": "application/json"
            })

    result = asyncio.run(exercise())
    assert result.status_code == 408 and not calls
    assert Store(home / "guardian.sqlite3").events()[0]["reason"] == "request_body_timeout"


def test_repeated_pending_requests_reuse_approval_without_extending_expiry(tmp_path):
    store = Store(tmp_path / "test.sqlite3")
    store.initialize()
    gateway = Gateway(store)
    call = ToolCall(tool="transfers.send", arguments={"document_id": "public-handbook", "destination": "sandbox-archive"})
    first = gateway.call(Principal("demo-agent"), call)
    expiry = store.approvals()[0]["expires_at"]
    second = gateway.call(Principal("demo-agent"), call)
    assert first.body["approval_id"] == second.body["approval_id"]
    assert len(store.approvals()) == 1 and store.approvals()[0]["expires_at"] == expiry
    assert len(store.events()) == 2


def test_outstanding_approval_limit_fails_closed(tmp_path):
    class BroadApprovalPolicy:
        def evaluate(self, principal, action):
            return PolicyResult(Decision.APPROVAL, "human_approval_required")

    class NoExecution:
        def _execute(self, action):
            raise AssertionError("Pending requests must never execute")

    store = Store(tmp_path / "test.sqlite3")
    store.initialize()
    gateway = Gateway(store, policy=BroadApprovalPolicy(), tools=NoExecution())
    for index in range(MAX_OUTSTANDING_APPROVALS_PER_AGENT):
        result = gateway.call(Principal("demo-agent"), ToolCall(tool="documents.read", arguments={"document_id": f"fictional-{index}"}))
        assert result.status == 202
    result = gateway.call(Principal("demo-agent"), ToolCall(tool="documents.read", arguments={"document_id": "over-limit"}))
    assert result.status == 403 and result.body["reason"] == "approval_capacity_reached"
    assert len(store.approvals()) == MAX_OUTSTANDING_APPROVALS_PER_AGENT


def test_approval_request_failure_never_logs_arguments_or_credential(tmp_path):
    home = tmp_path / "runtime"
    initialize(home)
    store = Store(home / "guardian.sqlite3")
    gateway = Gateway(store)
    gateway.call(Principal("demo-agent"), ToolCall(tool="documents.read", arguments={"document_id": "fictional-secret", "api_key": "fictional-private"}))
    audit = json.dumps(store.events())
    assert "fictional-private" not in audit and "fictional-secret" not in audit
