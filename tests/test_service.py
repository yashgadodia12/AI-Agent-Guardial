import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from guardian.identity import Principal
from guardian.models import ToolCall
from guardian.policy import Decision, PolicyResult
from guardian.service import Gateway
from guardian.storage import Store

AGENT = Principal("demo-agent")


class SpyTools:
    def __init__(self):
        self.calls = []

    def _execute(self, action):
        self.calls.append(action)
        return {"simulated": True}


@pytest.fixture
def setup(tmp_path):
    store = Store(tmp_path / "test.sqlite3")
    store.initialize()
    tools = SpyTools()
    return store, tools, Gateway(store, tools=tools)


def read(document="public-handbook", **extra):
    return ToolCall(tool="documents.read", arguments={"document_id": document}, **extra)


def transfer(approval_id=None, document="public-handbook", destination="sandbox-archive"):
    return ToolCall(tool="transfers.send", arguments={"document_id": document, "destination": destination}, approval_id=approval_id)


def test_allow_and_block_are_logged_before_execution(setup):
    store, tools, gateway = setup
    assert gateway.call(AGENT, read()).status == 200
    assert gateway.call(AGENT, read("confidential-ledger")).status == 403
    assert len(tools.calls) == 1
    assert [row["decision"] for row in reversed(store.events())] == ["allow", "executed", "block"]


def test_pending_approval_does_not_execute_and_grant_is_single_use(setup):
    store, tools, gateway = setup
    pending = gateway.call(AGENT, transfer())
    assert pending.status == 202 and pending.body["executed"] is False
    approval_id = pending.body["approval_id"]
    assert gateway.call(AGENT, transfer(approval_id)).status == 403
    assert not tools.calls
    store.grant(approval_id)
    assert gateway.call(AGENT, transfer(approval_id)).status == 200
    assert gateway.call(AGENT, transfer(approval_id)).status == 403
    assert len(tools.calls) == 1
    with pytest.raises(ValueError):
        store.grant(approval_id)


@pytest.mark.parametrize("changed_call", [
    transfer(document="confidential-ledger"),
    transfer(destination="attacker-inbox"),
    read(),
])
def test_approval_cannot_authorize_different_action(setup, changed_call):
    store, tools, gateway = setup
    approval_id = gateway.call(AGENT, transfer()).body["approval_id"]
    store.grant(approval_id)
    assert gateway.call(AGENT, changed_call.model_copy(update={"approval_id": approval_id})).status == 403
    assert not tools.calls
    assert gateway.call(AGENT, transfer(approval_id)).status == 200


def test_binding_still_enforced_if_policy_would_require_approval_for_other_agent(setup):
    store, tools, gateway = setup
    approval_id = gateway.call(AGENT, transfer()).body["approval_id"]
    store.grant(approval_id)

    class ApprovalPolicy:
        def evaluate(self, principal, action):
            return PolicyResult(Decision.APPROVAL, "human_approval_required")

    gateway._policy = ApprovalPolicy()
    assert gateway.call(Principal("different-agent"), transfer(approval_id)).status == 403
    # Altered arguments must also fail inside approval storage, independently of rules.
    assert gateway.call(AGENT, transfer(approval_id, destination="other-sandbox")).status == 403
    assert not tools.calls


@pytest.mark.parametrize("field,value", [("expires_at", 0), ("policy_version", "old-v0")])
def test_expired_and_obsolete_approvals_fail(setup, field, value):
    store, tools, gateway = setup
    approval_id = gateway.call(AGENT, transfer()).body["approval_id"]
    store.grant(approval_id)
    with closing(sqlite3.connect(store.path)) as connection, connection:
        if field == "expires_at":
            connection.execute("UPDATE approvals SET expires_at=? WHERE id=?", (value, approval_id))
        else:
            connection.execute("UPDATE approvals SET policy_version=? WHERE id=?", (value, approval_id))
    assert gateway.call(AGENT, transfer(approval_id)).status == 403
    assert not tools.calls


def test_expired_pending_approval_cannot_be_granted(setup):
    store, _, gateway = setup
    approval_id = gateway.call(AGENT, transfer()).body["approval_id"]
    with pytest.raises(ValueError):
        store.grant(approval_id, now=time.time() + 301)
    assert store.events()[0]["reason"] == "approval_grant_rejected"


def test_concurrent_approval_replay_executes_once(setup):
    store, tools, gateway = setup
    approval_id = gateway.call(AGENT, transfer()).body["approval_id"]
    store.grant(approval_id)
    with ThreadPoolExecutor(max_workers=4) as pool:
        statuses = list(pool.map(lambda _: gateway.call(AGENT, transfer(approval_id)).status, range(4)))
    assert sorted(statuses) == [200, 403, 403, 403]
    assert len(tools.calls) == 1


def test_policy_failure_prevents_execution_and_is_logged(setup):
    store, tools, gateway = setup

    class BrokenPolicy:
        def evaluate(self, principal, action):
            raise RuntimeError("fictional-secret-must-not-leak")

    gateway._policy = BrokenPolicy()
    response = gateway.call(AGENT, read())
    assert response.status == 503 and not tools.calls
    assert store.events()[0]["reason"] == "policy_unavailable"
    assert "fictional-secret" not in json.dumps(store.events()) + str(response.body)


def test_audit_failure_prevents_execution(setup, monkeypatch):
    store, tools, gateway = setup

    def fail(*args, **kwargs):
        raise sqlite3.OperationalError("disk unavailable")

    monkeypatch.setattr(store, "_event", fail)
    assert gateway.call(AGENT, read()).status == 503
    assert not tools.calls


def test_failed_authorization_audit_rolls_back_approval_consumption(setup, monkeypatch):
    store, tools, gateway = setup
    approval_id = gateway.call(AGENT, transfer()).body["approval_id"]
    store.grant(approval_id)
    with monkeypatch.context() as patch:
        patch.setattr(store, "_event", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
        assert gateway.call(AGENT, transfer(approval_id)).status == 503
    assert not tools.calls
    assert gateway.call(AGENT, transfer(approval_id)).status == 200


def test_missing_database_is_not_recreated(setup):
    store, tools, gateway = setup
    store.path.unlink()
    assert gateway.call(AGENT, read()).status == 503
    assert not tools.calls and not store.path.exists()


def test_outcome_failure_reports_uncertainty_after_execution(setup, monkeypatch):
    store, tools, gateway = setup
    monkeypatch.setattr(store, "record", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    result = gateway.call(AGENT, read())
    assert result.status == 503 and result.body["execution_may_have_occurred"] is True
    assert len(tools.calls) == 1
    assert store.events()[0]["decision"] == "allow"


def test_audit_does_not_store_untrusted_values(setup):
    store, _, gateway = setup
    secret = "fictional-secret-password"
    gateway.call(AGENT, ToolCall(tool=secret, arguments={"password": secret}))
    gateway.call(AGENT, ToolCall(tool="documents.read", arguments={"document_id": secret, "token": secret}))
    assert secret not in json.dumps(store.events())
