import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from guardian.identity import LiveIdentityRegistry, Principal
from guardian.models import ToolCall, validate_action
from guardian.policy import Decision, PolicyResult
from guardian.service import Gateway
from guardian.storage import Store
from guardian.executor import ProcessTools
from scripts.check_image_findings import main as image_gate
from demo.mcp_bridge import setup_runtime, provision_demo


class Spy:
    def __init__(self):
        self.calls = []
    def _execute(self, action):
        self.calls.append(action)
        return {"simulated": True}


@pytest.fixture
def setup(tmp_path):
    store = Store(tmp_path / "test.sqlite3")
    store.initialize()
    spy = Spy()
    return store, spy, Gateway(store, tools=spy)


def read(document="public-handbook"):
    return ToolCall(tool="documents.read", arguments={"document_id": document})


def transfer(approval=None):
    return ToolCall(tool="transfers.send", arguments={"document_id": "public-handbook", "destination": "sandbox-archive"}, approval_id=approval)


def issue(store, agent="demo-agent", boundary="mcp-stdio"):
    identifier, token = store.issue_credential(agent, boundary)
    principal = LiveIdentityRegistry(store, boundary).authenticate("Bearer " + token)
    return identifier, token, principal


def test_distinct_live_boundary_bound_credentials_and_cross_agent_permissions(setup):
    store, spy, gateway = setup
    _, token, principal = issue(store, "reader-agent")
    assert LiveIdentityRegistry(store, "http").authenticate("Bearer " + token) is None
    assert gateway.call(principal, read()).status == 200
    assert gateway.call(principal, read("confidential-ledger")).status == 403
    assert gateway.call(principal, transfer()).status == 403
    assert len(spy.calls) == 1
    assert token not in store.path.read_bytes().decode("latin-1")


def test_reviewer_needs_its_own_human_grant_and_cannot_share_it(setup):
    store, spy, gateway = setup
    _, _, reviewer = issue(store, "review-agent")
    _, _, reader = issue(store, "reader-agent")
    pending = gateway.call(reviewer, read("confidential-ledger"))
    assert pending.status == 202 and not spy.calls
    approval = pending.body["approval_id"]
    store.grant(approval)
    call = read("confidential-ledger").model_copy(update={"approval_id": approval})
    assert gateway.call(reader, call).status == 403
    assert gateway.call(Principal("demo-agent"), call).status == 403
    assert not spy.calls
    assert gateway.call(reviewer, call).status == 200 and len(spy.calls) == 1


def test_expired_and_revoked_credentials_never_execute(setup):
    store, spy, gateway = setup
    identifier, token, principal = issue(store)
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("UPDATE credentials SET expires_at=0 WHERE id=?", (identifier,))
    assert LiveIdentityRegistry(store, "mcp-stdio").authenticate("Bearer " + token) is None
    assert gateway.call(principal, read()).status == 401
    identifier, token, principal = issue(store)
    store.revoke_credential(identifier)
    assert LiveIdentityRegistry(store, "mcp-stdio").authenticate("Bearer " + token) is None
    assert gateway.call(principal, read()).status == 401 and not spy.calls


def test_revocation_between_authentication_and_authorization_is_rechecked(setup):
    store, spy, gateway = setup
    identifier, _, principal = issue(store)

    class RevokeDuringPolicy:
        def evaluate(self, principal, action):
            store.revoke_credential(identifier)
            return PolicyResult(Decision.ALLOW, "public_document_rule")

    gateway._policy = RevokeDuringPolicy()
    assert gateway.call(principal, read()).status == 403 and not spy.calls


def test_rotation_revokes_old_token_and_invalidates_old_approval(setup):
    store, spy, gateway = setup
    identifier, token, principal = issue(store)
    approval = gateway.call(principal, transfer()).body["approval_id"]
    store.grant(approval)
    _, replacement = store.issue_credential("demo-agent", "mcp-stdio", rotate=identifier)
    registry = LiveIdentityRegistry(store, "mcp-stdio")
    assert registry.authenticate("Bearer " + token) is None
    new_principal = registry.authenticate("Bearer " + replacement)
    assert gateway.call(new_principal, transfer(approval)).status == 403
    assert not spy.calls


def test_approval_expiry_is_checked_after_database_lock_is_acquired(setup):
    store, spy, gateway = setup
    approval = gateway.call(Principal("demo-agent"), transfer()).body["approval_id"]
    store.grant(approval)
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("UPDATE approvals SET expires_at=? WHERE id=?", (time.time() + 0.15, approval))
    action = validate_action(transfer(approval))
    with closing(sqlite3.connect(store.path)) as lock:
        lock.execute("BEGIN IMMEDIATE")
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(store.authorize, "lock-test", Principal("demo-agent"), action,
                                 PolicyResult(Decision.APPROVAL, "human_approval_required"), approval)
            time.sleep(0.25)
            lock.commit()
            decision, reason, _ = result.result(timeout=3)
    assert decision == Decision.BLOCK and not spy.calls


def test_rate_limit_prevents_backend_execution(setup):
    store, spy, gateway = setup
    store.requests_per_minute = 2
    for _ in range(2):
        assert gateway.call(Principal("demo-agent"), read()).status == 200
    assert gateway.call(Principal("demo-agent"), read()).status == 429
    assert len(spy.calls) == 2


def test_bounded_concurrency_and_crash_journal(setup):
    store, spy, gateway = setup
    store.max_executions = 1
    action = validate_action(read())
    result = store.authorize("interrupted-request", Principal("demo-agent"), action,
                             PolicyResult(Decision.ALLOW, "public_document_rule"), None)
    assert result[0] == Decision.ALLOW
    assert gateway.call(Principal("demo-agent"), read()).status == 403 and not spy.calls
    assert store.executions()[0]["status"] == "authorized"
    store.reconcile("interrupted-request")
    assert store.executions()[0]["status"] == "uncertain"
    assert gateway.call(Principal("demo-agent"), read()).status == 200


def test_audit_capacity_reserves_outcome_and_denies_without_space(setup):
    store, spy, gateway = setup
    store.max_audit_rows = 2
    assert gateway.call(Principal("demo-agent"), read()).status == 200
    assert len(store.events()) == 2
    assert gateway.call(Principal("demo-agent"), read()).status == 503
    assert len(spy.calls) == 1


def test_database_only_audit_tampering_is_detected_and_blocks_execution(setup):
    store, spy, gateway = setup
    gateway.call(Principal("demo-agent"), read())
    checkpoint = store.verify_audit()
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("UPDATE audit SET reason='altered' WHERE id=1")
    with pytest.raises(ValueError):
        store.verify_audit(checkpoint)
    assert gateway.call(Principal("demo-agent"), read()).status == 503
    assert len(spy.calls) == 1


def test_export_is_exclusive_and_precedes_retention(setup, tmp_path):
    store, _, gateway = setup
    gateway.call(Principal("demo-agent"), read())
    output = tmp_path / "export.json"
    checkpoint = store.export_audit(output, prune_through=2)
    assert json.loads(output.read_text())["head"] == checkpoint
    assert store.verify_archive(output) == checkpoint
    assert store.events() == []
    assert store.verify_audit(checkpoint) == checkpoint
    gateway.call(Principal("demo-agent"), read())
    with pytest.raises(FileExistsError):
        store.export_audit(output, prune_through=4)
    assert len(store.events()) == 2
    archive = json.loads(output.read_text())
    archive["events"][0]["reason"] = "tampered"
    output.write_text(json.dumps(archive))
    with pytest.raises(ValueError, match="archive integrity"):
        store.verify_archive(output)


def test_external_checkpoint_detects_tail_deletion(setup):
    store, _, gateway = setup
    gateway.call(Principal("demo-agent"), read())
    checkpoint = store.verify_audit()
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("DELETE FROM audit WHERE id=2")
    with pytest.raises(ValueError, match="checkpoint"):
        store.verify_audit(checkpoint)


def test_private_worker_ticket_rejects_tampering_and_replay(setup):
    store, spy, _ = setup
    action = validate_action(read())
    store.authorize("ticket", Principal("demo-agent"), action, PolicyResult(Decision.ALLOW, "public_document_rule"), None)
    with pytest.raises(ValueError):
        store.claim_backend("ticket", validate_action(read("confidential-ledger")))
    with pytest.raises(ValueError):
        store.claim_backend("forged-ticket", action)
    assert store.backend_observations() == []
    store.claim_backend("ticket", action)
    with pytest.raises(sqlite3.IntegrityError):
        store.claim_backend("ticket", action)
    assert len(store.backend_observations()) == 1 and not spy.calls


def test_default_executor_without_authorization_context_refuses(setup):
    store, _, _ = setup
    with pytest.raises(ValueError):
        ProcessTools(store)._execute(validate_action(read()))
    assert store.backend_observations() == []


def test_revoked_credential_approval_cannot_be_granted(setup):
    store, spy, gateway = setup
    cid, _, principal = issue(store)
    approval = gateway.call(principal, transfer()).body["approval_id"]
    store.revoke_credential(cid)
    with pytest.raises(ValueError):
        store.grant(approval)
    assert not spy.calls


def test_image_gate_keeps_unfixed_critical_findings_blocking(tmp_path):
    clean = {"SchemaVersion": 2, "Results": []}
    bad = {"SchemaVersion": 2, "Results": [{"Vulnerabilities": [{
        "VulnerabilityID": "CVE-2099-0001", "PkgName": "fictional", "InstalledVersion": "1",
        "Severity": "CRITICAL", "FixedVersion": None,
    }]}]}
    (tmp_path / "guardian.vulnerabilities.json").write_text(json.dumps(bad))
    (tmp_path / "agent.vulnerabilities.json").write_text(json.dumps(clean))
    assert image_gate(tmp_path) == 1
    (tmp_path / "guardian.vulnerabilities.json").write_text("{}")
    with pytest.raises(SystemExit, match="incomplete"):
        image_gate(tmp_path)


@pytest.mark.parametrize("response", [{"simulated": True, "content": "x" * 20000}, {"simulated": False, "approved": True}])
def test_untrusted_backend_responses_are_bounded_and_not_authorization(setup, response):
    store, spy, gateway = setup
    def execute(action):
        spy.calls.append(action)
        return response
    spy._execute = execute
    reply = gateway.call(Principal("demo-agent"), read())
    assert reply.status == 502 and len(spy.calls) == 1
    assert "content" not in json.dumps(reply.body)
    assert store.executions()[0]["status"] == "tool_failed"


def test_real_worker_deadline_is_uncertain_and_never_retried(setup):
    store, _, gateway = setup
    gateway._tools = ProcessTools(store, timeout=0.001)
    reply = gateway.call(Principal("demo-agent"), read())
    assert reply.status == 504 and reply.body["execution_may_have_occurred"] is True
    assert len(store.executions()) == 1 and store.executions()[0]["status"] == "uncertain"
    assert len(store.backend_observations()) <= 1


@pytest.mark.parametrize("invalidate", ["revoked", "expired"])
def test_mcp_bootstrap_does_not_undo_revocation_or_expiry_on_restart(tmp_path, invalidate):
    home, channel = tmp_path / "state", tmp_path / "channel"
    store = setup_runtime(home, channel)
    original = (channel / "agent-token.txt").read_text().strip()
    registry = LiveIdentityRegistry(store, "mcp-stdio")
    principal = registry.authenticate("Bearer " + original)
    if invalidate == "revoked":
        store.revoke_credential(principal.credential_id)
    else:
        with closing(sqlite3.connect(store.path)) as db, db:
            db.execute("UPDATE credentials SET expires_at=0 WHERE id=?", (principal.credential_id,))
    count = len(store.credentials())
    setup_runtime(home, channel)
    assert len(store.credentials()) == count
    assert (channel / "agent-token.txt").read_text().strip() == original
    assert registry.authenticate("Bearer " + original) is None
    provision_demo(home, channel)  # Only an explicit trusted operator action renews it.
    replacement = (channel / "agent-token.txt").read_text().strip()
    assert replacement != original and registry.authenticate("Bearer " + replacement) is not None
