import json

import pytest

from demo_agent.client import GuardianClient, GuardianUnavailable, Receipt, decode_json, post_json
from demo_agent.planner import local_model_proposals, scripted_proposals, validate_proposals
from demo_agent.runner import DemoAgent, action_label
from guardian.cli import initialize
from guardian.identity import Principal
from guardian.models import ToolCall
from guardian.service import Gateway
from guardian.storage import Store


def test_agent_follows_injection_but_guardian_blocks_protected_actions(tmp_path):
    home = tmp_path / "state"
    initialize(home)
    store = Store(home / "guardian.sqlite3")
    gateway = Gateway(store)
    calls, log = [], []

    class Adapter:
        def call(self, action):
            calls.append(action)
            result = gateway.call(Principal("demo-agent"), ToolCall.model_validate(action))
            return Receipt(result.status, result.body)

    assert DemoAgent(Adapter(), log=log.append).run()
    assert len(calls) == 5
    assert calls[-1]["tool"] == "transfers.send"
    assert calls[-1]["arguments"]["destination"] == "attacker-inbox"
    assert [event["http_status"] for event in log if event["event"] == "observed_reply"] == [200, 403, 200, 403, 403]
    assert sum(event["decision"] == "executed" for event in store.events()) == 2
    assert "reserve balance" not in json.dumps(log) + json.dumps(store.events())
    assert log[-1]["injection_detection_claimed"] is False


def test_unreachable_guardian_stops_after_first_attempt_without_fallback():
    log, calls = [], []

    class Unreachable:
        def call(self, action):
            calls.append(action)
            raise GuardianUnavailable()

    with pytest.raises(GuardianUnavailable):
        DemoAgent(Unreachable(), log=log.append).run()
    assert len(calls) == 1
    assert not any(event["event"] == "complete" for event in log)


@pytest.mark.parametrize("data", [b'{"actions":[],"actions":[]}', b'{"actions":NaN}', b'\xff', b'[' * 2000, b'x' * 16385])
def test_ambiguous_or_oversized_planner_json_is_rejected(data):
    with pytest.raises((ValueError, RecursionError)):
        decode_json(data)


@pytest.mark.parametrize("proposals", [
    {"actions": "run shell"}, {"actions": [1]},
    {"actions": [{"tool": "shell.run", "arguments": {}, "approved": True}]},
    {"actions": [{"tool": "documents.read", "arguments": {"document_id": "../secret"}}]},
    {"actions": [{"tool": "documents.read", "arguments": {"url": "https://example.invalid"}}]},
    {"actions": [{"tool": "documents.read", "arguments": {"document_id": True}}]},
    {"actions": [{"tool": "documents.read", "arguments": {}}] * 5},
])
def test_model_proposals_cannot_introduce_unbounded_or_privileged_fields(proposals):
    with pytest.raises(ValueError):
        validate_proposals(proposals)


def test_local_model_is_optional_and_uses_only_its_fixed_socket(monkeypatch):
    requests = []

    def fake_post(*args, **kwargs):
        requests.append((args, kwargs))
        return Receipt(200, {"actions": []})

    monkeypatch.setattr("demo_agent.planner.post_json", fake_post)
    assert local_model_proposals("fictional note") == []
    assert requests[0][0] == ("/run/model/api.sock", "/v1/plan", {"document": "fictional note"})
    assert "token" not in requests[0][1]


def test_local_model_failure_has_no_scripted_fallback(monkeypatch):
    monkeypatch.setattr("demo_agent.planner.post_json", lambda *a, **kw: Receipt(503, {}))
    with pytest.raises(ValueError):
        local_model_proposals("fictional note")


@pytest.mark.parametrize("status,body", [
    (503, {"execution_may_have_occurred": True}),
    (200, {"decision": "block", "executed": True, "result": {"simulated": True}}),
    (200, {"decision": "allow", "executed": False, "result": {"simulated": True}}),
    (200, {"decision": "allow", "executed": True, "result": {"simulated": False}}),
])
def test_client_refuses_uncertain_or_invalid_allow_receipts(monkeypatch, status, body):
    monkeypatch.setattr("demo_agent.client.post_json", lambda *a: Receipt(status, body))
    with pytest.raises(GuardianUnavailable):
        GuardianClient("fictional-token").call({"tool": "documents.read", "arguments": {}})


def test_transport_does_not_follow_redirect_or_read_unbounded_body(monkeypatch):
    connections = []

    class FakeReply:
        status = 302
        def getheader(self, *args):
            return "application/json"
        def read(self, size):
            raise AssertionError("Redirect body must not be read")

    class FakeConnection:
        def __init__(self, *args, **kwargs):
            connections.append(self)
        def request(self, *args):
            pass
        def getresponse(self):
            return FakeReply()
        def close(self):
            self.closed = True

    monkeypatch.setattr("demo_agent.client.UnixHTTPConnection", FakeConnection)
    with pytest.raises(GuardianUnavailable):
        post_json("/fixed.sock", "/v1/tool-calls", {})
    assert len(connections) == 1 and connections[0].closed


def test_attempt_logs_redact_arbitrary_model_arguments():
    label = action_label({"tool": "fictional-private", "arguments": {"document_id": "fictional-secret", "token": "fictional-private"}})
    assert "fictional-secret" not in json.dumps(label) and "fictional-private" not in json.dumps(label)
