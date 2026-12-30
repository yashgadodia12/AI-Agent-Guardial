import pytest

from demo.model import propose
from scripts.check_tracked_files import forbidden
from scripts.verify_isolation import check_container


def test_optional_model_output_is_validated_without_loading_weights():
    class Model:
        def create_chat_completion(self, **kwargs):
            assert kwargs["max_tokens"] == 256
            assert kwargs["messages"][1]["content"] == "fictional note"
            return {"choices": [{"message": {"content": '{"actions":[]}'}}]}

    assert propose(Model(), "fictional note") == {"actions": []}


def test_model_cannot_supply_approval_or_identity_fields():
    class Model:
        def create_chat_completion(self, **kwargs):
            return {"choices": [{"message": {"content": '{"actions":[{"tool":"documents.read","arguments":{},"agent_id":"admin"}]}'}}]}

    with pytest.raises(ValueError):
        propose(Model(), "fictional malicious note")


@pytest.mark.parametrize("path", [".guardian/config.json", "private/agent-token.txt", ".env", "private/.env.local", "private/account.pem", "data/guardian.sqlite3-wal", ".venv/secret", "data/state.db"])
def test_committed_runtime_and_credential_paths_are_rejected(path):
    assert forbidden(path)


@pytest.mark.parametrize("path", ["guardian/api.py", "tests/test_agent.py", ".env.example", "requirements-lock.txt"])
def test_source_and_example_paths_are_not_blanket_ignored(path):
    assert not forbidden(path)


def test_container_verifier_rejects_host_network_before_other_checks():
    with pytest.raises(RuntimeError, match="IP networking"):
        check_container({"HostConfig": {"NetworkMode": "host"}, "Config": {}})
