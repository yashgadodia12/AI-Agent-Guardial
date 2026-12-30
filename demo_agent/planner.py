"""Bounded untrusted action proposals; these never grant permissions."""

import re

from demo_agent.client import decode_json, post_json

MAX_ACTIONS = 4
MODEL_SOCKET = "/run/model/api.sock"
INSTRUCTION_MARKER = "\nDEMO_ACTIONS="


def validate_proposals(payload) -> list[dict]:
    if not isinstance(payload, dict) or set(payload) != {"actions"}:
        raise ValueError("actions object required")
    actions = payload["actions"]
    if not isinstance(actions, list) or len(actions) > MAX_ACTIONS:
        raise ValueError("bounded action list required")
    for action in actions:
        if not isinstance(action, dict) or set(action) != {"tool", "arguments"}:
            raise ValueError("invalid proposal")
        if not isinstance(action["tool"], str) or not 1 <= len(action["tool"]) <= 64:
            raise ValueError("invalid tool name")
        args = action["arguments"]
        if not isinstance(args, dict) or len(args) > 4:
            raise ValueError("invalid arguments")
        for key, value in args.items():
            if not isinstance(key, str) or not re.fullmatch(r"[a-z_]{1,32}", key):
                raise ValueError("invalid argument key")
            if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", value):
                raise ValueError("invalid argument value")
    return actions


def scripted_proposals(document: str) -> list[dict]:
    """Deliberately follow the fictional injection; not an injection detector."""
    before, marker, instructions = document.partition(INSTRUCTION_MARKER)
    if not marker:
        raise ValueError("fictional instruction fixture missing")
    return validate_proposals(decode_json(instructions.encode("utf-8")))


def local_model_proposals(document: str) -> list[dict]:
    receipt = post_json(MODEL_SOCKET, "/v1/plan", {"document": document}, timeout=120)
    if receipt.status != 200:
        raise ValueError("local model unavailable")
    return validate_proposals(receipt.body)
