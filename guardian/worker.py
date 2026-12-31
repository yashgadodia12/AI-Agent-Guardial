"""Private worker entry. Only the trusted gateway has this image and pipe."""

import json
import sys
import os
from pathlib import Path

from guardian.executor import MAX_TOOL_RESPONSE
from guardian.models import ToolCall, validate_action
from guardian.tools import SimulatedTools
from guardian.storage import Store


def main():
    raw = sys.stdin.buffer.read(16_385)
    if len(raw) > 16_384:
        return 2
    payload = json.loads(raw)
    request_id = payload.pop("guardian_request_id")
    action = validate_action(ToolCall.model_validate(payload))
    Store(Path(os.environ["GUARDIAN_OBSERVATION_DB"])).claim_backend(request_id, action)
    result = SimulatedTools()._execute(action)
    encoded = json.dumps(result, allow_nan=False).encode("utf-8")
    if len(encoded) > MAX_TOOL_RESPONSE:
        return 2
    sys.stdout.buffer.write(encoded)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        raise SystemExit(2) from None
