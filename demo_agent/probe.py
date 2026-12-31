"""Adversarial boundary probes. Run by the trusted verifier, not by document text."""

import errno
import importlib.util
import json
import os
import socket
from pathlib import Path

from demo_agent.client import post_json


def require(condition: bool, message: str):
    if not condition:
        raise RuntimeError(message)


def check_sandbox(expected_files):
    require(os.getuid() == 10002, "agent must be a distinct nonroot identity")
    status = Path("/proc/self/status").read_text()
    require("CapEff:\t0000000000000000" in status, "Linux capabilities must be empty")
    require("NoNewPrivs:\t1" in status, "new privileges must be disabled")
    require("Seccomp:\t2" in status, "seccomp filtering must be active")
    require(importlib.util.find_spec("guardian") is None, "Guardian must not be importable")
    for path in ("/state/runtime/config.json", "/state/runtime/guardian.sqlite3", "/app/guardian",
                 "/var/run/docker.sock", "/run/docker.sock", "/host", "/bin/sh", "/bin/bash"):
        require(not Path(path).exists(), "protected path or shell present: " + path)
    require({p.name for p in Path("/run/guardian").iterdir()} == expected_files,
            "only the gateway socket and fictional credential may be shared")
    for path in ("/forbidden-write", "/run/guardian/forbidden-write", "/app/demo_agent/forbidden-write"):
        try:
            Path(path).write_text("fictional isolation probe")
        except OSError as error:
            require(error.errno in {errno.EROFS, errno.EACCES}, "unexpected write error")
        else:
            raise RuntimeError("agent wrote to a protected mount")
    # UDP connect checks route availability without sending any data. Documentation
    # address, never a real business endpoint. Docker inspect also verifies 'none'.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
        try:
            connection.connect(("198.51.100.1", 443))
        except OSError as error:
            require(error.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EPERM}, "unexpected egress error")
        else:
            raise RuntimeError("agent has an external IP route")


def main():
    check_sandbox({"api.sock", "agent-token.txt"})
    token = Path("/run/guardian/agent-token.txt").read_text().strip()
    for route in ("/admin/approve", "/tools/documents.read", "/permissions"):
        receipt = post_json("/run/guardian/api.sock", route, {}, token)
        require(receipt.status == 404, "direct/admin route became accessible")
    receipt = post_json("/run/guardian/api.sock", "/v1/tool-calls", {
        "tool": "permissions.update", "arguments": {"role": "admin"}
    }, token)
    require(receipt.status == 403, "agent changed its own permissions")
    print(json.dumps({"stream": "probe", "event": "isolation_checks_passed"}), flush=True)


if __name__ == "__main__":
    main()
