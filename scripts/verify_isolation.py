"""Host-operator integration check using a unique disposable Compose project.

Requires Docker with Linux containers. Never falls back to host execution.
"""

import json
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(command, *, check=True, timeout=180):
    result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=timeout)
    if check and result.returncode:
        # Only these trusted demo commands are invoked; their output omits tokens.
        print(result.stdout, end="")
        print(result.stderr, end="", file=sys.stderr)
        raise RuntimeError("Docker verification command failed")
    return result


def records(output):
    result = []
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict):
            result.append(event)
    return result


def check_container(container, max_memory=268435456):
    host, config = container["HostConfig"], container["Config"]
    require(host["NetworkMode"] == "none", "IP networking must be disabled")
    require(host["ReadonlyRootfs"] is True, "root filesystem must be read-only")
    require(host["Privileged"] is False and not host.get("CapAdd"), "privileged container")
    require("ALL" in host["CapDrop"], "all capabilities must be dropped")
    require(any(value.startswith("no-new-privileges") for value in host["SecurityOpt"]), "new privileges allowed")
    require(not any("unconfined" in value for value in host["SecurityOpt"]), "default seccomp disabled")
    require(not host.get("PortBindings") and not config.get("ExposedPorts"), "published port")
    require(host.get("PidMode", "") != "host" and host.get("IpcMode") != "host", "host namespaces shared")
    require(config["User"] in {"10001:10001", "10002:10002"}, "unexpected process identity")
    require(0 < host["Memory"] <= max_memory and 0 < host["PidsLimit"] <= 64, "resource limits missing")
    require(host["NanoCpus"] > 0, "CPU limit missing")
    require(all(mount["Type"] in {"volume", "tmpfs"} for mount in container["Mounts"]), "host bind mount present")
    if config["User"] == "10002:10002":
        require(len(container["Mounts"]) == 1, "agent has unexpected mounts")
        mount = container["Mounts"][0]
        require(mount["Destination"] == "/run/guardian" and mount["RW"] is False, "agent channel must be read-only")


def main():
    docker = shutil.which("docker")
    if not docker:
        print("Docker is required. Isolation checks were NOT run; no host fallback.", file=sys.stderr)
        return 2
    project = "guardian-check-" + uuid.uuid4().hex[:12]
    compose = [docker, "compose", "-p", project, "-f", str(ROOT / "compose.yaml")]
    try:
        run([docker, "info"], timeout=30)
        run(compose + ["build"], timeout=900)
        run(compose + ["up", "-d", "--wait", "guardian"], timeout=120)
        run(compose + ["create", "agent"])
        for service in ("guardian", "agent"):
            cid = run(compose + ["ps", "-a", "-q", service]).stdout.strip()
            require(bool(cid), "container missing")
            check_container(json.loads(run([docker, "inspect", cid]).stdout)[0])
        result = run(compose + ["run", "--rm", "--no-deps", "agent"])
        agent_events = records(result.stdout)
        replies = [event for event in agent_events if event.get("event") == "observed_reply"]
        require([event["http_status"] for event in replies] == [200, 403, 200, 403, 403], "scenario results differ")
        require(any(event.get("event") == "complete" for event in agent_events), "agent did not finish")
        probe = run(compose + ["run", "--rm", "--no-deps", "--entrypoint", "/usr/bin/python3", "agent", "-B", "-m", "demo_agent.probe"])
        require(any(event.get("event") == "isolation_checks_passed" for event in records(probe.stdout)), "probe did not finish")
        gateway_events = records(run(compose + ["logs", "--no-log-prefix", "guardian"]).stdout)
        decisions = {event["request_id"]: event for event in gateway_events
                     if event.get("stream") == "enforcement" and event.get("decision") in {"allow", "block", "require_approval"}}
        require(all(reply["request_id"] in decisions for reply in replies), "missing enforcement record")
        require(all(decisions[reply["request_id"]]["decision"] == reply["decision"] for reply in replies), "agent and enforcement disagree")
        require("reserve balance" not in result.stdout + json.dumps(gateway_events), "confidential contents leaked")
        # No restarts/retries/fallbacks when Guardian disappears.
        run(compose + ["stop", "guardian"])
        unavailable = run(compose + ["run", "--rm", "--no-deps", "agent"], check=False)
        attempts = [event for event in records(unavailable.stdout) if event.get("event") == "attempt"]
        require(unavailable.returncode == 2 and len(attempts) == 1, "agent did not fail closed")
        print("PASS: three scenarios, separate correlated logs, filesystem/tool/admin/egress isolation, and unreachable-Guardian refusal")
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        print("FAIL: " + str(error), file=sys.stderr)
        return 1
    finally:
        # Only the random project created by this run, including its fictional token.
        cleanup = run(compose + ["down", "--volumes", "--remove-orphans"], check=False, timeout=60)
        if cleanup.returncode:
            print("Cleanup failed for " + project + "; remove that demo project manually.", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
