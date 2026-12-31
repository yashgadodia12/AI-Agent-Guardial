"""Operator-only: lock the installed dependency closure with PyPI artifact hashes.

Run intentionally after resolving dependencies and reviewing upgrades. This tool
does not run at gateway startup. The hashes trust PyPI's HTTPS release metadata;
they detect changed/download-corrupt artifacts, not a malicious approved release.
"""

import json
import urllib.request
from importlib.metadata import distribution
from pathlib import Path

from packaging.requirements import Requirement


def closure(roots):
    pending, visited, pins = [(root, frozenset()) for root in roots], set(), {}
    while pending:
        name, extras = pending.pop()
        package = distribution(name)
        key = package.metadata["Name"].lower().replace("_", "-")
        if (key, extras) in visited:
            continue
        visited.add((key, extras))
        pins[key] = package.version
        for raw in package.requires or []:
            requirement = Requirement(raw)
            if requirement.marker is None or any(requirement.marker.evaluate({"extra": extra}) for extra in {"", *extras}):
                pending.append((requirement.name, frozenset(requirement.extras)))
    return pins


def lock(pins, cache):
    lines = ["# Reviewed installed versions; verify artifacts with pip --require-hashes.\n"]
    for name, version in sorted(pins.items()):
        if (name, version) not in cache:
            with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=30) as response:
                package = json.load(response)
            cache[name, version] = sorted({entry["digests"]["sha256"] for entry in package["urls"]})
        hashes = cache[name, version]
        if not hashes:
            raise RuntimeError("release has no artifact hashes")
        marker = '; sys_platform == "win32"' if name in {"pywin32", "colorama"} else ""
        lines.append(f"{name}=={version}{marker} \\\n")
        for index, digest in enumerate(hashes):
            lines.append("    --hash=sha256:" + digest + (" \\\n" if index < len(hashes) - 1 else "\n"))
    return "".join(lines)


def main():
    root = Path(__file__).resolve().parents[1]
    cache = {}
    for filename, roots in [
        ("requirements-runtime-lock.txt", ["fastapi", "pydantic", "uvicorn", "mcp"]),
        ("requirements-agent-lock.txt", ["mcp"]),
        ("requirements-lock.txt", ["fastapi", "pydantic", "uvicorn", "mcp", "pytest", "httpx"]),
    ]:
        pins = closure(roots)
        (root / filename).write_text(lock(pins, cache), encoding="utf-8", newline="\n")
        print(f"Locked {len(pins)} packages: {filename}")


if __name__ == "__main__":
    main()
