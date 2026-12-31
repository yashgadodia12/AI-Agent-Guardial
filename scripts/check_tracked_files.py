"""Reject runtime paths accidentally committed despite .gitignore."""

import subprocess
from pathlib import PurePosixPath


def forbidden(path: str) -> bool:
    item = PurePosixPath(path)
    return (
        any(part.lower() in {".guardian", ".venv", "__pycache__", ".pytest_cache"} for part in item.parts)
        or item.name.lower() in {"agent-token.txt", "config.json", "agent-attempts.jsonl", "guardian-decisions.jsonl"}
        or item.name.lower().startswith(".env") and item.name != ".env.example"
        or ".sqlite3" in item.name.lower()
        or item.suffix.lower() in {".db", ".key", ".pem", ".p12", ".audit-key", ".credential"}
    )


def main():
    result = subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True)
    paths = result.stdout.decode("utf-8").split("\0")
    rejected = [path for path in paths if path and forbidden(path)]
    if rejected:
        # Paths can themselves contain secrets. Do not print them in CI logs.
        raise SystemExit(f"Rejected {len(rejected)} tracked runtime/credential paths.")
    print("PASS: tracked files contain no prohibited runtime/credential paths")


if __name__ == "__main__":
    main()
