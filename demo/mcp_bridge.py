"""Trusted, bounded Unix carrier for the fixed Guardian stdio subprocess.

An agent supplies bytes and its synthetic credential, never executable names or
arguments. The Docker API and host filesystem are not available to this bridge.
"""

import asyncio
import json
import os
import signal
import sys
import uuid
from pathlib import Path

from guardian.cli import initialize
from guardian.identity import LiveIdentityRegistry
from guardian.storage import Store

HOME = Path("/state/runtime")
CHANNEL = Path("/run/guardian")
SOCKET = CHANNEL / "mcp.sock"
active = 0


def provision_demo(home=HOME, channel=CHANNEL):
    """Explicit trusted operator issuance/rotation, never triggered by an MCP call."""
    store = Store(home / "guardian.sqlite3")
    store.verify_audit()
    channel.mkdir(exist_ok=True)
    token_file = channel / "agent-token.txt"
    registry = LiveIdentityRegistry(store, "mcp-stdio")
    existing = token_file.read_text().strip() if token_file.exists() else ""
    principal = registry.authenticate("Bearer " + existing) if existing else None
    rotate = principal.credential_id if principal and principal.agent_id == "demo-agent" else None
    identifier, token = store.issue_credential("demo-agent", "mcp-stdio", rotate=rotate)
    temporary = channel / "token.new"
    if temporary.exists():
        temporary.chmod(0o600)
        temporary.unlink()
    temporary.write_text(token + "\n", encoding="ascii")
    temporary.chmod(0o444)
    if os.name == "nt" and token_file.exists():
        token_file.chmod(0o600)  # Windows readonly replacement; Linux client mount stays RO.
    temporary.replace(token_file)
    return identifier


def setup_runtime(home=HOME, channel=CHANNEL):
    fresh = not home.exists()
    if fresh:
        initialize(home)
    store = Store(home / "guardian.sqlite3")
    store.verify_audit()
    channel.mkdir(exist_ok=True)
    if fresh:
        provision_demo(home, channel)
    # Existing state never implicitly reissues expired/revoked/missing credentials.
    return store


async def main():
    if not Path("/.dockerenv").exists():
        raise RuntimeError("Container required")
    store = setup_runtime()
    registry = LiveIdentityRegistry(store, "mcp-stdio")
    SOCKET.unlink(missing_ok=True)

    async def handle(reader, writer):
        global active
        if active >= 2:
            writer.close()
            await writer.wait_closed()
            return
        active += 1
        process = None
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=3)
            if len(line) > 160 or not line.endswith(b"\n") or not line.startswith(b"Guardian "):
                return
            credential = line[9:].strip().decode("ascii")
            principal = await asyncio.to_thread(registry.authenticate, "Bearer " + credential)
            if principal is None:
                store.record(uuid.uuid4().hex, None, None, "block", "credential_invalid")
                return
            environment = {"GUARDIAN_HOME": str(HOME), "GUARDIAN_MCP_TOKEN": credential,
                           "PYTHONDONTWRITEBYTECODE": "1"}
            process = await asyncio.create_subprocess_exec(
                sys.executable, "-B", "-m", "guardian.mcp_gateway", env=environment,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=None, start_new_session=True,
            )

            async def inbound():
                try:
                    while chunk := await reader.read(4096):
                        process.stdin.write(chunk)
                        await process.stdin.drain()
                finally:
                    process.stdin.close()

            async def outbound():
                while chunk := await process.stdout.read(4096):
                    writer.write(chunk)
                    await writer.drain()

            async def exchange():
                tasks = [asyncio.create_task(inbound()), asyncio.create_task(outbound())]
                try:
                    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
            await asyncio.wait_for(exchange(), timeout=180)
        except Exception:
            print(json.dumps({"stream": "mcp-bridge", "event": "connection_closed"}), file=sys.stderr, flush=True)
        finally:
            if process is not None:
                # Kill the private process group, including a worker interrupted
                # after authorization. The durable journal is NOT retried.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await process.wait()
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass
            finally:
                active -= 1

    os.umask(0o111)
    server = await asyncio.start_unix_server(handle, path=SOCKET, limit=32_768, backlog=4)
    SOCKET.chmod(0o666)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["provision"]:
            if not Path("/.dockerenv").exists():
                raise ValueError("Container required")
            print(json.dumps({"credential_id": provision_demo(), "token_published": True}), flush=True)
        elif not sys.argv[1:]:
            asyncio.run(main())
        else:
            raise ValueError("unsupported operator command")
    except Exception:
        print('{"stream":"mcp-bridge","event":"operator_or_startup_failure"}', file=sys.stderr, flush=True)
        raise SystemExit(2) from None
