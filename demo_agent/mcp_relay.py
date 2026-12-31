"""Fixed stdio-to-Unix carrier. It cannot launch Docker or select a command/URL."""

import os
import socket
import sys
import threading
from pathlib import Path


def main():
    if not Path("/.dockerenv").exists():
        return 2
    token = Path("/run/guardian/agent-token.txt").read_text(encoding="ascii").strip()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(180)
        channel.connect("/run/guardian/mcp.sock")
        channel.sendall(b"Guardian " + token.encode("ascii") + b"\n")

        def sender():
            try:
                while raw := sys.stdin.buffer.readline(16_385):
                    if len(raw) > 16_384 or not raw.endswith(b"\n"):
                        os._exit(2)
                    channel.sendall(raw)
                channel.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        threading.Thread(target=sender, daemon=True).start()
        with channel.makefile("rb") as response:
            while raw := response.readline(32_769):
                if len(raw) > 32_768 or not raw.endswith(b"\n"):
                    return 2
                sys.stdout.buffer.write(raw)
                sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        print('{"stream":"mcp-relay","event":"unavailable"}', file=sys.stderr, flush=True)
        raise SystemExit(2) from None
