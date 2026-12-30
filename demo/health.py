"""Container health probe: only checks the fixed Unix listener, no tool calls."""

import socket

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
    connection.settimeout(1)
    connection.connect("/run/guardian/api.sock")
