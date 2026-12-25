#!/usr/bin/python3
"""Hand every harness tool call to the call log. If it isn't written down, block the call."""
import os, socket, sys

try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(os.environ.get("RIR_CALL_LOG", "/run/rir/calls.sock"))
    s.sendall(sys.stdin.buffer.read())
    s.shutdown(socket.SHUT_WR)
    if s.recv(2) != b"ok":
        raise OSError("not written")
except Exception as e:
    print(f"Audit log unavailable, so this call is blocked: {type(e).__name__}", file=sys.stderr)
    sys.exit(2)                                # 2 blocks the call in PreToolUse
