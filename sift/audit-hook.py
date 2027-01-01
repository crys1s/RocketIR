#!/usr/bin/python3
"""Hand every harness tool call to the call log. If it isn't written down, or the money is spent, block the call."""
import json, os, socket, sys

try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(os.environ.get("RIR_CALL_LOG", "/run/rir/calls.sock"))
    s.sendall(sys.stdin.buffer.read())
    s.shutdown(socket.SHUT_WR)
    answer = b""
    while part := s.recv(4096):
        answer += part
    if answer.startswith(b"no "):
        print(answer[3:].decode(), file=sys.stderr)
        sys.exit(2)
    if answer.startswith(b"stop "):              # end the session: a refused call alone still costs a reply
        why = answer[5:].decode()
        print(json.dumps({"continue": False, "stopReason": why, "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": why}}))
        sys.exit(0)
    if answer.startswith(b"note "):              # written down, and something to tell the agent
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": answer[5:].decode()}}))
        sys.exit(0)
    if answer != b"ok":
        raise OSError("not written")
except Exception as e:
    print(f"Audit log unavailable, so this call is blocked: {type(e).__name__}", file=sys.stderr)
    sys.exit(2)                                # 2 blocks the call in PreToolUse
