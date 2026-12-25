#!/usr/bin/python3
"""Write down every tool call the agents on this machine make.

Runs as root. The kernel tells it which account is calling, so an agent can't
log a call under a teammate's name. rsyslog then ships the file to the host."""
import hashlib, json, os, pwd, socket, socketserver, struct
from datetime import datetime, timezone
from pathlib import Path

SOCKET, LOG = "/run/rir/calls.sock", Path("/var/log/rir/calls.log")
LARGEST = 32 * 1024 * 1024


class Call(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self):
        _, uid, _ = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        account = pwd.getpwuid(uid).pw_name
        env = dict(x.split("=", 1) for x in Path(f"/etc/rir/agents/{account}.env").read_text().splitlines())
        raw = self.rfile.read(LARGEST)
        event = json.loads(raw)
        args = event.get("tool_input") or ({"prompt": event["prompt"]} if "prompt" in event else {})
        said = event.get("tool_response") if event.get("tool_name") == "AskUserQuestion" else None      # what the investigator answered
        line = json.dumps({
            "at": datetime.now(timezone.utc).isoformat(), "case": env["RIR_CASE"], "agent": env["RIR_NAME"],
            "event": event["hook_event_name"], "tool": event.get("tool_name", ""), "call": event.get("tool_use_id"),
            "session": event.get("session_id"), "subagent": event.get("agent_type"), "sha256": hashlib.sha256(raw).hexdigest(),
            "args_sha256": hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest(),
            "input": json.dumps(args)[:3000], **({"answer": json.dumps(said)[:2000]} if said else {})})         # short enough for one syslog message
        with open(LOG, "a") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
        self.wfile.write(b"ok")


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def handle_error(self, request, address):          # no "ok" is sent, so the call is blocked
        import sys
        print(f"Refused an entry: {sys.exc_info()[1]!r}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    os.umask(0o027)
    Path(SOCKET).unlink(missing_ok=True)
    server = Server(SOCKET, Call)
    os.chmod(SOCKET, 0o666)
    server.serve_forever()
