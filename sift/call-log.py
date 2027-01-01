#!/usr/bin/python3
"""Write down every tool call the agents on this machine make.

Runs as root. The kernel tells it which account is calling, so an agent can't
log a call under a teammate's name. rsyslog then ships the file to the host.
Each line also says which model asked and what the agent has spent. Over its limit, the call is refused."""
import hashlib, json, os, pwd, socket, socketserver, struct, sys, threading
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))       # -I leaves this folder out
import spending

SOCKET, LOG = "/run/rir/calls.sock", Path("/var/log/rir/calls.log")
LARGEST = 32 * 1024 * 1024
KEPT, PRICES = LOG.parent / "usage", spending.Prices(Path(__file__).with_name("prices.json"))
meters, lock = {}, threading.Lock()
REMIND_EVERY, unsaved = 12, {}                  # commands each session has run since it last saved anything
SAVES = {"remember_event", "remember_check", "remember_theory", "withdraw_memory"}


def reminder(account: str, event: dict) -> str | None:
    """The server reminds an agent that only searches. It can't see scripts, so this counts those, once the agent has used case memory,
    which is off unless the host turned it on. Helper agents don't keep the memory."""
    if event.get("hook_event_name") != "PostToolUse" or event.get("agent_type"):
        return None
    who, tool = (account, str(event.get("session_id"))), str(event.get("tool_name", ""))
    with lock:
        if tool.removeprefix("mcp__rocketir__") in SAVES:
            unsaved[who] = 0
        elif tool == "mcp__rocketir__recall":
            unsaved.setdefault(who, 0)
        elif tool == "Bash" and who in unsaved:
            unsaved[who] += 1
            if unsaved[who] % REMIND_EVERY == 0:
                return (f"{unsaved[who]} commands since you last saved anything to case memory. If this session stopped now, what you learned would be lost. Save it now, in one call each: "
                        "remember_event with every event your output has shown, remember_check for what you looked for and didn't find. If nothing is new, carry on.")
    return None


def used(account: str, env: dict, session: str) -> tuple[dict, float]:
    """This run's use by model, and what the agent has spent on the case."""
    with lock:
        if account not in meters:
            KEPT.mkdir(mode=0o750, exist_ok=True)
            who = pwd.getpwnam(account)
            meters[account] = spending.Meter(who.pw_dir, who.pw_uid, KEPT / f"{account}.jsonl", PRICES if env.get("RIR_MODEL_SOURCE") == "anthropic" else None)
        m = meters[account]
        m.read()
        return m.totals(session), m.spent()


def came_back(event: dict) -> dict:
    """How much text a finished call handed to the model, and the error if it failed. The text itself isn't kept here."""
    if event.get("hook_event_name") == "PostToolUseFailure":
        error = str(event.get("error") or "no message")
        kept = error[:500]
        while len(json.dumps(kept)) > 800:              # rsyslog cuts a line at 8 KB, and one odd character can take six
            kept = kept[:-20]
        return {"output_bytes": len(error.encode("utf-8", "replace")), "error": kept}
    if event.get("hook_event_name") != "PostToolUse":
        return {}
    said = event.get("tool_response")
    if isinstance(said, dict) and "stdout" in said:
        said = f"{said.get('stdout') or ''}{said.get('stderr') or ''}"
    return {"output_bytes": len((said if isinstance(said, str) else json.dumps(said, ensure_ascii=False)).encode("utf-8", "replace"))}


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
        session = str(event.get("session_id"))
        run, spent = used(account, env, session)
        refused = spending.verdict(event, spent, float(env.get("RIR_LIMIT_USD") or 0))
        line = json.dumps({
            "at": datetime.now(timezone.utc).isoformat(), "case": env["RIR_CASE"], "agent": env["RIR_NAME"],
            "event": event["hook_event_name"], "tool": event.get("tool_name", ""), "call": event.get("tool_use_id"),
            "session": event.get("session_id"), "subagent": event.get("agent_type"), "sha256": hashlib.sha256(raw).hexdigest(),
            "args_sha256": hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest(),
            "model": event.get("model") or env.get("RIR_MODEL"), "effort": (event.get("effort") or {}).get("level") if isinstance(event.get("effort"), dict) else None,
            "run": run, "spent_usd": round(spent, 4), "limit_usd": float(env.get("RIR_LIMIT_USD") or 0), **({"refused": refused} if refused else {}), **came_back(event), "input": json.dumps(args)[:3000], **({"answer": json.dumps(said)[:2000]} if said else {})})         # short enough for one syslog message
        with open(LOG, "a") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
        self.wfile.write((b"stop " if spending.over(spent, env) and event["hook_event_name"] == "PreToolUse" else b"no ") + refused.encode() if refused else b"note " + note.encode() if (note := reminder(account, event)) else b"ok")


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
