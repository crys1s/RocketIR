"""Who may do what: tokens, the audit log, and which hosts are ready."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import time
import uuid
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken

from records import append, read_lines

STATE = Path(os.environ.get("RIR_STATE", "/state"))
CUSTODY = Path(os.environ.get("RIR_CUSTODY", "/custody"))
AUDIT = Path(os.environ.get("RIR_AUDIT", "/audit"))
TOKENS = Path(os.environ.get("RIR_TOKENS", "/run/rir/tokens.json"))
RESOURCE = os.environ.get("RIR_URL", "https://mcp.rir.lab:8443/mcp")

current_call: ContextVar[str] = ContextVar("current_call", default="")
client_ip: ContextVar[str] = ContextVar("client_ip", default="")


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Tokens:
    """An agent's identity. Each token names one case, one agent and the machine it
    may be used from. Only SHA-256 hashes are stored, and the file is read on
    every request, so shutting an agent off is immediate."""

    async def verify_token(self, token: str) -> AccessToken | None:
        entry = lookup(token, "agent")
        if entry is None:
            return None
        return AccessToken(token="", client_id=f"{entry['case']}/{entry['name']}",
                           scopes=["case"], expires_at=int(entry["expires"]), resource=RESOURCE)


def entries() -> dict:
    try:
        return {k: v for k, v in json.loads(TOKENS.read_text()).items() if v["expires"] > time.time()}
    except (OSError, ValueError):
        return {}


def lookup(token: str, role: str) -> dict | None:
    """A live token of this role, used from its own machine."""
    e = entries().get(hashlib.sha256(token.encode()).hexdigest())
    if not e or e["role"] != role or e["vm"] not in ("any", client_ip.get()):
        return None
    return e


def teammates() -> list[str]:
    """Other agents with a live token on the caller's case."""
    case, me = caller()
    return sorted({e["name"] for e in entries().values() if e["role"] == "agent" and e["case"] == case} - {me})


REFUSALS_AN_HOUR = 1000                          # then only the count stops growing; a flood can't fill the disk
_refusals: list[float] = []


def why_refused(token: str) -> dict:
    """For the log of refused sign-ins. Never the token itself."""
    if not token:
        return {"why": "no token"}
    try:
        e = json.loads(TOKENS.read_text()).get(hashlib.sha256(token.encode()).hexdigest())
    except (OSError, ValueError):
        return {"why": "token list unreadable"}
    if not e:
        return {"why": "unknown token"}
    who = {k: e[k] for k in ("case", "name", "role")}
    return {"why": "expired" if e["expires"] <= time.time() else "wrong machine" if e["vm"] not in ("any", client_ip.get()) else "wrong kind of token", **who}


def log_refusal(path: str, token: str) -> None:
    global _refusals
    _refusals = [t for t in _refusals if t > time.time() - 3600]
    if len(_refusals) >= REFUSALS_AN_HOUR:
        return
    _refusals.append(time.time())
    try:
        append(AUDIT / "refused-sign-ins.jsonl", {"at": now(), "machine": client_ip.get(), "path": path[:200], **why_refused(token),
                                                  **({"note": "Limit for this hour reached. More are not written down."} if len(_refusals) == REFUSALS_AN_HOUR else {})})
    except OSError:                              # it was refused either way
        pass


class Gate:
    """In front of every route: notes which machine a request came from, refuses a browser or a wrong host name, and logs refused sign-ins."""

    def __init__(self, app, hosts: list[str]):
        self.app, self.hosts = app, hosts

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        if scope.get("client"):
            client_ip.set(scope["client"][0])
        if scope["path"] == "/health":               # for the container's own check; says nothing about cases
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
            return await send({"type": "http.response.body", "body": b"ok"})
        headers = {k.lower(): v.decode("latin-1") for k, v in scope["headers"]}
        if headers.get(b"host") not in self.hosts or b"origin" in headers:
            code = 403 if b"origin" in headers else 421
            await send({"type": "http.response.start", "status": code, "headers": [(b"content-type", b"text/plain")]})
            return await send({"type": "http.response.body", "body": b"Wrong host name" if code == 421 else b"Not for browsers"})

        async def watch(message):
            if message["type"] == "http.response.start" and message["status"] == 401:
                log_refusal(scope["path"], headers.get(b"authorization", "").removeprefix("Bearer "))
            await send(message)

        await self.app(scope, receive, watch)


def same_args(args) -> str:
    """Hash of a call's arguments, also made by the agent's audit log, so the two logs can be compared."""
    return hashlib.sha256(json.dumps(args or {}, sort_keys=True).encode()).hexdigest()


def log(case: str, **fields) -> None:
    append(AUDIT / case / "mcp.jsonl", {"at": now(), **fields})


def caller() -> tuple[str, str]:
    """(case, agent name), from the token. No tool takes a case or a sender."""
    token = get_access_token()
    if token is None:
        raise PermissionError("No case token")
    case, examiner = token.client_id.split("/", 1)
    return case, examiner


async def audit(ctx, call_next):
    """Log every tool call, including rejected ones. If the log can't be
    written, the call doesn't run."""
    if ctx.method != "tools/call":
        return await call_next(ctx)
    case, me = caller()
    call = uuid.uuid4().hex[:16]
    current_call.set(call)
    params = ctx.params or {}
    folder = AUDIT / case
    (folder / "answers").mkdir(parents=True, exist_ok=True)

    def write(**fields):
        log(case, call=call, agent=me, **fields)

    write(event="asked", tool=params.get("name"), args=params.get("arguments"), args_sha256=same_args(params.get("arguments")),
          machine=client_ip.get())
    started, outcome, digest = time.monotonic(), "crashed", None
    try:
        result = await call_next(ctx)
        body = result if isinstance(result, dict) else result.model_dump(by_alias=True, mode="json")
        raw = json.dumps(body, sort_keys=True, default=str).encode()
        digest = hashlib.sha256(raw).hexdigest()
        (folder / "answers" / f"{call}.json.gz").write_bytes(gzip.compress(raw))
        outcome = "rejected" if body.get("isError") else "answered"
        return result
    finally:
        write(event="done", outcome=outcome, answer_sha256=digest, seconds=round(time.monotonic() - started, 3))


REF = re.compile(r"\b[0-9a-f]{40}\b")
_shown: dict[str, frozenset] = {}                # audit id -> record refs in that answer; answers never change


def answer(case: str, call: str) -> dict | None:
    """What a logged call returned."""
    path = AUDIT / case / "answers" / f"{call}.json.gz"
    if not re.fullmatch(r"[0-9a-f]{16}", call) or not path.exists():
        return None
    return json.loads(gzip.decompress(path.read_bytes()))


def shown_in(case: str, refs: set[str], tools: set[str], agent: str | None = None) -> dict[str, str]:
    """The newest logged search that showed each record to an agent, or to this one agent. Its audit id proves where the record came from."""
    out, asked = {}, [x for x in log_lines(case) if x.get("event") == "asked" and x.get("tool") in tools and agent in (None, x.get("agent"))]
    for x in reversed(asked):
        call = x["call"]
        if call not in _shown:
            body = answer(case, call)
            if body is None:
                continue
            _shown[call] = frozenset(REF.findall(json.dumps(body)))
        for r in refs & _shown[call]:
            out.setdefault(r, call)
        if len(out) == len(refs):
            break
    return out


def log_lines(case: str) -> list[dict]:
    return read_lines(AUDIT / case / "mcp.jsonl")


# ── manifest ─────────────────────────────────────────────────────────────────

USABLE = ("ready", "ready_with_warnings")


class NotReady(Exception):
    def __init__(self, status: str, note: str):
        self.status, self.note = status, note


def other_logs(case: str) -> dict:
    """Files in the case's logs folder: loaded ones, and ones nobody has read yet."""
    path = STATE / case / "logs.json"
    return json.loads(path.read_text()) if path.exists() else {}


def integrity(case: str) -> dict:
    """What was checked about the original evidence. Written by case.py on the host; nothing here can change it."""
    path = CUSTODY / case / "evidence.json"
    known = json.loads(path.read_text()) if path.exists() else {}
    return {k: v["status"] for k, v in known.items()} or {"status": "NOT REGISTERED: nobody has recorded or checked the evidence hashes"}


def custody(case: str, name: str) -> dict:
    path = CUSTODY / case / name
    return json.loads(path.read_text()) if path.exists() else {}


def is_baseline(label: str) -> bool:
    """A clean reference image, named BASELINE-something. Used by rare_values and left out of everything else."""
    return label.upper().startswith("BASELINE")


def searchable(m: dict, image: str | None) -> dict:
    """Hosts and loaded logs an answer may cover."""
    everything = {**m["hosts"], **m["logs"]}
    return {k: h for k, h in everything.items() if (image == k if image else not is_baseline(k)) and h["status"] in USABLE}


CLOCK_NOTE = re.compile(r"^Clocks not compared for |'s clock ran \S+ s ahead of ")


def clock_notes(m: dict, labels) -> list[str]:
    unsure = [h for h in m.get("clocks", {}).get("unknown", []) if h in set(labels)]
    return ([f"Clocks not compared for {', '.join(unsure)}: too few shared logons. Don't rely on the order of events between them and other hosts."] if unsure else []) + [f"{c['host']}'s clock ran {c['ahead_seconds']} s ahead of {c['compared_with']} ({c['from']} to {c['to']}). Times here are as recorded."
            for c in m.get("clocks", {}).get("measured", []) if abs(c["ahead_seconds"]) >= 5 and {c["host"], c["compared_with"]} <= set(labels)][:5]


def manifest() -> dict:
    case, _ = caller()
    path, logs = STATE / case / "manifest.json", other_logs(case)
    loaded = {k: v for k, v in logs.items() if v["status"] in USABLE}
    if path.exists():
        m = json.loads(path.read_text())
    elif loaded:
        m = {"case": case, "index": f"rir-{case}", "hosts": {}}
    else:
        raise NotReady("not_collected", "Nothing has been ingested for this case yet."
                       + (f" There are {len(logs)} unread files in /evidence/logs." if logs else ""))
    m["logs"] = loaded
    if m.get("case") != case:
        raise NotReady("search_failed", "The manifest belongs to another case. Tell the investigator.")
    return m


def require(image: str | None, needs: str | None = None, channels: tuple[str, ...] = ()) -> tuple[str, list[str]]:
    """Return (index, notes), or raise NotReady saying why an answer would mislead."""
    m = manifest()
    hosts, everything = m["hosts"], {**m["hosts"], **m["logs"]}
    chosen = ({image: everything[image]} if image in everything
              else {k: h for k, h in everything.items() if not is_baseline(k)} if image is None else None)
    if chosen is None:
        raise NotReady("search_failed", f"Unknown image {image!r}. Known: {', '.join(sorted(everything))}")
    usable = {k: h for k, h in chosen.items() if h["status"] in USABLE}
    notes = [f"{k} is NOT included: status {h['status']}" for k, h in chosen.items() if k not in usable]
    if not usable:
        raise NotReady("not_ready", "; ".join(notes))
    if needs == "hayabusa":
        missing = [k for k, h in usable.items() if h.get("hayabusa", {}).get("status") != "ok"]
    elif channels:
        missing = [k for k, h in usable.items()
                   if not any(c in h.get("plaso", {}).get("channels", {}) for c in channels)]
    else:
        missing = []
    what = "Hayabusa results" if needs == "hayabusa" else f"records from {' or '.join(channels)}"
    missing = [k for k in missing if k in hosts or k == image]          # firewall logs never hold a Security log
    if missing and len(missing) == sum(k in hosts or k == image for k in usable):
        raise NotReady("not_collected", f"No {what} for {', '.join(sorted(missing))}. That is not evidence of no activity.")
    notes += [f"{k}: no {what}, so nothing here covers it" for k in sorted(missing)]
    for k, h in usable.items():
        notes += [f"{k}: {w}" for w in h.get("warnings", []) if "with pinfo" not in w]      # about the loading, not the search: case_status has them
    for k, h in usable.items():
        if p := h.get("partial"):
            notes.insert(0, f"{k}: only {p['loaded']:,} of {p['of']:,} records are loaded, by a filter. A 0 here doesn't mean it isn't in the file.")
    if len(usable) > 1:
        notes = clock_notes(m, usable) + notes
    return m["index"], notes[:20]
