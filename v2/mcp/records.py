"""Read a case's shared records. Used by the MCP server and by the report builder, so both see the same state."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

ROOT = Path(os.environ.get("RIR_FINDINGS", "/findings"))


def lines(case: str, name: str) -> list[dict]:
    path = ROOT / case / f"{name}.jsonl"
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


def approved_text(case: str, kind: str) -> dict | None:
    """The newest briefing or summary that a person wrote or approved."""
    return next((t for t in reversed(lines(case, "texts")) if t["kind"] == kind), None)


def evidence_list(manifest: dict, logs: dict, registered: dict) -> list[dict]:
    """Every piece of evidence on the case, what it covers and what it can't show. Built here, so an agent can't leave a row out."""
    import artifacts
    rows, checks = [], {e["label"]: e for e in registered.values()}
    for name, h in manifest.get("hosts", {}).items():
        p = h.get("plaso", {})
        channels, counts = p.get("channels", {}), artifacts.coverage(p.get("data_types", {}))
        every = {a: n for group in counts.values() for a, n in group.items()}
        times = [c[k] for c in channels.values() for k in ("first", "last") if c.get(k)]
        rows.append({"name": name, "status": "loaded" if h["status"].startswith("ready") else f"NOT USABLE: {h['status']}", "computers": list(h.get("reported_names", {}))[:3],
                     "records": p.get("indexed", 0), "from": min(times, default=None), "to": max(times, default=None),
                     "event_logs": sorted(channels), "artifacts": [a for a, n in every.items() if n],
                     "missing": [a for a, n in every.items() if not n] + ([] if any("sysmon" in c.lower() for c in channels) else ["Sysmon (network connections)"]) + ([] if "Security" in channels else ["Security log"]),
                     "problems": h.get("problems", [])[:3], "made_by": f"copied from the index {h['existing_index']}" if h.get("existing_index") else "", "id": h.get("image_id", "")})
    for name, v in logs.items():
        rows.append({"name": name, "status": "loaded" if v["status"].startswith("ready") else "NOT READ YET" if v["status"] == "not_loaded" else f"NOT USABLE: {v['status']}", "bytes": v.get("bytes"), "id": str(v.get("sha256") or v.get("bytes") or "")})
    known = {r["name"] for r in rows}
    rows += [{"name": n, "status": "NOT LOADED: registered, but nothing was processed from it", "bytes": e["bytes"], "id": e["sha256"]} for n, e in checks.items() if n not in known]
    for r in rows:
        r["integrity"] = checks[r["name"]]["status"] if r["name"] in checks else "NOT REGISTERED: no hash was recorded"
    return rows


def checklist(case: str, manifest: dict, logs: dict) -> list[dict]:
    """Every question in the briefing and every piece of evidence that can be searched, and how each was closed.
    Built here from the briefing and the manifest, so an agent can't leave one out."""
    brief = approved_text(case, "briefing") or {}
    asked = brief.get("answers", {}).get("Questions to answer", []) or [x.strip() for x in brief.get("text", "").splitlines() if x.strip().endswith("?")]      # one a person typed has no fields
    items = [{"item": f"Q{n}", "kind": "question", "text": q} for n, q in enumerate(asked, 1)]
    items += [{"item": k, "kind": "evidence", "text": k} for k, v in {**manifest.get("hosts", {}), **logs}.items() if v["status"].startswith("ready") and not k.upper().startswith("BASELINE")]
    closed = {(c["kind"], c["text"]): c for c in lines(case, "closed")}          # by text, so a reworded question is open again
    return [{**i, "closed": closed.get((i["kind"], i["text"]))} for i in items]


def still_open(items: list[dict]) -> list[str]:
    return [i["item"] + (f": {i['text']}" if i["kind"] == "question" else "") for i in items if not i["closed"]]


def new_since(go_ahead: dict, rows: list[dict]) -> list[str]:
    """Evidence that wasn't on the list a person agreed to, or changed since."""
    agreed = {(r["name"], r["status"], r["id"]) for r in go_ahead["evidence"]}
    return [r["name"] for r in rows if (r["name"], r["status"], r["id"]) not in agreed]


KINDS = ("input", "cache_write_5m", "cache_write_1h", "cache_read", "output")


def sift_lines(audit: Path, case: str) -> list[dict]:
    """What the agents' machines logged about this case, as it reached the host."""
    out = []
    for path in sorted((audit / "sift").glob("*.log")):
        for line in path.read_text(errors="replace").splitlines():
            if " rir-agent: {" in line or " rir-agent {" in line:
                try:
                    r = json.loads(line[line.index("{"):])
                except ValueError:                                    # cut short on the way
                    continue
                if r.get("case") == case:
                    out.append(r)
    return out


def runs(rows: list[dict]) -> list[dict]:
    """Every session, by agent and model: replies, tokens and list-price cost. Totals only grow, so the last line of a session holds them."""
    last, first, effort = {}, {}, {}
    for r in rows:
        if r.get("run") is not None:
            k = (r["agent"], r["session"])
            last[k] = r
            first.setdefault(k, r["at"])
            if r.get("effort"):
                effort.setdefault(k, []).append(r["effort"])
    return [{"agent": a, "session": s, "from": first[a, s], "to": r["at"], "model": m, "effort": ", ".join(dict.fromkeys(effort.get((a, s), []))) or "not recorded", "replies": u["replies"],
             "tokens": dict(zip(KINDS, u["tokens"])), "usd": u["usd"], "price": u.get("price", "list"), "limit_usd": r.get("limit_usd", 0)}
            for (a, s), r in last.items() for m, u in r["run"].items()]


def written_by(audit: Path, case: str, rows: list[dict], finding: dict) -> str:
    """The model that wrote this version of a finding: the machine's log and the server's log hold the same call."""
    path = audit / case / "mcp.jsonl"
    call = next((x for x in map(json.loads, path.read_text().splitlines()) if x.get("call") == finding.get("call") and x.get("event") == "asked"), None) if path.exists() else None
    if call:
        for r in rows:
            if r.get("model") and r["agent"] == call["agent"] and r["args_sha256"] == call["args_sha256"] and r["tool"].endswith("__" + call["tool"]):
                return r["model"] + (f", {r['effort']} effort" if r.get("effort") else "")
    return "not recorded"


def original(case: str, ref: str) -> dict:
    """The untouched record as it was when an agent cited it."""
    path = ROOT / case / "originals" / f"{ref}.json"
    return json.loads(path.read_text()) if path.exists() else {"ref": ref, "raw": "not stored: cited before version 0.4"}


def fingerprint(case: str, finding_id: str) -> str:
    last = [f for f in lines(case, "findings") if f["id"] == finding_id][-1]
    return hashlib.sha256(json.dumps(last, sort_keys=True).encode()).hexdigest()


# DRAFT → ASKED (the agent asked its investigator) → LOGGED or DECLINED (a person decided)
def findings(case: str) -> list[dict]:
    """The newest version of each finding, with its reviews, challenge and state."""
    out: dict[str, dict] = {}
    for f in lines(case, "findings"):
        out[f["id"]] = {**f, "reviews": [], "approvals": [], "challenge": None, "state": "DRAFT", "decided_by": None, "reason": "", "changed_since": False}
    answered = {a["id"]: a for a in lines(case, "answers")}
    for q in lines(case, "questions"):                          # big conclusions a person agreed to, for exactly this version
        p, a = q.get("approval") or {}, answered.get(q["id"])
        if a and a["ok"] and p.get("finding") in out and p["version"] == out[p["finding"]]["version"]:
            out[p["finding"]]["approvals"].append({"kind": p["kind"], "by": a["by"], "at": a["at"], "text": a["text"]})
    for r in lines(case, "reviews"):
        if r["id"] in out:
            out[r["id"]]["reviews"].append({**r, "on_old_version": r["version"] != out[r["id"]]["version"]})
    for c in lines(case, "challenges"):
        if c["id"] in out and c["version"] == out[c["id"]]["version"]:
            out[c["id"]]["challenge"] = c
    for a in lines(case, "asked"):
        if a["id"] in out and a["version"] == out[a["id"]]["version"]:
            out[a["id"]].update(state="ASKED", asked=a)
    for d in lines(case, "decisions"):
        if d["id"] in out:
            out[d["id"]].update(state=d["decision"], decided_by=d["by"], decided_at=d["at"], reason=d["reason"],
                                changed_since=fingerprint(case, d["id"]) != d["finding_sha256"])
    return list(out.values())
