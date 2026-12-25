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


def fingerprint(case: str, finding_id: str) -> str:
    last = [f for f in lines(case, "findings") if f["id"] == finding_id][-1]
    return hashlib.sha256(json.dumps(last, sort_keys=True).encode()).hexdigest()


# DRAFT → ASKED (the agent asked its investigator) → LOGGED or DECLINED (a person decided)
def findings(case: str) -> list[dict]:
    """The newest version of each finding, with its reviews, challenge and state."""
    out: dict[str, dict] = {}
    for f in lines(case, "findings"):
        out[f["id"]] = {**f, "reviews": [], "challenge": None, "state": "DRAFT", "decided_by": None, "reason": "", "changed_since": False}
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
