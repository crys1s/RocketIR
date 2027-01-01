"""Every usual place a program can start again from, checked in one go. persistence.json lists the places; rir-plaso on the agent machine reads the same list."""
import json
import re
from pathlib import Path

PLACES = json.loads((Path(__file__).parent / "persistence.json").read_text())
NOT_COVERED = ["COM objects", "browser extensions", "Office add-ins and templates", "Group Policy scripts", "the WMI repository", "Active Directory accounts", "boot and firmware"]
FIELDS = ["@timestamp", "data_type", "event_id", "service_name", "proc_cmd", "file_path", "key_path", "source_path", "user", "user_actor", "win", "message"]
PER_SEARCH = 200            # newest records looked at, before the same entry is shown once


def pattern(text: str, literal) -> dict:
    return {"value": "*".join(literal(p) for p in text.split("*")), "case_insensitive": True}


def query(place: dict, literal) -> dict:
    """The place's entries, as an OpenSearch query."""
    wild, any_of = lambda field, text: {"wildcard": {field: pattern(text, literal)}}, []
    if types := place.get("types"):
        f = [{"terms": {"data_type": types}}]
        if place.get("under"):
            f.append(wild("key_path", place["under"]))
        if place.get("files"):
            f.append({"bool": {"minimum_should_match": 1, "should": [wild("file_path", x) for x in place["files"]]}})
        any_of.append({"bool": {"filter": f}})
    any_of += [wild("key_path", k) for k in place.get("keys", [])]
    for key, value in place.get("values", []):
        any_of.append({"bool": {"filter": [{"term": {"data_type": "windows:registry:key_value"}}, wild("key_path", key)] + ([] if value == "*" else [{"match_phrase": {"message": value}}])}})
    any_of += [{"bool": {"filter": [{"term": {"channel": c}}, {"terms": {"event_id": ids}}]}} for c, ids in place.get("events", {}).items()]
    return {"bool": {"minimum_should_match": 1, "should": any_of}}


def source(place: dict, literal) -> dict:
    """Everything from the same source, to show whether it was read at all."""
    read = place.get("read")
    any_of = [{"bool": {"filter": ([{"terms": {"data_type": read["types"]}}] if "types" in read else []) + ([{"wildcard": {"key_path": pattern(read["key"], literal)}}] if "key" in read else [])}}] if read else []
    if place.get("events"):
        any_of.append({"terms": {"channel": list(place["events"])}})
    return {"bool": {"minimum_should_match": 1, "should": any_of}}


def matches(text: str, key: str) -> bool:
    return bool(re.fullmatch(".*".join(map(re.escape, text.split("*"))), key, re.I | re.S))


def said(message: str, value: str) -> str:
    """One value out of plaso's text for a registry key. Empty if it isn't set."""
    m = re.search(rf"(?:^|[\]\s]){re.escape(value)}: \[REG_\w+\](.*?)(?=\s\S+: \[REG_\w+\]|$)", message, re.S | re.I)
    return "" if not m or m[1].strip() in ("(empty)", "[]", '[""]') else m[1].strip()


def entries(place: dict, docs: list[tuple[str, dict]], cut: int = 300) -> tuple[list[dict], int]:
    """Records, newest first, as short rows with the same entry shown once. Returns the rows and how many were empty keys."""
    rows, seen, empty = [], set(), 0
    for ref, d in docs:
        kind, key, message = d.get("data_type", ""), d.get("key_path") or "", d.get("message") or ""
        where = re.sub(r"\\ControlSet\d+\\", r"\\ControlSet*\\", key)
        if d.get("event_id"):
            win = d.get("win") or {}
            name, runs = d.get("service_name") or win.get("TaskName") or f"event {d['event_id']}", d.get("proc_cmd") or "; ".join(f"{k}={v}" for k, v in win.items() if v not in ("", "-", None))
            where = f"event {d['event_id']}"
        elif kind == "windows:registry:key_value":
            whole = message.split("] ", 1)[-1]
            got = [f"{v}: {text}" if v != "*" else whole for k, v in place.get("values", []) if matches(k, key) and (text := said(message, v) if v != "*" else whole)]
            if any(matches(k, key) for k in place.get("keys", [])):
                got.append(whole)
            if not got:
                empty += 1
                continue
            name, runs = key.rsplit("\\", 1)[-1], "; ".join(got)
        elif kind == "windows:registry:run":
            name, runs = key.rsplit("\\", 1)[-1], d.get("proc_cmd") or ""
            if not runs:
                empty += 1
                continue
        else:
            file = d.get("file_path") if not key or "task" in kind else None      # for other registry records it is the registry file itself
            name = d.get("service_name") or file or key.rsplit("\\", 1)[-1]
            runs = d.get("proc_cmd") or ("" if file else message.split("] ", 1)[-1])
        said_before = (where, name, runs, d.get("source_path") if "HKEY_CURRENT_USER" in key else "") if not d.get("event_id") else ref
        if said_before in seen:
            continue
        seen.add(said_before)
        row = {"ref": ref, "at": (d.get("@timestamp") or "no time")[:19], "name": name, "runs": runs if len(runs) <= cut else runs[:cut] + f"... ({len(runs)} characters, see the record)", "where": where,
               "user": d.get("user") if d.get("event_id") else None, "from": d.get("source_path") if "HKEY_CURRENT_USER" in key else None}
        rows.append({k: v for k, v in row.items() if v})
    return rows, empty
