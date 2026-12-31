#!/usr/bin/env python3
"""Load plaso and Hayabusa output into OpenSearch, then prove nothing was lost.

    python ingest.py --case lab01 --map host_map.json --manifest manifest.json

Connection: OPENSEARCH_URL, OPENSEARCH_USER, OPENSEARCH_PASS, and optionally
OPENSEARCH_CA. Exit status is 0 only if every host in the run is ready.
"""
from __future__ import annotations

import argparse
import collections
import contextlib
import csv
import fcntl
import gzip
import hashlib
import ipaddress
import json
import ntpath
import os
import re
import sqlite3
import sys
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from opensearchpy import OpenSearch, OpenSearchException, helpers

import clock
from groups import add_groups
from hostmap import open_text, sha256

HERE = Path(__file__).parent
SCHEMA = 2                  # raise when older loads lack something the tools rely on
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
CASE_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
ATTR_MAX = 8000             # characters; the original is always kept in "raw"
PLUMBING = {"__container_type__", "__type__", "date_time", "pathspec", "xml_string", "message",
            "timestamp", "timestamp_desc", "data_type", "parser", "display_name", "hostname",
            "strings", "sha256_hash"}
FAMILIES = {                # manifest coverage: name -> plaso data_type prefixes
    "event_logs": ("windows:evtx:", "windows:evt:"),
    "registry": ("windows:registry:",),
    "prefetch": ("windows:prefetch:",),
    "filesystem": ("fs:stat",),
    "usn_journal": ("fs:ntfs:usn_change",),
    "scheduled_tasks": ("windows:tasks:",),
    "shortcuts": ("windows:lnk:", "windows:shell_item:", "olecf:dest_list:"),
    "srum": ("windows:srum:",),
    "recycle_bin": ("windows:metadata:deleted_item",),
    "browser": ("chrome:", "firefox:", "msie:", "safari:", "sqlite:chrome", "sqlite:firefox"),
}
LEVELS = {"crit": "critical", "med": "medium", "info": "informational"}
CHANNELS = {"sec": "Security", "sys": "System", "app": "Application",
            "sysmon": "Microsoft-Windows-Sysmon/Operational",
            "pwsh": "Microsoft-Windows-PowerShell/Operational", "pwshclassic": "Windows PowerShell"}


class IngestError(Exception):
    pass


# ── field helpers ────────────────────────────────────────────────────────────

def first(d: dict, *names: str) -> str | None:
    for n in names:
        v = d.get(n)
        if isinstance(v, list):
            v = v[0] if v else None
        if v not in (None, "", "-", "N/A"):
            return str(v)
    return None


def to_int(v) -> int | None:
    try:
        return int(str(v), 0)
    except (TypeError, ValueError):
        return None


def to_ip(v) -> str | None:
    try:
        ip = ipaddress.ip_address(str(v).strip().split("%")[0])
    except ValueError:
        return None
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def to_iso(us: int | None) -> str | None:
    if us is None:
        return None
    try:
        return (EPOCH + timedelta(microseconds=us)).isoformat()
    except OverflowError:
        return None


def flat(d: dict) -> dict:
    """Values safe for a flat_object field: short strings, no nulls."""
    out = {}
    for k, v in d.items():
        if v in (None, "", [], {}):
            continue
        if not isinstance(v, str):
            v = json.dumps(v, sort_keys=True, ensure_ascii=False)
        k = k.replace(".", "_")
        if len(k) > 150:                                   # no real field is called this, but an attacker's can be
            k = k[:140] + "#" + hashlib.sha256(k.encode("utf-8", "surrogatepass")).hexdigest()[:8]
        out[k] = v[:ATTR_MAX]
    return out


def doc_id(*parts) -> str:
    return hashlib.sha256("\x1f".join(map(str, parts)).encode("utf-8", "surrogatepass")).hexdigest()[:40]


def tidy(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if v not in (None, "", {}, [])}


# ── event log XML ────────────────────────────────────────────────────────────

def parse_event(xml: str) -> tuple[dict, dict, str]:
    """Return (system fields, event fields, status)."""
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        return {}, {}, "refused_dtd"
    status = "ok"
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        try:
            root, status = ET.fromstring(CONTROL.sub("\ufffd", xml)), "cleaned"
        except ET.ParseError:
            return {}, {}, "failed"
    tag = lambda e: e.tag.rsplit("}", 1)[-1]
    system, data = {}, {}

    def put(name, value):
        value = (value or "").strip()
        if name in data:                                   # repeated names become a list
            data[name] = (data[name] if isinstance(data[name], list) else [data[name]]) + [value]
        else:
            data[name] = value

    for part in root:
        if tag(part) == "System":
            for e in part:
                system[tag(e)] = (e.text or "").strip()
                system.update({f"{tag(e)}.{k}": v for k, v in e.attrib.items()})
        elif tag(part) == "EventData":
            for n, e in enumerate(part):
                put(e.get("Name") or (f"data_{n}" if tag(e) == "Data" else tag(e)), e.text)
        elif tag(part) in ("UserData", "DebugData", "ProcessingErrorData"):
            for e in part.iter():
                if len(e) == 0 and (e.text or "").strip():
                    put(tag(e), e.text)
    return system, data, status


def event_fields(d: dict) -> dict:
    """Common names across event types. Everything original stays in 'win'."""
    path = first(d, "NewProcessName", "Image", "SourceImage", "ProcessName")
    return {
        "proc_path": path,
        "proc_name": ntpath.basename(path) if path else None,
        "proc_cmd": first(d, "CommandLine", "ImagePath", "ProcessCommandLine"),
        "proc_parent": first(d, "ParentImage", "ParentProcessName"),
        "target_path": first(d, "TargetImage", "TargetFilename", "ObjectName"),
        "script": first(d, "ScriptBlockText"),
        "user": first(d, "TargetUserName", "User", "SubjectUserName"),
        "user_actor": first(d, "SubjectUserName"),
        "logon_type": to_int(first(d, "LogonType")),
        "src_ip": to_ip(first(d, "IpAddress", "SourceIp", "Address", "ClientAddress")),
        "dst_ip": to_ip(first(d, "DestinationIp")),
        "dst_port": to_int(first(d, "DestinationPort")),
        "service_name": first(d, "ServiceName"),
        "key_path": first(d, "TargetObject"),
    }


# ── one plaso line -> one document ───────────────────────────────────────────

def plaso_doc(e: dict, line: str, image: dict) -> tuple[str, dict]:
    us, kind = e.get("timestamp"), e.get("data_type", "")
    if e.get("timestamp_desc") == "Not a time":             # plaso's stand-in for "no time", dated 1970
        us = None
    where = re.sub(r"^(OS|TSK|NTFS|GZIP|VSS\d*):", "", e.get("display_name") or "")
    doc = {
        "@timestamp": to_iso(us), "ts_us": us, "time_desc": e.get("timestamp_desc"),
        "source": "plaso", "data_type": kind, "parser": e.get("parser"), "source_path": where,
        "host_reported": e.get("hostname"), "message": e.get("message"), "sha256": e.get("sha256_hash"),
        "user": first(e, "username"), "raw": line,
        "attrs": flat({k: v for k, v in e.items() if k not in PLUMBING}),
    }
    if kind.startswith(FAMILIES["event_logs"]):
        system, data, status = parse_event(e["xml_string"]) if e.get("xml_string") else ({}, {}, "missing")
        doc.update({
            "event_id": to_int(system.get("EventID")) or e.get("event_identifier"),
            "record_id": to_int(system.get("EventRecordID")) or e.get("record_number"),
            "channel": system.get("Channel"),
            "provider": system.get("Provider.Name") or e.get("source_name"),
            "xml_status": status, "win": flat(data), "time_desc": "Event logged",
            **{k: v for k, v in event_fields(data).items() if v is not None},
        })
        # Plaso writes each record twice, once per timestamp type. Shadow copies
        # repeat it again. The XML identifies the record, so all of them collapse.
        return doc_id(image["image_id"], us, e.get("xml_string") or line), add_groups(tidy(doc))

    doc.update(artifact_fields(kind, e, where))
    return doc_id(image["image_id"], line), add_groups(tidy(doc))


# Where plaso puts the program or file, per artifact.
PROGRAMS = {"windows:registry:amcache": ("full_path",), "windows:registry:appcompatcache": ("path",), "windows:registry:bam": ("path",),
            "windows:registry:userassist": ("value_name",), "windows:srum:application_usage": ("application",),
            "windows:srum:network_usage": ("application",), "windows:srum:network_connectivity": ("application",),
            "windows:pca_log:entry": ("executable",), "windows:prefetch:execution": ("path_hints", "executable")}
OTHER_PATHS = {"fs:stat:ntfs": ("path_hints", "name"),          # "filename" there is the $MFT file itself
               "windows:lnk:link": ("local_path", "network_path", "link_target", "relative_path"),
               "windows:metadata:deleted_item": ("original_filename", "short_filename")}


def artifact_fields(kind: str, e: dict, where: str) -> dict:
    out = {"key_path": e.get("key_path"), "value_name": first(e, "value_name")}
    if kind in PROGRAMS:
        path = first(e, *PROGRAMS[kind])
        exe = first(e, "executable") or path
        out.update(proc_path=path, proc_name=ntpath.basename(exe) if exe else None, file_path=path)
    elif kind == "windows:registry:service":
        out.update(service_name=first(e, "name"), proc_cmd=first(e, "image_path"), file_path=first(e, "service_dll"))
    else:
        out["file_path"] = first(e, *OTHER_PATHS.get(kind, ("full_path", "path", "filename", "local_path", "long_name", "shell_item_path"))) \
            or (where if kind == "fs:stat" else None)
        if kind == "windows:lnk:link":
            out["proc_cmd"] = first(e, "command_line_arguments")
        elif kind == "windows:registry:run":
            out["proc_cmd"] = "; ".join(map(str, e["entries"])) if isinstance(e.get("entries"), list) else first(e, "entries")
        elif "task_scheduler" in kind:
            out["file_path"] = first(e, "task_name")
    if (sid := first(e, "user_identifier")) and not first(e, "username"):
        out["user"] = sid
    return out


def read_plaso(path: Path, image: dict, stats: dict, reject) -> Iterator[tuple[str, dict]]:
    current, seen = object(), set()
    last = None
    with open_text(path) as f:
        for number, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line:
                continue
            stats["read"] += 1
            try:
                event = json.loads(line)
                if not isinstance(event, dict) or "data_type" not in event:
                    raise ValueError("not a plaso event")
                key, doc = plaso_doc(event, line, image)
            except (ValueError, TypeError, AttributeError) as e:
                stats["invalid"] += 1
                reject({"line": number, "reason": f"unreadable: {e}", "raw": line[:2000]})
                continue
            us = event.get("timestamp")
            if us != current:
                if us is not None and last is not None and us < last:
                    raise IngestError(f"{path.name} line {number}: not in time order, so repeated records "
                                      "can't be detected. Export it with psort.")
                current, seen = us, set()
                last = us if us is not None else last
            if key in seen:
                stats["repeated"] += 1
                continue
            seen.add(key)
            count(stats, doc)
            yield key, doc


def count(stats: dict, doc: dict) -> None:
    stats["data_types"][doc["data_type"]] += 1
    for name, prefixes in FAMILIES.items():
        if doc["data_type"].startswith(prefixes):
            stats["families"][name] += 1
            break
    else:
        stats["families"]["other"] += 1
    if doc.get("xml_status"):
        stats["xml"][doc["xml_status"]] += 1
        ch = stats["channels"].setdefault(doc.get("channel", "unknown"), {"events": 0})
        ch["events"] += 1
        stats["watch"].see(doc)
        if at := doc.get("@timestamp"):
            ch.setdefault("first", at)
            ch["last"] = at


# ── Hayabusa ─────────────────────────────────────────────────────────────────

def read_hayabusa(path: Path, image: dict, stats: dict, reject) -> Iterator[tuple[str, dict]]:
    seen = set()
    with open(path, encoding="utf-8-sig", newline="") as f:
        for number, r in enumerate(csv.DictReader(f), 2):
            stats["read"] += 1
            try:
                if None in r or None in r.values():
                    raise ValueError("wrong number of columns")
                at = datetime.fromisoformat(re.sub(r" ([+-]\d\d:\d\d)$", r"\1", r["Timestamp"].strip()))
                if at.tzinfo is None:
                    raise ValueError("timestamp has no time zone")
            except (ValueError, KeyError) as e:
                stats["invalid"] += 1
                reject({"line": number, "reason": f"unreadable: {e}", "raw": json.dumps(r, default=str)[:2000]})
                continue
            row = json.dumps(r, sort_keys=True, ensure_ascii=False)
            key = doc_id(image["image_id"], "hayabusa", row)
            if key in seen:
                stats["repeated"] += 1
                continue
            seen.add(key)
            at = at.astimezone(timezone.utc)
            details = dict(p.split(": ", 1) for col in ("Details", "ExtraFieldInfo")
                           for p in (r.get(col) or "").split(" ¦ ") if ": " in p)
            level = r.get("Level", "").lower()
            channel = r.get("Channel", "")
            stats["levels"][LEVELS.get(level, level)] += 1
            yield key, tidy({
                "@timestamp": at.isoformat(), "ts_us": (at - EPOCH) // timedelta(microseconds=1),
                "source": "hayabusa", "data_type": "hayabusa:alert", "time_desc": "Event logged",
                "host_reported": r.get("Computer"), "channel": CHANNELS.get(channel.lower(), channel),
                "event_id": to_int(r.get("EventID")), "record_id": to_int(r.get("RecordID")),
                "rule_title": r.get("RuleTitle"), "rule_id": r.get("RuleID"),
                "level": LEVELS.get(level, level), "message": r.get("Details"),
                "attrs": flat(details), "raw": row,
            })


# ── loading and checking ─────────────────────────────────────────────────────

def new_stats() -> dict:
    c = collections.Counter
    return {"read": 0, "invalid": 0, "repeated": 0, "sent": 0, "indexed": 0, "rejected": 0,
            "families": c(), "xml": c(), "levels": c(), "data_types": c(), "channels": {}, "watch": clock.Watch()}


def load(client, index: str, kind: str, path: Path, image: dict, run_id: str, reject, replace: bool) -> dict:
    stats = new_stats()
    source = "plaso" if kind == "plaso_timeline" else "hayabusa"
    reader = read_plaso if source == "plaso" else read_hayabusa
    mine = [{"term": {"image_id": image["image_id"]}}, {"term": {"source": source}}]
    if replace:
        client.indices.refresh(index=index)
        client.delete_by_query(index=index, body={"query": {"bool": {"filter": mine}}},
                               params={"conflicts": "proceed", "refresh": "true"}, request_timeout=3600)

    def actions():
        for key, doc in reader(path, image, stats, reject):
            stats["sent"] += 1
            yield {"_op_type": "index", "_index": index, "_id": key,
                   **doc, "image": image["label"], "image_id": image["image_id"], "run_id": run_id}

    for ok, item in helpers.streaming_bulk(client, actions(), chunk_size=1000, max_chunk_bytes=20 << 20,
                                           max_retries=6, raise_on_error=False, request_timeout=120):
        if ok:
            stats["indexed"] += 1
        else:
            r = item["index"]
            stats["rejected"] += 1
            reject({"id": r.get("_id"), "reason": r.get("error"), "raw": (r.get("data") or {}).get("raw", "")[:2000]})

    client.indices.refresh(index=index)
    total = lambda extra: client.count(index=index, body={"query": {"bool": {"filter": mine + extra}}})["count"]
    stats["found_in_index"] = total([{"term": {"run_id": run_id}}])
    stats["left_from_earlier_runs"] = total([]) - stats["found_in_index"]
    return stats


def problems_in(name: str, s: dict) -> list[str]:
    out = []
    if s["read"] != s["invalid"] + s["repeated"] + s["sent"]:
        out.append(f"{name}: read {s['read']} records but accounted for a different number")
    if s["invalid"]:
        out.append(f"{name}: {s['invalid']} unreadable records")
    if s["rejected"]:
        out.append(f"{name}: OpenSearch rejected {s['rejected']} records")
    if s["found_in_index"] != s["indexed"]:
        out.append(f"{name}: {s['indexed']} records accepted, but the index holds {s['found_in_index']}")
    if s["left_from_earlier_runs"]:
        out.append(f"{name}: {s['left_from_earlier_runs']} records remain from an earlier run; rerun with --replace")
    return out


def plaso_counts(path: Path) -> dict:
    """Event and warning totals straight from the .plaso file (it's SQLite)."""
    db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        tables = {n for (n,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        get = lambda t: db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] if t in tables else 0
        return {t: get(t) for t in ("event", "extraction_warning", "recovery_warning", "preprocessing_warning")}
    finally:
        db.close()


def ingest_host(client, index: str, image: dict, run_id: str, rejects: Path, replace: bool,
                max_missing: float) -> dict:
    outputs = {o["kind"]: Path(o["path"]) for o in image["outputs"]}
    host = {"schema": SCHEMA, "label": image["label"], "image_id": image["image_id"], "run_id": run_id,
            "reported_names": image.get("reported_names", {}), "files": {}, "problems": [], "warnings": []}
    problems, warnings = host["problems"], host["warnings"]
    for kind, path in outputs.items():
        host["files"][kind] = {"path": str(path), "sha256": sha256([path])}

    with gzip.open(rejects, "at", encoding="utf-8") as rf:
        for kind, name in (("plaso_timeline", "plaso"), ("hayabusa", "hayabusa")):
            if kind not in outputs:
                host[name] = {"status": "not_provided"}
                (problems if name == "plaso" else warnings).append(f"{name}: no output for this image")
                continue
            reject = lambda row, n=name: rf.write(json.dumps({"image": image["label"], "source": n, **row}) + "\n")
            try:
                s = load(client, index, kind, outputs[kind], image, run_id, reject, replace)
            except (EOFError, gzip.BadGzipFile) as e:
                problems.append(f"{name}: file is damaged or cut short ({e})")
                host[name] = {"status": "failed"}
                continue
            except Exception as e:
                problems.append(f"{name}: {type(e).__name__}: {e}")
                host[name] = {"status": "failed"}
                continue
            watch = s.pop("watch")
            if name == "plaso":
                host["clock"] = watch.report()
                save(rejects.with_name(f"clock-{image['image_id'][:16]}.json"), sorted(watch.guids))
            bad = problems_in(name, s)
            problems += bad
            host[name] = {"status": "failed" if bad else "ok", **{k: v for k, v in s.items() if v != {}}}

    s = host["plaso"]
    if "read" in s:
        s["families"] = {f: s["families"].get(f, 0) for f in [*FAMILIES, "other"]}
        if not s["read"]:
            problems.append("plaso: the timeline is empty")
        elif not s["families"]["event_logs"]:
            warnings.append("plaso: no event log records at all")
        elif "Security" not in s["channels"]:
            warnings.append("plaso: no Security log records (cleared, disabled or not extracted?)")
        unparsed = sum(n for k, n in s.get("xml", {}).items() if k not in ("ok", "cleaned"))
        if unparsed:
            warnings.append(f"plaso: {unparsed} event log records have no parsed fields, so only 'message' and 'raw' "
                            "can be searched")
        if "plaso_storage" in outputs:
            try:
                stored = plaso_counts(outputs["plaso_storage"])
            except sqlite3.DatabaseError as e:
                problems.append(f"plaso: can't read the .plaso file ({e})")
            else:
                host["plaso_storage"] = stored
                gap = stored["event"] - s["read"]
                if gap < 0:
                    problems.append("plaso: the timeline has more events than the .plaso file, so they don't belong together")
                elif gap > stored["event"] * max_missing:
                    problems.append(f"plaso: {gap} of {stored['event']} events are missing from the export")
                elif gap:
                    warnings.append(f"plaso: psort left out {gap} events as duplicates; export with -a for an exact check")
                for w in ("extraction_warning", "recovery_warning"):
                    if stored[w]:
                        warnings.append(f"plaso: {stored[w]} {w.replace('_', ' ')}s; review them with pinfo")
        else:
            warnings.append("plaso: no .plaso file, so export completeness wasn't checked")
    host["status"] = "failed" if problems else "ready_with_warnings" if warnings else "ready"
    host["finished"] = datetime.now(timezone.utc).isoformat()
    return host


def save(path: Path, data: dict) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2))
    os.replace(tmp, path)


def change(path: Path, case: str, index: str, fn) -> dict:
    """Apply fn to the manifest as it is now. Several loads can run at once, so never write back a copy read earlier."""
    with open(path.with_suffix(".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        m = json.loads(path.read_text()) if path.exists() else {"case": case, "hosts": {}}
        if m["case"] != case:
            raise IngestError(f"{path} belongs to case {m['case']!r}")
        m["index"] = index
        fn(m)
        save(path, m)
    return m


@contextlib.contextmanager
def only_loader(path: Path, label: str):
    """True if nobody else is loading this host. The lock goes away with the process, so a crash can't block a rerun."""
    with open(path.with_name(f"load-{hashlib.sha256(label.encode()).hexdigest()[:16]}.lock"), "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            yield True


def connect(insecure: bool) -> OpenSearch:
    try:
        url, auth = os.environ["OPENSEARCH_URL"], (os.environ["OPENSEARCH_USER"], os.environ["OPENSEARCH_PASS"])
    except KeyError as e:
        raise IngestError(f"Set {e.args[0]} first") from None
    return OpenSearch(url, http_auth=auth, verify_certs=not insecure and os.environ.get("OPENSEARCH_VERIFY", "true") != "false",
                      ssl_show_warn=False,
                      ca_certs=os.environ.get("OPENSEARCH_CA"), max_retries=5, retry_on_timeout=True, timeout=60)


def ensure_index(client, index: str) -> None:
    body = json.loads((HERE / "mapping.json").read_text())
    if not client.indices.exists(index=index):
        client.indices.create(index=index, body=body)
    else:                                                  # adds fields that are new since the index was made
        have = client.indices.get_mapping(index=index)[index]["mappings"].get("properties", {})      # OpenSearch refuses changes to old ones
        if new := {k: v for k, v in body["mappings"]["properties"].items() if k not in have}:
            client.indices.put_mapping(index=index, body={"properties": new})


def check_evidence(label: str, digest: str, host: dict, case: str) -> None:
    """What was processed must be the file that was registered with case.py evidence."""
    path = Path(os.environ.get("RIR_CUSTODY", "/custody")) / case / "evidence.json"
    known = json.loads(path.read_text()) if path.exists() else {}
    e = next((x for x in known.values() if x["label"] == label), None)
    host["evidence"] = e["status"] if e else "not registered, so nothing shows this file is unchanged since acquisition"
    if e and (not e["ok"] or e["sha256"] != digest):
        host["problems"].append(f"evidence: this file isn't the one that was registered, or doesn't match its acquisition hash ({e['status']})")
    if host["problems"]:
        host["status"] = "failed"


def compare_clocks(manifest: dict, folder: Path) -> dict:
    guids = {}
    for label, h in manifest["hosts"].items():
        path = folder / f"clock-{h['image_id'][:16]}.json"
        if h["status"].startswith("ready") and path.exists():
            guids[label] = json.loads(path.read_text())
    return clock.between(guids)


def run(client, case: str, host_map: dict, manifest_path: Path, only: str | None = None,
        replace: bool = False, max_missing: float = 0.02) -> bool:
    if not CASE_NAME.match(case):
        raise IngestError("Case name: lowercase letters, digits, - and _ only")
    images = [i for i in host_map["images"] if only in (None, i["label"])]
    if not images:
        raise IngestError(f"No image called {only!r} in the host map")
    index = f"rir-{case}"
    ensure_index(client, index)

    def known(m):
        for i in host_map["images"]:
            m["hosts"].setdefault(i["label"], {"status": "not_ingested", "image_id": i["image_id"]})

    def put(label, host): change(manifest_path, case, index, lambda m: m["hosts"].update({label: host}))
    change(manifest_path, case, index, known)

    good = True
    for image in images:
        with only_loader(manifest_path, image["label"]) as mine:
            if not mine:
                print(f"{image['label']}: another load of this host is still running, so this one left it alone")
                good = False
                continue
            run_id = f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:6]}"
            # Written first, so a crash can never leave a host looking ready.
            put(image["label"], {"status": "ingesting", "image_id": image["image_id"], "run_id": run_id})
            rejects = manifest_path.with_name(f"rejects-{run_id}.jsonl.gz")
            host = ingest_host(client, index, image, run_id, rejects, replace, max_missing)
            if any(host[s].get("invalid") or host[s].get("rejected") for s in ("plaso", "hayabusa")):
                host["rejects_file"] = str(rejects)
            else:
                rejects.unlink()
            check_evidence(image["label"], image["image_id"], host, case)
            put(image["label"], host)
        good &= host["status"] != "failed"
        print(f"{image['label']}: {host['status']}")
        for p in host["problems"]:
            print(f"  PROBLEM  {p}")
        for w in host["warnings"]:
            print(f"  warning  {w}")
    manifest = change(manifest_path, case, index, lambda m: m.update(clocks=compare_clocks(m, manifest_path.parent)))
    for m in manifest["clocks"]["measured"]:
        if abs(m["ahead_seconds"]) >= 5:
            print(f"  CLOCK    {m['host']} ran {m['ahead_seconds']} s ahead of {m['compared_with']}, {m['from']} to {m['to']}")
    return good


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--case", required=True)
    ap.add_argument("--map", type=Path, default=Path("host_map.json"))
    ap.add_argument("--manifest", type=Path, default=Path("manifest.json"))
    ap.add_argument("--only", metavar="LABEL", help="ingest one image, e.g. DC01.E01")
    ap.add_argument("--replace", action="store_true", help="delete this image's earlier records first")
    ap.add_argument("--max-missing", type=float, default=0.02,
                    help="share of .plaso events the export may lack before the host fails (default 0.02)")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (lab only)")
    a = ap.parse_args()
    try:
        ok = run(connect(a.insecure), a.case, json.loads(a.map.read_text()), a.manifest, a.only, a.replace, a.max_missing)
    except (IngestError, OSError, json.JSONDecodeError, OpenSearchException) as e:
        print(f"Stopped: {str(e)[:300]}", file=sys.stderr)
        return 2
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
