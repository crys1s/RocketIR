"""Start a case from an OpenSearch index someone already made, with psort, Timesketch or Winlogbeat.

The records are copied into the case's own index through the same code as a normal load. The original
index is only read. That costs disk space, but searches, refs, counts and case separation then work
exactly as they do for evidence RocketIR processed itself."""
from __future__ import annotations

import collections
import contextlib
import gzip
import hashlib
import json
import os
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from opensearchpy import OpenSearch, helpers

import clock
from groups import add_groups
from hostmap import EVIDENCE_EXT
from ingest import change as change_manifest
from ingest import (EPOCH, FAMILIES, SCHEMA, compare_clocks, connect, count, doc_id, ensure_index, event_fields, first, flat, new_stats,
                    only_loader, plaso_counts, plaso_doc, save, tidy, to_int)

NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,200}")                         # one plain index: no wildcard, list or hidden index
LOOK_SECONDS, MOST_UNKNOWN = float(os.environ.get("RIR_LOOK_SECONDS", 45)), 0.05
PSORT_ONLY = {"path_spec", "tag", "datetime", "source_short", "source_long", "__ts_timeline_id", "__ts_emojis", "comment", "label"}
IMAGE_IN_SPEC = re.compile(r'"location": "([^"]+)", "type_indicator": "OS"')


class CantUse(Exception):
    """Why this index can't be used, in words for the investigator."""


def source():
    """Where existing indexes live: the server named in .env, or RocketIR's own OpenSearch for import-* indexes."""
    if url := os.environ.get("SOURCE_OPENSEARCH_URL"):
        user = os.environ.get("SOURCE_OPENSEARCH_USER")
        return OpenSearch(url, http_auth=(user, os.environ.get("SOURCE_OPENSEARCH_PASS", "")) if user else None, ssl_show_warn=False,
                          verify_certs=os.environ.get("SOURCE_OPENSEARCH_VERIFY", "true") != "false", max_retries=5, retry_on_timeout=True, timeout=60), True
    return connect(False), False


def check_name(index: str, outside: bool) -> None:
    if not NAME.fullmatch(index):
        raise CantUse(f"{index!r} isn't one plain index name. Give a single index, without wildcards.")
    if not outside and not index.startswith("import-"):          # rir-* are other cases
        raise CantUse("In RocketIR's own OpenSearch, only indexes named import-... can be used, so one case can't open another's. "
                      "For an index on another server, set SOURCE_OPENSEARCH_URL in .env.")


def kind(d: dict) -> str | None:
    if isinstance(d.get("data_type"), str) and ("timestamp" in d or "datetime" in d) and d["data_type"] != "-":
        return "plaso"
    if isinstance(d.get("winlog"), dict):
        return "winlogbeat"
    return None


def came_from(d: dict) -> str:
    """The disk image a record came from, or else the computer that wrote it."""
    if m := IMAGE_IN_SPEC.search(d["path_spec"] if isinstance(d.get("path_spec"), str) else json.dumps(d.get("path_spec") or d.get("pathspec") or "")):
        return re.split(r"[/\\]", m[1])[-1]
    return first(d, "hostname", "host_name") or first(d.get("winlog") or {}, "computer_name") or first(d.get("host") or {}, "name", "hostname") or ""


def convert(d: dict, image: dict) -> tuple[str, dict]:
    line = json.dumps(d, sort_keys=True, ensure_ascii=False)
    if (k := kind(d)) == "plaso":
        e = {a: b for a, b in d.items() if a not in PSORT_ONLY and b != "-"}                # psort writes "-" for "no value"
        if not isinstance(e.get("timestamp"), int):
            e["timestamp"] = clock.when(d.get("datetime"))
        return plaso_doc(e, line, image)
    if k == "winlogbeat":
        w, us = d["winlog"], clock.when(d.get("@timestamp"))
        data = {a: b for part in ("event_data", "user_data") for a, b in (w.get(part) or {}).items() if b not in (None, "")}
        doc = {"@timestamp": clock.iso(us) if us is not None else None, "ts_us": us, "time_desc": "Event logged", "source": "plaso", "data_type": "windows:evtx:record",
               "parser": "winlogbeat", "host_reported": first(w, "computer_name"), "message": d.get("message"), "event_id": to_int(w.get("event_id") or (d.get("event") or {}).get("code")),
               "record_id": to_int(w.get("record_id")), "channel": w.get("channel"), "provider": w.get("provider_name"), "xml_status": "ok", "win": flat(data), "raw": line,
               **{a: b for a, b in event_fields(data).items() if b is not None}}
        return doc_id(image["image_id"], line), add_groups(tidy(doc))
    us = next((t for f in ("@timestamp", "datetime", "timestamp") if (t := clock.when(d.get(f)) if isinstance(d.get(f), str) else None) is not None), None)
    return doc_id(image["image_id"], line), tidy({"@timestamp": clock.iso(us) if us is not None else None, "ts_us": us, "source": "plaso", "data_type": "unknown", "parser": "existing index",
                                                  "message": str(d.get("message") or line)[:30000], "attrs": flat(d), "raw": line})


def evidence_files(case: str) -> dict[str, dict]:
    """Evidence files on the case, with what was registered about them."""
    path, root = Path(os.environ.get("RIR_CUSTODY", "/custody")) / case / "evidence.json", Path(os.environ.get("RIR_EVIDENCE", "/evidence")) / case
    known = {e["label"]: e for e in (json.loads(path.read_text()) if path.exists() else {}).values()}
    here = {p.name: p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in EVIDENCE_EXT and p.relative_to(root).parts[0] not in ("logs", "memory")} if root.is_dir() else {}
    return {n: {**known.get(n, {}), "path": here.get(n)} for n in {*known, *here}}


def label_for(name: str, index: str, files: dict) -> str:
    """The evidence file this belongs to, if exactly one has the same name. DC01.harbor.example and DC01.dd both fit DC01.E01."""
    if not name:
        return f"{index} (no computer name)"
    short = {name.lower(), Path(name).stem.lower(), name.split(".")[0].lower()}
    exact, close = [f for f in files if f.lower() == name.lower()], [f for f in files if Path(f).stem.lower() in short]
    return exact[0] if exact else close[0] if len(close) == 1 else name


def look(r: dict) -> dict:
    """What is in the index, without loading anything."""
    es, outside = source()
    check_name(r["index"], outside)
    if not es.indices.exists(index=r["index"]):
        raise CantUse(f"There is no index called {r['index']} on " + (os.environ["SOURCE_OPENSEARCH_URL"].split("@")[-1] if outside else "RocketIR's OpenSearch"))
    total = es.count(index=r["index"], body={"query": {"match_all": {}}})["count"]
    if not total:
        raise CantUse(f"{r['index']} is empty")
    files, kinds, found, types, names, times, seen = evidence_files(r["case"]), collections.Counter(), collections.Counter(), collections.Counter(), collections.defaultdict(collections.Counter), [], 0
    if r.get("all_from") and r["all_from"] not in files:
        raise CantUse(f"{r['all_from']} isn't an evidence file on this case. Files: {', '.join(sorted(files)) or 'none'}")
    end, sample = time.monotonic() + LOOK_SECONDS, None
    for hit in helpers.scan(es, index=r["index"], query={"query": {"match_all": {}}}, size=2000, clear_scroll=False, request_timeout=120):
        d = hit["_source"]
        seen += 1
        k = kind(d)
        kinds[k or "unknown"] += 1
        where = came_from(d)
        label = r.get("all_from") or label_for(where, r["index"], files)
        found[label] += 1
        names[label][first(d, "hostname") or first(d.get("winlog") or {}, "computer_name") or where] += 1
        types[d.get("data_type") or ("windows:evtx:record" if k else "unknown")] += 1
        us = d["timestamp"] if isinstance(d.get("timestamp"), int) else clock.when(d.get("datetime") or d.get("@timestamp"))
        if us and d.get("timestamp_desc") != "Not a time":
            times = [min(times[0], us), max(times[1], us)] if times else [us, us]
        sample = sample or {a: str(b)[:200] for a, b in list(d.items())[:12]}
        if time.monotonic() > end:
            break
    warn = []
    if kinds["unknown"] / seen > MOST_UNKNOWN:
        raise CantUse(f"{kinds['unknown']:,} of {seen:,} records aren't in a known layout (psort, Timesketch or Winlogbeat). Export them to a file, put it in the case's logs folder, "
                      f"and use try_log_format. First record: {json.dumps(sample)[:600]}")
    if kinds["unknown"]:
        warn.append(f"{kinds['unknown']:,} records have an unknown layout. They're kept as text, so only their message can be searched")
    if seen < total:
        warn.append(f"Only the first {seen:,} of {total:,} records were looked at, so more computers may turn up")
    if types and not any(t.startswith(FAMILIES["event_logs"]) for t in types):
        warn.append("No Windows event logs were seen")
    if missing := sorted(f for f in files if f not in found):
        warn.append(f"Evidence with nothing in this index: {', '.join(missing)}")
    if loose := sorted(l for l in found if l not in files):
        warn.append(f"No evidence file matches: {', '.join(loose)}. These can be searched, but not checked against an original")
    return {"status": "fits", "index": r["index"], "records": total, "looked_at": seen, "layout": dict(kinds), "from": clock.iso(times[0]) if times else None, "to": clock.iso(times[1]) if times else None,
            "hosts": [{"evidence": l, "records_seen": n, "has_evidence_file": l in files, "computer_names": [a for a, _ in names[l].most_common(4) if a]} for l, n in found.most_common(100)],
            "record_types": dict(types.most_common(15)), "warnings": warn, "problems": []}


def load(client, r: dict) -> dict:
    with contextlib.ExitStack() as held:                    # a lock per host, kept until the load ends
        return copy(client, r, held)


def copy(client, r: dict, held: contextlib.ExitStack) -> dict:
    """Copy every record into the case's index, and prove that none was lost."""
    es, outside = source()
    check_name(r["index"], outside)
    case, name, files = r["case"], r["index"], evidence_files(r["case"])
    index, run_id = f"rir-{case}", f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:6]}"
    state = Path(os.environ.get("RIR_STATE", "/state")) / case
    path = state / "manifest.json"
    state.mkdir(parents=True, exist_ok=True)
    ensure_index(client, index)
    before = es.count(index=name, body={"query": {"match_all": {}}})["count"]

    def change(fn): change_manifest(path, case, index, fn)

    hosts: dict[str, dict] = {}

    def host_for(d: dict) -> dict:
        label = r.get("all_from") or label_for(came_from(d), name, files)
        if label not in hosts:
            e = files.get(label, {})
            h = hosts[label] = {"label": label, "image_id": e.get("sha256") or hashlib.sha256(f"index:{name}:{label}".encode()).hexdigest(), "names": collections.Counter(), "stats": new_stats(), "span": {}, "rejects": []}

            if not held.enter_context(only_loader(path, label)):
                del hosts[label]
                raise CantUse(f"{label} is being loaded by another run. Wait for it to finish, then ask again.")

            def start(m):
                old = m["hosts"].get(label, {})
                if str(old.get("status", "")).startswith("ready") and old.get("existing_index") != name:
                    raise CantUse(f"{label} is already loaded from {old.get('existing_index') or 'its own processing'}. Loading it again would count its records twice.")
                m["hosts"][label] = {"status": "ingesting", "image_id": h["image_id"], "run_id": run_id, "existing_index": name}
            change(start)
            client.indices.refresh(index=index)
            client.delete_by_query(index=index, body={"query": {"bool": {"filter": [{"term": {"image_id": h["image_id"]}}, {"term": {"source": "plaso"}}]}}},
                                   params={"conflicts": "proceed", "refresh": "true"}, request_timeout=3600)
        return hosts[label]

    waiting: dict[str, list] = collections.defaultdict(list)          # by id, because a retried record comes back out of order

    def actions():
        for hit in helpers.scan(es, index=name, query={"query": {"match_all": {}}}, size=1000, raise_on_error=True, clear_scroll=False, request_timeout=120):
            d = hit["_source"]
            h = host_for(d)
            h["stats"]["read"] += 1
            h["names"][first(d, "hostname") or first(d.get("winlog") or {}, "computer_name") or ""] += 1
            key, doc = convert(d, h)
            waiting[key].append((h, doc))
            yield {"_op_type": "index", "_index": index, "_id": key, **doc, "image": h["label"], "image_id": h["image_id"], "run_id": run_id}

    try:
        for ok, item in helpers.streaming_bulk(client, actions(), chunk_size=1000, max_chunk_bytes=20 << 20, max_retries=6, raise_on_error=False, request_timeout=120):
            key = item["index"]["_id"]
            h, doc = waiting[key].pop(0)
            if not waiting[key]:
                del waiting[key]
            s = h["stats"]
            if not ok:
                s["rejected"] += 1
                h["rejects"].append({"id": item["index"].get("_id"), "reason": item["index"].get("error"), "raw": doc.get("raw", "")[:2000]})
            elif item["index"].get("result") == "updated":           # psort writes event records twice, once for each time it has
                s["repeated"] += 1
            else:
                s["indexed"] += 1
                count(s, doc)
                if doc.get("xml_status") and (at := doc.get("@timestamp")):
                    lo, hi = h["span"].get(ch := doc.get("channel", "unknown"), (at, at))
                    h["span"][ch] = (min(lo, at), max(hi, at))
    except Exception as e:
        why = str(e) if isinstance(e, CantUse) else f"{type(e).__name__}: {e}"[:400]
        change(lambda m: [m["hosts"][l].update(status="failed", problems=[f"index {name}: {why}"]) for l in hosts if m["hosts"].get(l, {}).get("run_id") == run_id])
        raise CantUse(f"The load stopped: {why}") from None
    client.indices.refresh(index=index)
    after = es.count(index=name, body={"query": {"match_all": {}}})["count"]
    read = sum(h["stats"]["read"] for h in hosts.values())
    all_problems = [] if before == after == read else [f"index {name}: it held {before} records at the start and {after} at the end, and {read} were read"]
    done, warn_all = {}, []
    for label, h in hosts.items():
        s = h["stats"]
        watch, problems, warnings = s.pop("watch"), list(all_problems), [f"Copied from the existing index {name}. RocketIR didn't process this evidence, so it can't tell what that processing left out"]
        s["found_in_index"] = client.count(index=index, body={"query": {"bool": {"filter": [{"term": {"image_id": h["image_id"]}}, {"term": {"run_id": run_id}}]}}})["count"]
        s["sent"], s["left_from_earlier_runs"] = s["read"], 0
        if s["read"] != s["indexed"] + s["repeated"] + s["rejected"]:
            problems.append(f"index {name}: read {s['read']} records but accounted for a different number")
        if s["rejected"]:
            problems.append(f"index {name}: OpenSearch rejected {s['rejected']} records")
            with gzip.open(state / f"rejects-{run_id}.jsonl.gz", "at") as f:
                f.writelines(json.dumps({"image": label, **x}, default=str) + "\n" for x in h["rejects"])
        if s["found_in_index"] != s["indexed"]:
            problems.append(f"index {name}: {s['indexed']} records accepted, but the case's index holds {s['found_in_index']}")
        for ch, (lo, hi) in h["span"].items():
            s["channels"][ch].update(first=lo, last=hi)
        s["families"] = {f: s["families"].get(f, 0) for f in [*FAMILIES, "other"]}
        if not s["families"]["event_logs"]:
            warnings.append("No event log records at all")
        elif "Security" not in s["channels"]:
            warnings.append("No Security log records (cleared, disabled or not extracted?)")
        if n := s["data_types"].get("unknown"):
            warnings.append(f"{n} records have an unknown layout and are kept as text")
        e = files.get(label)
        if e is None:
            warnings.append("No evidence file with this name is on the case, so nothing can be checked against an original")
        elif e.get("path") and e["path"].suffix.lower() == ".plaso":
            stored, held = plaso_counts(e["path"])["event"], s["read"]
            if held > stored:
                problems.append(f"The index has {held} records for {label}, but the .plaso file has only {stored}, so they don't belong together")
            elif held < stored:
                (problems if stored - held > stored * 0.02 else warnings).append(f"{stored - held} of {stored} events in {label} aren't in the index")
        save(state / f"clock-{h['image_id'][:16]}.json", sorted(watch.guids))
        warn_all += [f"{label}: {w}" for w in warnings[1:]]
        done[label] = {"schema": SCHEMA, "label": label, "image_id": h["image_id"], "run_id": run_id, "existing_index": name, "approved_by": r.get("approved_by"),
                       "reported_names": {a: b for a, b in h["names"].most_common(20) if a}, "files": {}, "problems": problems, "warnings": warnings, "clock": watch.report(),
                       "plaso": {"status": "failed" if problems else "ok", **{a: b for a, b in s.items() if b != {}}}, "hayabusa": {"status": "not_provided"},
                       "evidence": e["status"] if e and e.get("status") else "not registered, so nothing shows this file is unchanged since acquisition",
                       "status": "failed" if problems else "ready_with_warnings", "finished": datetime.now(timezone.utc).isoformat()}

    def finish(m):
        m["hosts"].update(done)
        m["clocks"] = compare_clocks(m, state)
    change(finish)
    bad = [p for h in done.values() for p in h["problems"]]
    return {"status": "failed" if bad else "loaded", "index": name, "records": read, "hosts": {l: h["status"] for l, h in done.items()}, "problems": list(dict.fromkeys(bad))[:20], "warnings": warn_all[:20]}
