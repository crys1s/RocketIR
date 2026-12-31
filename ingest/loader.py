"""Try and load logs whose format an agent worked out. Always running, and out of the agents' reach.

Agents ask through the MCP server, which only writes a request. This service reads the
evidence, applies the format to every line, checks the count and reports back."""
from __future__ import annotations

import collections
import fcntl
import fnmatch
import gzip
import hashlib
import json
import multiprocessing
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from opensearchpy import helpers

import clouds
import existing
from formats import BadFormat, Format, Keep
from hostmap import sha256
from ingest import connect, doc_id, ensure_index, save

EVIDENCE, STATE, REQUESTS = (Path(os.environ.get(k, d)) for k, d in (("RIR_EVIDENCE", "/evidence"), ("RIR_STATE", "/state"), ("RIR_FINDINGS", "/findings")))
TRY_LINES, MUST_FIT = 200_000, 0.95


def tally() -> dict:
    return {**dict.fromkeys(("lines", "records", "blank", "comments", "headers", "continued", "unparsed", "bad_time", "assumed", "cut", "shortened", "left_out", "characters"), 0),
            "first": None, "last": None, "filled": collections.Counter(), "wrong_kind": collections.Counter(), "left_out_by": collections.defaultdict(collections.Counter)}


def iso(us):
    return None if us is None else datetime.fromtimestamp(us / 1e6, timezone.utc).isoformat()


def judge(f: Format, t: dict, path: Path, keep: Keep | None = None, several: bool = False) -> tuple[list[str], list[str]]:
    """(reasons not to load it, warnings)"""
    stop, warn = [], []
    n, fits = t["records"], t["records"] - t["unparsed"]
    if not n:
        return ([], ["The file is empty"]) if several else (["No records found"], [])
    if fits / n < MUST_FIT:
        stop.append(f"Only {fits} of {n} records fit this format; at least {MUST_FIT:.0%} must")
    elif t["unparsed"]:
        warn.append(f"{t['unparsed']} records don't fit and are kept as plain text")
    if f.time and fits:
        if t["bad_time"] / fits > 1 - MUST_FIT:
            stop.append(f"The time can't be read in {t['bad_time']} of {fits} records")
        elif t["bad_time"]:
            warn.append(f"{t['bad_time']} records have no readable time")
        if t["last"] and t["last"] / 1e6 > time.time() + 86400:
            stop.append(f"The latest time is in the future ({iso(t['last'])}), so the time format, zone or year is wrong")
        if t["assumed"]:
            warn.append(f"Timezone unknown in {t['assumed']} records: their times are stored as if UTC and may be hours off")
        if "%d" in f.time_format and "%m" in f.time_format and t.get("days", 32) <= 12 and "%Y-%m-%d" not in f.time_format:
            warn.append("Every day number is 12 or less, so day and month could be swapped")
    for k, bad in t["wrong_kind"].items():
        if bad / t["filled"][k] > 0.05:
            stop.append(f"{k}: {bad} of {t['filled'][k]} values aren't valid, so it is probably the wrong field")
        else:
            warn.append(f"{k}: {bad} values weren't valid and were left out")
    warn += [f"{k}: empty in every record" for k in f.fields if not t["filled"][k] and k not in f.preset_fields]
    if t["shortened"]:
        warn.append(f"{t['shortened']} very long values were shortened in the shared fields; the whole line is kept")
    if keep:
        if never := sorted(keep.named - keep.seen):
            stop.append(f"keep uses {', '.join(never)}, which no record has")
        elif t["left_out"] == n and not several:
            stop.append("keep leaves out every record")
    if t["cut"]:
        warn.append(f"{t['cut']} records over 1 MB were cut")
    return stop, warn


def logs_dir(case: str) -> Path:
    return EVIDENCE / case / "logs"


def find(case: str, name: str) -> Path:
    root = logs_dir(case).resolve()
    path = root / str(name).removeprefix("logs/")
    if not path.resolve().is_relative_to(root) or not path.is_file() or path.is_symlink():
        raise BadFormat(f"No file {name!r} in this case's logs folder")
    return path


def leave_out(t: dict, doc: dict) -> None:
    """Remember what was left out, so the gap can be described."""
    t["left_out"] += 1
    t["left_out_by"]["day"][doc.get("@timestamp", "no time")[:10]] += 1
    for k in ("action", "status", "method"):
        if k in doc and (len(t["left_out_by"][k]) < 1000 or doc[k] in t["left_out_by"][k]):
            t["left_out_by"][k][doc[k]] += 1


def read(f: Format, path: Path, most: int | None = None, keep: Keep | None = None, always: set = frozenset()) -> tuple[dict, list, list]:
    t, good, bad, days = tally(), [], [], 0
    for n, doc in f.documents(path, t):
        if "@timestamp" in doc:
            days = max(days, int(doc["@timestamp"][8:10]))
        if keep and not keep.wants(doc) and n not in always:
            leave_out(t, doc)
        elif doc["data_type"] == "other:unparsed":
            if len(bad) < 5:
                bad.append({"line": n, "text": doc["message"][:300]})
        elif len(good) < 3:
            good.append({k: v for k, v in doc.items() if k not in ("raw", "source", "ts_us")})
        if most and t["lines"] >= most:
            t["stopped_early"] = True
            break
    if days:
        t["days"] = days
    return t, good, bad


def summary(t: dict) -> dict:
    out = {**{k: v for k, v in t.items() if k not in ("first", "last", "filled", "wrong_kind", "days", "left_out_by", "characters") and v}, "first": iso(t["first"]), "last": iso(t["last"])}
    if t["left_out"]:
        out["loaded"] = t["records"] - t["left_out"]
        out["left_out_by"] = {k: dict(c.most_common(15)) for k, c in t["left_out_by"].items()}
    return out


def whole_size(path: Path, t: dict, seconds: float) -> dict:
    """How big the job is, judged from the part that was tried."""
    at_least = False                                      # True: too big to finish measuring, so treat it as over any limit
    if not t.get("stopped_early"):
        records, share = t["records"], 1.0
    elif path.suffix.lower() == ".gz":                    # unpacked to nowhere, just to learn its real size; stops at 2 GB
        whole, began = 0, time.monotonic()
        with gzip.open(path, "rb") as f:
            while whole < 2_000_000_000 and time.monotonic() - began < 30 and (chunk := f.read(4 << 20)):
                whole += len(chunk)
            more = bool(f.read(1))
        share = min(1.0, t["characters"] / whole)
        at_least = more
        records = round(t["records"] / share)
    else:
        share = min(1.0, t["characters"] / path.stat().st_size)
        records = round(t["records"] / share)
    kept = 1 - t["left_out"] / t["records"] if t["records"] else 0
    return {"file_bytes": path.stat().st_size, "text_bytes": round(t["characters"] / share), "records": records, "records_to_load": round(records * kept), "exact": not t.get("stopped_early"), "at_least": at_least,
            "minutes": round(seconds / share * (2 + kept) / 60, 1)}


def entries(path: Path) -> list[dict]:
    """A file the MCP server adds to. Only \\n ends an entry, because the text in one may contain U+2028. Left out: an entry still being written
    at the end, and half an entry that a full disk or power cut left, which records.append() marks on the next line."""
    lines = path.read_bytes().split(b"\n")[:-1] if path.exists() else []
    mark = b'{"cut_off":'
    return [json.loads(x) for x, after in zip(lines, lines[1:] + [b""]) if not x.startswith(mark) and not after.startswith(mark)]


def cited_lines(case: str, label: str) -> set[int]:
    """Lines that findings rest on. These are loaded whatever the filter says."""
    return {rec["line"] for f in entries(REQUESTS / case / "findings.jsonl") for rec in f["records"] if rec["image"] == label and rec.get("line")}


def answer(client, request: dict) -> dict:
    """One file, or several of the same kind such as a folder of rotated logs."""
    if request["format"].get("kind") in clouds.READERS:
        return cloud(client, request)
    names = request.get("files") or [request["file"]]
    if len(names) == 1:
        return one(client, request, names[0], False)
    results, each = [], max(200, TRY_LINES // len(names))
    for name in names:
        try:
            results.append(one(client, request, name, True, each))
        except BadFormat as e:
            results.append({"status": "needs_work", "file": name, "problems": [str(e)], "warnings": []})
    bad = [x for x in results if x["status"] not in ("fits", "loaded")]
    out = {"files": len(names), "problems": [f"{x['file']}: {p}" for x in bad for p in x["problems"]][:20],
           "warnings": list(dict.fromkeys(f"{x['file']}: {w}" for x in results for w in x["warnings"]))[:20]}
    if request["mode"] == "load":
        return {"status": "loaded" if not bad else "failed" if len(bad) == len(results) else "partly_loaded", **out,
                "records": sum(x.get("records", 0) for x in results), "not_loaded": [x["file"] for x in bad][:100]}
    good = [x for x in results if "whole_file" in x]
    counts, gone = collections.Counter(), collections.defaultdict(collections.Counter)
    for x in good:
        counts.update({k: v for k, v in x["counts"].items() if type(v) is int})
        for k, c in x["counts"].get("left_out_by", {}).items():
            gone[k].update(c)
    if good and counts["records"] and counts["left_out"] == counts["records"]:
        out["problems"].append("keep leaves out every record tried")
    size = {k: sum(x["whole_file"][k] for x in good) for k in ("file_bytes", "text_bytes", "records", "records_to_load", "minutes")}
    times = [x["counts"][k] for x in good for k in ("first", "last") if x["counts"].get(k)]
    return {"status": "needs_work" if out["problems"] else "fits", **out,
            "counts": {**counts, "first": min(times, default=None), "last": max(times, default=None), **({"left_out_by": {k: dict(c.most_common(15)) for k, c in gone.items()}} if gone else {})},
            "whole_file": {**size, "minutes": round(size["minutes"], 1), "exact": all(x["whole_file"]["exact"] for x in good), "at_least": any(x["whole_file"]["at_least"] for x in good)},
            "first_records": [x["first_records"][0] for x in good if x["first_records"]][:3], "records_that_do_not_fit": [y for x in good for y in x["records_that_do_not_fit"]][:5]}


def one(client, request: dict, name: str, several: bool, most: int = TRY_LINES) -> dict:
    case, f = request["case"], Format(request["format"])
    keep = Keep(request["keep"]) if request.get("keep") else None
    path = find(case, name)
    label = "logs/" + path.relative_to(logs_dir(case).resolve()).as_posix()
    if request["mode"] == "try":
        began = time.monotonic()
        t, good, bad = read(f, path, most, keep)
        stop, warn = judge(f, t, path, keep, several)
        return {"status": "needs_work" if stop else "fits", "file": label, "problems": stop, "warnings": warn, "counts": summary(t),
                "whole_file": whole_size(path, t, time.monotonic() - began), "first_records": good, "records_that_do_not_fit": bad}

    always, logs, digest = cited_lines(case, label), STATE / case / "logs.json", sha256([path])
    known = json.loads(logs.read_text()) if logs.exists() else {}
    if twin := next((k for k, v in known.items() if k != label and v.get("image_id") == digest and v["status"].startswith("ready")), None):
        note(case, label, {"status": "duplicate", "same_content_as": twin})
        return {"status": "loaded", "file": label, "records": 0, "warnings": [f"Same content as {twin}, so it wasn't loaded twice"], "problems": []}
    fresh = not known.get(label, {}).get("status", "").startswith("ready")
    if fresh:                                          # an earlier load stays usable until this one has passed its check
        note(case, label, {"status": "loading", "progress": "checking every line", "log_type": f.log_type, "format_by": request["by"]})
    t, _, _ = read(f, path, None, keep, always)        # the whole file must pass before anything is written
    stop, warn = judge(f, t, path, keep, several)
    expected = t["records"] - t["left_out"]
    if stop:
        if fresh:
            note(case, label, {"status": "failed", "problems": stop, "log_type": f.log_type, "format_by": request["by"]})
        return {"status": "needs_work", "file": label, "problems": stop, "warnings": warn, "counts": summary(t)}
    index, run_id = f"rir-{case}", uuid.uuid4().hex[:12]
    ensure_index(client, index)
    mine = [{"term": {"image_id": digest}}, {"term": {"source": "other"}}]
    entry = {"status": "loading", "image_id": digest, "log_type": f.log_type, "format_id": request["id"], "format_by": request["by"]}
    note(case, label, entry)
    client.indices.refresh(index=index)
    client.delete_by_query(index=index, body={"query": {"bool": {"filter": mine}}}, params={"conflicts": "proceed", "refresh": "true"}, request_timeout=3600)
    sent, taken, again = 0, 0, tally()

    def actions():
        nonlocal sent
        for n, doc in f.documents(path, again):
            if keep and not keep.wants(doc) and n not in always:
                continue
            sent += 1
            if sent % 500_000 == 0:
                note(case, label, {**entry, "progress": f"{sent} of {expected}"})
            yield {"_op_type": "index", "_index": index, "_id": doc_id(digest, n), **doc, "image": label, "image_id": digest, "run_id": run_id,
                   "source_path": label, "format_id": request["id"]}
    for ok, _ in helpers.streaming_bulk(client, actions(), chunk_size=1000, max_chunk_bytes=20 << 20, max_retries=6, raise_on_error=False, request_timeout=120):
        taken += ok
    client.indices.refresh(index=index)
    held = client.count(index=index, body={"query": {"bool": {"filter": mine}}})["count"]
    if not sent == taken == held == expected or sha256([path]) != digest:
        note(case, label, {**entry, "status": "failed"})
        return {"status": "failed", "file": label, "warnings": warn, "problems": [f"{expected} records to load, {taken} accepted, {held} in the index"]}
    entry.update(status="ready_with_warnings" if warn else "ready", records=held, counts=summary(t), warnings=warn,
                 fields=sorted(k for k in f.fields if t["filled"][k]), finished=datetime.now(timezone.utc).isoformat())
    if keep:
        entry["partial"] = {"loaded": held, "of": t["records"], "keep": request["keep"], "why": request.get("why"), "approved_by": request.get("approved_by")}
    note(case, label, entry)
    return {"status": "loaded", "file": label, "records": held, "warnings": warn, "problems": [], "counts": summary(t)}


TRY_SECONDS = float(os.environ.get("RIR_TRY_SECONDS", 60))          # less than the server waits for an answer


def cloud(client, request: dict) -> dict:
    """Cloud logs in any number of files. They become one piece of evidence for each account, subscription or project, and every record is counted."""
    reader = clouds.READERS[request["format"]["kind"]]
    case, wanted, root = request["case"], request["file"], logs_dir(request["case"])
    if not wanted.startswith("logs/"):
        raise BadFormat("Name the folder as case_status lists it, such as logs/aws/")
    files = [(k, p) for k, p in on_disk(case) if fnmatch.fnmatchcase(k, wanted + "*" if wanted.endswith("/") else wanted)]
    if not files:
        raise BadFormat(f"No files match {wanted!r} in this case's logs folder")
    keep, always = Keep(request["keep"]) if request.get("keep") else None, cited_refs(case)
    wants = lambda d: not keep or keep.wants(d) or d["_id"] in always
    began, trying, seen = time.monotonic(), request["mode"] == "try", reader()
    kept, left, first, gone = collections.Counter(), 0, [], collections.defaultdict(collections.Counter)
    for label, d in seen.go(files, (lambda: time.monotonic() - began > TRY_SECONDS) if trying else None):
        if wants(d):
            kept[label] += 1
            if len(first) < 3:
                first.append({k: v for k, v in d.items() if k not in ("raw", "source", "ts_us", "log", "_id")})
        else:
            left += 1
            gone["day"][d["@timestamp"][:10]] += 1
            gone["action"][d.get("action", "none")[:200]] += 1
    seconds, unique, accounts = time.monotonic() - began, sum(kept.values()) + left, seen.report()
    stop, warn = [], []
    if not unique:
        stop.append(f"No {reader.name} records found." + "".join(f" {k}: {v}." for k, v in list(seen.skipped.items())[:3]))
    elif seen.unread / seen.records > 1 - MUST_FIT:
        stop.append(f"{seen.unread} of {seen.records} records aren't {reader.name} records")
    elif seen.unread:
        warn.append(f"{seen.unread} records aren't readable {reader.name} records and are left out")
    if keep and unique:
        if never := sorted(keep.named - keep.seen):
            stop.append(f"keep uses {', '.join(never)}, which no record has")
        elif left == unique:
            stop.append("keep leaves out every record")
    if unique and max(a["last"] for a in seen.accounts.values()) / 1e6 > time.time() + 86400:
        warn.append("Some records are dated in the future")
    if seen.skipped:
        warn.append(f"{len(seen.skipped)} file(s) could not be read as {reader.name} and stay on the unread list: " + "; ".join(f"{k}: {v}" for k, v in list(seen.skipped.items())[:5]))
    if seen.conflicts:
        warn.append(f"{seen.conflicts} record(s) share an event ID with a record that says something else. Both are kept, marked cloud_conflict. One may have been edited.")
    warn += seen.export_notes()
    if left:
        warn.append(f"Only {unique - left:,} of {unique:,} records are kept by the filter")
    counts = {"records": unique, "repeats_removed": seen.repeats, "files": len(seen.files), "first": min((a["first"] for a in accounts.values() if a.get("first")), default=None),
              "last": max((a["last"] for a in accounts.values() if a.get("last")), default=None), **({"left_out": left, "left_out_by": {k: dict(c.most_common(15)) for k, c in gone.items()}} if left else {})}
    if trying:
        share = len(seen.files) / len(files) if seen.stopped else 1
        if seen.stopped:
            warn.append(f"Only {len(seen.files):,} of {len(files):,} files were read in the time allowed, so accounts, regions and missing files below are incomplete. Loading reads them all.")
        shown = {seen.label(k): v for k, v in list(accounts.items())[:20]}
        return {"status": "needs_work" if stop else "fits", "file": wanted, "problems": stop, "warnings": warn, "counts": counts, "accounts": shown, **({"more_accounts": len(accounts) - 20} if len(accounts) > 20 else {}),
                "whole_file": {"file_bytes": sum(p.stat().st_size for _, p in files), "text_bytes": round(seen.text / share), "records": round(unique / share), "records_to_load": round((unique - left) / share),
                               "exact": not seen.stopped, "at_least": False, "minutes": round(seconds / share * 3 / 60, 1)}, "first_records": first, "records_that_do_not_fit": []}

    known = json.loads((STATE / case / "logs.json").read_text()) if (STATE / case / "logs.json").exists() else {}
    labels = {seen.label(a): v for a, v in accounts.items()}
    if other := sorted(k for k, v in known.items() if v["status"] == "part_of" and not v.get("role") and k not in seen.files and set(v["of"]) & set(labels) and (root / k.removeprefix("logs/")).exists()):
        stop.append(f"{', '.join(sorted(set(known[other[0]]['of']) & set(labels)))} was already loaded from other files too, such as {other[0]}. Loading only these would drop those records. Use a folder that holds them all, such as logs/")
    if stop:
        return {"status": "needs_work", "file": wanted, "problems": stop, "warnings": warn, "counts": counts}
    ids = {k: hashlib.sha256("\n".join([k, json.dumps(request.get("keep"), sort_keys=True), *sorted(i["sha"] for i in seen.files.values() if k.split("/", 1)[1] in i["accounts"] and "sha" in i)]).encode()).hexdigest() for k in labels}
    index, run_id, base = f"rir-{case}", uuid.uuid4().hex[:12], {"log_type": reader.log_type, "format_id": request["id"], "format_by": request["by"], "cloud": reader.cloud}
    ensure_index(client, index)
    note_all(case, {k: {**base, "status": "loading", "image_id": ids[k]} for k in labels})
    client.indices.refresh(index=index)
    client.delete_by_query(index=index, body={"query": {"bool": {"filter": [{"terms": {"image": list(labels)}}, {"term": {"source": "other"}}]}}}, params={"conflicts": "proceed", "refresh": "true"}, request_timeout=3600)
    sent, taken, again = collections.Counter(), 0, reader()

    def actions():
        for label, d in again.go(files):
            if wants(d):
                sent[label] += 1
                yield {"_op_type": "index", "_index": index, **d, "image": label, "image_id": ids.get(label, "new"), "run_id": run_id, "format_id": request["id"]}
    for ok, _ in helpers.streaming_bulk(client, actions(), chunk_size=1000, max_chunk_bytes=20 << 20, max_retries=6, raise_on_error=False, request_timeout=120):
        taken += ok
    client.indices.refresh(index=index)
    held = {k: client.count(index=index, body={"query": {"bool": {"filter": [{"term": {"image_id": ids[k]}}, {"term": {"source": "other"}}]}}})["count"] for k in labels}
    same = {k: i.get("sha") for k, i in seen.files.items()} == {k: i.get("sha") for k, i in again.files.items()}
    if not (same and sent == kept and taken == sum(kept.values()) and all(held[k] == kept[k] for k in labels)):
        note_all(case, {k: {**base, "status": "failed"} for k in labels})
        return {"status": "failed", "file": wanted, "warnings": warn, "problems": [f"{sum(kept.values())} records to load, {taken} accepted, {sum(held.values())} in the index" + ("" if same else ". A file changed while it was being read")]}
    done, new = datetime.now(timezone.utc).isoformat(), {}
    for k, v in labels.items():
        total = v["records"]
        new[k] = {**base, **v, "status": "ready_with_warnings" if v["records"] and (v["warnings"] or warn) else "ready" if v["records"] else "no_logs", "image_id": ids[k], "records": held[k], "warnings": v["warnings"] + warn, "finished": done}
        if keep:
            new[k]["partial"] = {"loaded": held[k], "of": total, "keep": request["keep"], "why": request.get("why"), "approved_by": request.get("approved_by")}
    for k, i in seen.files.items():
        new[k] = {"status": "part_of", "of": sorted(seen.label(a) for a in i["accounts"]), "bytes": (root / k.removeprefix("logs/")).stat().st_size, **({"role": i["role"]} if "role" in i else {})}
    note_all(case, new)
    return {"status": "loaded", "file": wanted, "records": sum(held.values()), "problems": [], "warnings": warn, "counts": counts, "accounts": dict(list(labels.items())[:20])}


def cited_refs(case: str) -> set[str]:
    return {rec["ref"] for f in entries(REQUESTS / case / "findings.jsonl") for rec in f["records"]}


def note(case: str, label: str, entry: dict) -> None:
    note_all(case, {label: entry})


def note_all(case: str, entries: dict) -> None:
    path = STATE / case / "logs.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path.with_suffix(".lock"), "w") as lock:        # big loads run beside this process
        fcntl.flock(lock, fcntl.LOCK_EX)
        all_logs = json.loads(path.read_text()) if path.exists() else {}
        new = {k: v for k, v in entries.items() if v["status"] != "not_loaded" or k not in all_logs}
        if new:
            save(path, {**all_logs, **new})


def on_disk(case: str) -> list[tuple[str, Path]]:
    """Every file in the case's logs folder, however many there are."""
    root = logs_dir(case)
    return [("logs/" + p.relative_to(root).as_posix(), p) for p in sorted(root.rglob("*")) if p.is_file() and not p.is_symlink()] if root.is_dir() else []


def notice_files(case: str) -> None:
    """List files nobody has loaded, so agents can't overlook them."""
    path = STATE / case / "logs.json"
    known = json.loads(path.read_text()) if path.exists() else {}
    if new := {k: {"status": "not_loaded", "bytes": p.stat().st_size} for k, p in on_disk(case) if k not in known}:
        note_all(case, new)


def do(client, r: dict, out: Path) -> None:
    try:
        result = existing.look(r) if r["mode"] == "index-look" else existing.load(client, r) if r["mode"] == "index-load" else answer(client, r)
    except (BadFormat, existing.CantUse) as e:
        result = {"status": "needs_work", "problems": [str(e)]}
    except Exception as e:
        print(f"{r['id']}: {e!r}", file=sys.stderr, flush=True)
        result = {"status": "failed", "problems": [f"{type(e).__name__} while reading or loading. Nothing can be concluded from this."]}
    save(out, result)


def load_beside(r: dict, out: Path) -> None:
    do(connect(False), r, out)


def work(client, beside: dict | None = None) -> int:
    """Answer every request that has no answer yet. With beside, loads run in one other process, so a long one never holds up a try."""
    done = 0
    if beside:
        for out, p in list(beside.items()):
            if not p.is_alive():
                if not out.exists():
                    save(out, {"status": "failed", "problems": ["The load stopped unexpectedly, perhaps out of memory. Nothing can be concluded from this."]})
                del beside[out]
    for requests in sorted(REQUESTS.glob("ir-*/formats.jsonl")):
        case = requests.parent.name
        answers = STATE / case / "formats"
        for r in entries(requests):
            r = {**r, "case": case}
            out = answers / f"{r['id']}-{r['mode']}.json"
            if out.exists() or (beside and out in beside):
                continue
            answers.mkdir(parents=True, exist_ok=True)
            if beside is None or r["mode"] in ("try", "index-look"):
                do(client, r, out)
            elif not beside:
                beside[out] = multiprocessing.get_context("spawn").Process(target=load_beside, args=(r, out))
                beside[out].start()
            done += 1
    return done


def main():
    client, looked, beside = connect(False), 0.0, {}
    while True:
        try:
            work(client, beside)
            if time.time() - looked > 10:
                for d in EVIDENCE.glob("ir-*"):
                    notice_files(d.name)
                looked = time.time()
        except Exception as e:
            print(f"loader: {e!r}", file=sys.stderr, flush=True)
        time.sleep(1)


if __name__ == "__main__":
    main()
