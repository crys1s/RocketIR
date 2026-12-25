"""Load Volatility 3 results, one file per plugin, and count every row.

    python memory.py <case>          reads /processed/<case>/memory/<capture>/<plugin>.jsonl"""
from __future__ import annotations

import hashlib
import json
import ntpath
import os
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from opensearchpy import helpers

from groups import add_groups
from ingest import EPOCH, check_evidence, connect, doc_id, ensure_index, flat, tidy, to_int, to_ip
from loader import note

MEANS = {"CreateTime": "Process started", "Create Time": "Session process started", "Created": "Connection created", "LoadTime": "Module loaded",
         "Last Run Time": "Task last ran", "Last Updated": "Last run", "Last Write Time": "Key written"}


def rows(node: dict, depth: int = 0):
    """pstree nests children inside their parent."""
    children = node.pop("__children", None) or []
    yield {**node, **({"depth": depth} if depth else {})}
    for c in children:
        yield from rows(c, depth + 1)


def value(row: dict, *names):
    return next((row[n] for n in names if row.get(n) not in (None, "", "N/A", "-", "Disabled")), None)


def document(plugin: str, row: dict) -> dict:
    name = value(row, "ImageFileName", "Process", "Owner") or (row.get("Name") if plugin == "psxview" else None)
    path = value(row, "Path", "MappedPath", "Dll", "Binary", "Binary (Registry)")
    cmd = value(row, "Cmd", "Args", "Action", "Binary", "Binary (Registry)")
    doc = {"source": "memory", "data_type": f"memory:{plugin}", "raw": json.dumps(row, sort_keys=True, ensure_ascii=False), "attrs": flat(row),
           "message": " ".join(f"{k}={v}" for k, v in row.items() if v not in (None, "") and k not in ("Hexdump", "Disasm"))[:30_000],
           "pid": to_int(value(row, "PID", "Pid", "Process ID")), "ppid": to_int(row.get("PPID")),
           "proc_name": str(name) if name else None, "proc_cmd": str(cmd) if cmd else None, "file_path": str(path) if path else None,
           "proc_path": str(path) if path and plugin == "pstree" else None,
           "src_ip": to_ip(row.get("LocalAddr")), "src_port": to_int(row.get("LocalPort")),
           "dst_ip": to_ip(row.get("ForeignAddr")), "dst_port": to_int(row.get("ForeignPort")),
           "service_name": str(row["Name"]) if plugin == "svcscan" and row.get("Name") else None, "user": value(row, "User Name")}
    if doc["proc_cmd"] and not doc["proc_name"] and plugin == "scheduled_tasks":
        doc["proc_name"] = ntpath.basename(doc["proc_cmd"])
    for k, meaning in MEANS.items():
        try:
            t = datetime.fromisoformat(str(row[k]).replace("Z", "+00:00"))
        except (KeyError, ValueError):
            continue
        t = t if t.tzinfo else t.replace(tzinfo=timezone.utc)
        if t.year > 1980:
            doc.update({"@timestamp": t.astimezone(timezone.utc).isoformat(), "ts_us": round((t - EPOCH).total_seconds() * 1e6), "time_desc": meaning})
            break
    return add_groups(tidy(doc))


def read(path: Path) -> list[dict]:
    return [r for line in path.read_text(errors="replace").splitlines() if line.strip() for r in rows(json.loads(line))]


def notable(found: dict[str, list[dict]]) -> list[str]:
    """Plain comparisons between plugins. Leads, not verdicts."""
    out, live = [], {(r.get("PID"), r.get("CreateTime")) for r in found.get("pslist", [])}
    if live and "psscan" in found:
        odd = [r for r in found["psscan"] if (r.get("PID"), r.get("CreateTime")) not in live and not r.get("ExitTime")]
        if odd:
            out.append(f"{len(odd)} processes are in psscan but not pslist, with no exit time: "
                       + ", ".join(f"{r.get('ImageFileName')} ({r.get('PID')})" for r in odd[:10]))
    if n := len(found.get("malfind", [])):
        out.append(f"malfind flagged {n} memory regions in " + ", ".join(sorted({f"{r.get('Process')} ({r.get('PID')})" for r in found["malfind"]})[:10])
                   + ". Many are false alarms")
    return out


def load(client, case: str, folder: Path) -> bool:
    label, index, run_id = f"memory/{folder.name}", f"rir-{case}", uuid.uuid4().hex[:12]
    ensure_index(client, index)
    about = json.loads((folder / "capture.json").read_text()) if (folder / "capture.json").exists() else {}
    found, broken = {}, dict(about.get("failed", {}))
    for path in sorted(folder.glob("*.jsonl")):
        try:
            found[path.stem] = read(path)
        except ValueError as e:
            broken[path.stem] = f"unreadable output: {e}"
    # The capture's own hash identifies its records. Without it, the results' hash does.
    image_id = about.get("sha256") or hashlib.sha256(b"".join(p.read_bytes() for p in sorted(folder.glob("*.jsonl")))).hexdigest()
    entry = {"image_id": image_id, "log_type": "memory capture", "host": about.get("host")}
    note(case, label, {**entry, "status": "loading"})
    mine = [{"term": {"image_id": image_id}}, {"term": {"source": "memory"}}]
    client.indices.refresh(index=index)
    client.delete_by_query(index=index, body={"query": {"bool": {"filter": mine}}}, params={"conflicts": "proceed", "refresh": "true"}, request_timeout=3600)

    def actions():
        for plugin, table in found.items():
            for n, row in enumerate(table):
                yield {"_op_type": "index", "_index": index, "_id": doc_id(image_id, plugin, n), **document(plugin, row), "image": label, "image_id": image_id,
                       "run_id": run_id, "source_path": f"{label}/{plugin}", **({"host_reported": about["host"]} if about.get("host") else {})}
    taken = sum(ok for ok, _ in helpers.streaming_bulk(client, actions(), chunk_size=1000, max_chunk_bytes=20 << 20, max_retries=6, raise_on_error=False, request_timeout=120))
    client.indices.refresh(index=index)
    held, expected = client.count(index=index, body={"query": {"bool": {"filter": mine}}})["count"], sum(map(len, found.values()))
    good = expected > 0 and expected == taken == held
    capture = next((r.get("Value") for r in found.get("info", []) if r.get("Variable") == "SystemTime"), None)
    warnings = [f"{k} failed, so it wasn't checked: {v}" for k, v in broken.items()] + ([] if about.get("sha256") else ["The capture itself wasn't hashed"])
    result = {"status": ("ready_with_warnings" if warnings else "ready") if good else "failed", "warnings": warnings, "problems": []}
    check_evidence(label, image_id, result, case)
    good = result["status"] != "failed"
    note(case, label, {**entry, **result, "records": held, "capture_time": capture,
                       "plugins": {k: len(v) for k, v in found.items()}, "failed_plugins": sorted(broken), "worth_a_look": notable(found)})
    print(f"{label}: {'ready' if good else 'FAILED'}, {held} of {expected} rows" + "".join(f"\n  warning  {w}" for w in result["warnings"]) + "".join(f"\n  problem  {w}" for w in result["problems"])
          + "".join(f"\n  look at  {w}" for w in notable(found)))
    return good


def main() -> int:
    if len(sys.argv) != 2 or not re.fullmatch(r"ir-\d{4}-\d{4}", sys.argv[1]):
        sys.exit("Usage: memory.py ir-2026-0001")
    root = Path(os.environ.get("RIR_PROCESSED", "/processed")) / sys.argv[1] / "memory"
    folders = [d for d in sorted(root.glob("*")) if d.is_dir()] if root.is_dir() else []
    if not folders:
        sys.exit(f"No Volatility results in {root}. Run host/memory.sh first.")
    client = connect(False)
    return 0 if all([load(client, sys.argv[1], d) for d in folders]) else 1


if __name__ == "__main__":
    sys.exit(main())
