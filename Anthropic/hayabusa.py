"""
Hayabusa scan importer.

Parses Hayabusa (https://github.com/Yamato-Security/hayabusa) CSV/JSON/JSONL
output files and converts detections into structured Case findings.

Supported formats:
  - CSV  (hayabusa csv-timeline)
  - JSON (hayabusa json-timeline  — array or single object)
  - JSONL (one JSON object per line)
"""

from __future__ import annotations

import csv
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SEVERITY_RANK: dict[str, int] = {
    "informational": 0,
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SEV_MAP: dict[str, str] = {
    "informational": "info",
    "info": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


def _new_id() -> str:
    return f"F-{uuid.uuid4().hex[:8]}"


# ── Parsers ──────────────────────────────────────────────────────────────────

def _parse_csv(path: Path) -> list[dict]:
    try:
        with open(path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            return [dict(row) for row in reader]
    except Exception as e:
        return [{"_error": str(e)}]


def _parse_json(path: Path) -> list[dict]:
    try:
        with open(path, encoding="utf-8-sig") as f:
            data = json.load(f)
        return data if isinstance(data, list) else [data]
    except Exception as e:
        return [{"_error": str(e)}]


def _parse_jsonl(path: Path) -> list[dict]:
    entries: list[dict] = []
    try:
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except Exception as e:
        return [{"_error": str(e)}]
    return entries


# ── Normalization ─────────────────────────────────────────────────────────────

def _str(val: Any, limit: int = 2000) -> str:
    if val is None:
        return ""
    if isinstance(val, (dict, list)):
        return json.dumps(val)[:limit]
    return str(val)[:limit]


def _normalize_entry(raw: dict, fmt: str) -> dict | None:
    """Normalize a raw Hayabusa entry to a common internal schema."""
    if "_error" in raw:
        return None

    if fmt == "csv":
        timestamp = (raw.get("Datetime") or raw.get("Timestamp") or
                     raw.get("datetime") or raw.get("timestamp") or "")
        level     = (raw.get("Level") or raw.get("Severity") or
                     raw.get("level") or "").strip().lower()
        title     = (raw.get("RuleTitle") or raw.get("Rule Title") or
                     raw.get("AlertTitle") or raw.get("title") or "Unknown Rule")
        computer  = (raw.get("Computer") or raw.get("Hostname") or
                     raw.get("computer") or "unknown")
        channel   = raw.get("Channel") or raw.get("channel") or ""
        event_id  = raw.get("EventID") or raw.get("Event ID") or raw.get("eventId") or ""
        details   = raw.get("Details") or raw.get("details") or raw.get("Message") or ""
        rule_file = raw.get("RuleFile") or raw.get("Rule File") or ""
        mitre_tags= raw.get("MitreTags") or raw.get("MITRE ATT&CK") or raw.get("Tags") or ""
        record_id = raw.get("RecordID") or raw.get("Record ID") or ""
    else:
        timestamp = (raw.get("Timestamp") or raw.get("Datetime") or
                     raw.get("datetime") or raw.get("timestamp") or "")
        level     = (raw.get("Level") or raw.get("level") or
                     raw.get("Severity") or "").strip().lower()
        title     = (raw.get("RuleTitle") or raw.get("AlertTitle") or
                     raw.get("title") or raw.get("ruleName") or "Unknown Rule")
        computer  = (raw.get("Computer") or raw.get("Hostname") or
                     raw.get("computer") or raw.get("hostname") or "unknown")
        channel   = raw.get("Channel") or raw.get("channel") or ""
        event_id  = raw.get("EventID") or raw.get("eventId") or raw.get("EventId") or ""
        details   = raw.get("Details") or raw.get("details") or raw.get("Message") or {}
        rule_file = raw.get("RuleFile") or raw.get("ruleFile") or ""
        mitre_tags= raw.get("MitreTags") or raw.get("mitreTags") or raw.get("Tags") or ""
        record_id = raw.get("RecordID") or raw.get("recordId") or ""

    level = level.replace("informational", "info")
    severity = SEV_MAP.get(level, "info")

    try:
        event_id_int: int | None = int(event_id) if event_id else None
    except (ValueError, TypeError):
        event_id_int = None

    return {
        "timestamp":  _str(timestamp),
        "hostname":   _str(computer) or "unknown",
        "severity":   severity,
        "raw_level":  level,
        "title":      _str(title),
        "channel":    _str(channel),
        "event_id":   event_id_int,
        "details":    _str(details),
        "rule_file":  _str(rule_file),
        "mitre_tags": _str(mitre_tags),
        "record_id":  _str(record_id),
    }


def _in_window(timestamp: str,
               window_start: str | None,
               window_end: str | None) -> bool:
    if not timestamp or (not window_start and not window_end):
        return True
    try:
        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if window_start:
            ws = datetime.fromisoformat(window_start.replace("Z", "+00:00"))
            if dt < ws:
                return False
        if window_end:
            we = datetime.fromisoformat(window_end.replace("Z", "+00:00"))
            if dt > we:
                return False
        return True
    except (ValueError, TypeError):
        return True


def _classify_detection_type(title: str) -> str:
    t = title.lower()
    if any(k in t for k in ("lsass", "mimikatz", "credential", "dump", "sekurlsa", "lsadump")):
        return "credential_dumping"
    if any(k in t for k in ("lateral", "psexec", "wmiexec", "remote exec", "pass-the")):
        return "lateral_movement"
    if any(k in t for k in ("persistence", "scheduled task", "run key", "startup", "winlogon")):
        return "persistence"
    if any(k in t for k in ("powershell", "encoded", "invoke", "amsi", "bypass")):
        return "suspicious_powershell"
    if any(k in t for k in ("kerberos", "kerberoast", "asrep", "dcsync", "golden ticket")):
        return "ad_attacks"
    if any(k in t for k in ("logon", "login", "rdp", "brute", "failed logon")):
        return "suspicious_logins"
    if any(k in t for k in ("log clear", "audit", "event log")):
        return "log_clearing"
    if any(k in t for k in ("exfil", "rclone", "mega", "ftp", "transfer", "upload")):
        return "file_transfer"
    if any(k in t for k in ("anydesk", "teamviewer", "connectwise", "screenconnect", "rmm")):
        return "remote_management_tools"
    if any(k in t for k in ("install", "service", "msi", "driver")):
        return "suspicious_installs"
    return "other"


# ── Public API ────────────────────────────────────────────────────────────────

def scan_directory(directory: Path) -> dict:
    """
    Inspect a directory for Hayabusa output files.
    Returns a summary dict without importing into any case.
    The caller strips the heavy 'entries' key before showing to the agent.
    """
    directory = Path(directory)
    if not directory.exists():
        return {"status": "error", "message": f"Directory not found: {directory}"}
    if not directory.is_dir():
        return {"status": "error", "message": f"Not a directory: {directory}"}

    found: list[Path] = []
    for pattern in ("*.csv", "*.json", "*.jsonl"):
        found.extend(sorted(directory.glob(pattern)))
        found.extend(sorted(directory.glob(f"**/{pattern}")))
    found = list(dict.fromkeys(found))  # dedupe, preserve order

    if not found:
        return {"status": "error",
                "message": f"No CSV/JSON/JSONL files found in {directory}"}

    files_info: list[dict] = []
    all_entries: list[tuple[str, dict]] = []

    for fpath in found:
        suffix = fpath.suffix.lower()
        if suffix == ".csv":
            fmt, entries = "csv", _parse_csv(fpath)
        elif suffix == ".jsonl":
            fmt, entries = "jsonl", _parse_jsonl(fpath)
        elif suffix == ".json":
            fmt, entries = "json", _parse_json(fpath)
        else:
            continue

        valid = [e for e in entries if "_error" not in e]
        files_info.append({
            "path": str(fpath),
            "format": fmt,
            "detections": len(valid),
        })
        all_entries.extend((fmt, e) for e in valid)

    return {
        "status": "ok",
        "total_files": len(files_info),
        "total_detections": sum(f["detections"] for f in files_info),
        "files_processed": files_info,
        "entries": all_entries,
    }


def import_hayabusa_to_case(
    case,
    directory: str,
    window_start: str | None = None,
    window_end: str | None = None,
    min_severity: str = "info",
    dedupe: bool = True,
) -> dict:
    """
    Import Hayabusa scan results from a directory into the Case.
    Returns a summary dict consumed by the agent tool.
    """
    from case_state import save_case

    dir_path = Path(directory).expanduser().resolve()
    scan = scan_directory(dir_path)
    if scan.get("status") != "ok":
        return scan

    min_rank = SEVERITY_RANK.get(min_severity.lower().replace("informational", "info"), 0)

    existing_keys: set[str] = set()
    if dedupe:
        for f in case.findings:
            existing_keys.add(f"{f.hostname}|{f.timestamp}|{f.title}")

    findings_added = 0
    skipped_dedupe = 0
    skipped_window = 0
    skipped_severity = 0
    auto_added_hosts: list[str] = []
    severity_breakdown: dict[str, int] = {}
    detection_type_breakdown: dict[str, int] = {}

    for fmt, raw in scan["entries"]:
        entry = _normalize_entry(raw, fmt)
        if entry is None:
            continue

        if SEVERITY_RANK.get(entry["raw_level"], 0) < min_rank:
            skipped_severity += 1
            continue

        if not _in_window(entry["timestamp"], window_start, window_end):
            skipped_window += 1
            continue

        dedup_key = f"{entry['hostname']}|{entry['timestamp']}|{entry['title']}"
        if dedupe and dedup_key in existing_keys:
            skipped_dedupe += 1
            continue
        existing_keys.add(dedup_key)

        hostname = entry["hostname"]
        if hostname and hostname != "unknown":
            if not any(h.hostname.lower() == hostname.lower()
                       for h in case.hosts_in_scope):
                case.add_host(hostname, "Auto-added from Hayabusa scan")
                auto_added_hosts.append(hostname)

        confidence = "high" if entry["severity"] in ("critical", "high") else "medium"

        case.add_finding(
            timestamp=entry["timestamp"],
            hostname=hostname or "unknown",
            username=None,
            event_id=entry["event_id"],
            detection_type="hayabusa",
            severity=entry["severity"],
            confidence=confidence,
            title=f"[Hayabusa] {entry['title']}",
            description=(
                f"Hayabusa Sigma rule hit: {entry['title']}. "
                f"Channel: {entry['channel']}. "
                f"Details: {entry['details'][:500]}"
            ),
            evidence={
                "channel":    entry["channel"],
                "rule_file":  entry["rule_file"],
                "mitre_tags": entry["mitre_tags"],
                "details":    entry["details"],
                **({"record_id": entry["record_id"]} if entry["record_id"] else {}),
            },
        )
        findings_added += 1
        severity_breakdown[entry["severity"]] = (
            severity_breakdown.get(entry["severity"], 0) + 1
        )
        det_type = _classify_detection_type(entry["title"])
        detection_type_breakdown[det_type] = (
            detection_type_breakdown.get(det_type, 0) + 1
        )

    save_case(case)
    return {
        "status": "ok",
        "findings_added": findings_added,
        "skipped_dedupe": skipped_dedupe,
        "skipped_window": skipped_window,
        "skipped_severity": skipped_severity,
        "auto_added_hosts": list(dict.fromkeys(auto_added_hosts)),
        "severity_breakdown": severity_breakdown,
        "detection_type_breakdown": detection_type_breakdown,
    }
