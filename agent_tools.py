"""
Tool definitions for the Claude agent.
Each tool reads from / writes to the active Case object.
"""

from __future__ import annotations

import json
from typing import Any, Callable

from opensearchpy import OpenSearch

from case_state import Case, save_case
from detections import ALL_DETECTIONS, run_all_detections
from hayabusa import import_hayabusa_to_case, scan_directory as hayabusa_scan_directory


# ───────────────────────── Tool implementations ─────────────────────────

def tool_set_incident_window(case: Case, start: str, end: str | None = None) -> dict:
    case.incident_window_start = start
    case.incident_window_end = end
    case.log(f"Incident window set: {start} → {end or 'now'}")
    save_case(case)
    return {"status": "ok", "window_start": start, "window_end": end}


def tool_add_host_to_scope(case: Case, hostname: str, reason: str) -> dict:
    host = case.add_host(hostname, reason)
    save_case(case)
    return {"status": "ok", "hostname": host.hostname,
            "investigated": host.investigated, "total_hosts": len(case.hosts_in_scope)}


def tool_run_triage_sweep(case: Case, client: OpenSearch | None, index: str,
                          detections: list[str] = None) -> dict:
    """Run the full battery of detections against the case window and host scope."""
    hosts = [h.hostname for h in case.hosts_in_scope]
    case.log(f"Starting triage sweep — hosts={hosts or 'ALL'}, "
             f"window={case.incident_window_start} → {case.incident_window_end}")

    results = run_all_detections(
        client=client,
        index=index,
        window_start=case.incident_window_start,
        window_end=case.incident_window_end,
        hosts=hosts,
        detections=detections,
    )

    # Persist findings
    summary = {}
    for det_name, findings in results.items():
        if findings and findings[0].get("_error"):
            summary[det_name] = {"error": findings[0]["_error"]}
            continue
        for f in findings:
            f.pop("finding_id", None)  # let case.add_finding generate one
            case.add_finding(**f)
        summary[det_name] = {"count": len(findings)}

    # Mark hosts as investigated
    for h in case.hosts_in_scope:
        case.mark_host_investigated(h.hostname)

    save_case(case)
    return {
        "status": "ok",
        "detections_run": list(results.keys()),
        "summary": summary,
        "total_new_findings": sum(s.get("count", 0) for s in summary.values()),
    }


def tool_run_single_detection(case: Case, client: OpenSearch | None, index: str,
                              detection: str, hostname: str = None) -> dict:
    if detection not in ALL_DETECTIONS:
        return {"status": "error", "message": f"Unknown detection: {detection}. "
                f"Available: {list(ALL_DETECTIONS.keys())}"}
    hosts = [hostname] if hostname else [h.hostname for h in case.hosts_in_scope]
    findings = ALL_DETECTIONS[detection](
        client, index, case.incident_window_start, case.incident_window_end, hosts,
    )
    for f in findings:
        f.pop("finding_id", None)
        case.add_finding(**f)
    save_case(case)
    return {"status": "ok", "detection": detection,
            "findings_count": len(findings),
            "findings_summary": [{"id": case.findings[-len(findings)+i].finding_id if findings else None,
                                  "severity": f["severity"],
                                  "title": f["title"]}
                                 for i, f in enumerate(findings)]}


def tool_record_finding(case: Case, timestamp: str, hostname: str, detection_type: str,
                        severity: str, confidence: str, title: str, description: str,
                        username: str = None, event_id: int = None,
                        evidence: dict = None) -> dict:
    f = case.add_finding(
        timestamp=timestamp, hostname=hostname, username=username, event_id=event_id,
        detection_type=detection_type, severity=severity, confidence=confidence,
        title=title, description=description, evidence=evidence or {},
    )
    save_case(case)
    return {"status": "ok", "finding_id": f.finding_id}


def tool_update_finding_status(case: Case, finding_id: str, status: str,
                               human_notes: str = "") -> dict:
    if status not in ("confirmed", "dismissed", "benign", "unconfirmed"):
        return {"status": "error", "message": f"Invalid status: {status}"}
    f = case.update_finding(finding_id, status=status, human_notes=human_notes)
    if f is None:
        return {"status": "error", "message": f"Finding {finding_id} not found"}
    save_case(case)
    return {"status": "ok", "finding_id": finding_id, "new_status": status}


def tool_pivot_to_user(case: Case, client: OpenSearch | None, index: str,
                       username: str, reason: str = "",
                       source_finding_id: str = None) -> dict:
    """Pivot to investigate everything done by this user during the incident window."""
    case.add_pivot("user_attribution", username, reason, source_finding_id)

    must: list[dict] = [
        {"term": {"username.keyword": username}},
    ]
    rng: dict[str, Any] = {}
    if case.incident_window_start: rng["gte"] = case.incident_window_start
    if case.incident_window_end:   rng["lte"] = case.incident_window_end
    if rng:
        must.append({"range": {"datetime_string": rng}})

    query = {
        "query": {"bool": {"must": must}},
        "size": 100,
        "sort": [{"datetime_string": "asc"}],
        "aggs": {
            "by_host":     {"terms": {"field": "hostname.keyword", "size": 20}},
            "by_event_id": {"terms": {"field": "event_identifier", "size": 20}},
            "by_executable": {"terms": {"field": "executable.keyword", "size": 20}},
            "by_data_type":  {"terms": {"field": "data_type", "size": 20}},
        },
    }

    if client is None:
        return {"status": "demo_mode", "username": username, "query": query}

    try:
        resp = client.search(index=index, body=query)
        hosts_seen = [b["key"] for b in resp.get("aggregations", {}).get("by_host", {}).get("buckets", [])]

        # If the user touched hosts not in scope, add them
        added = []
        for h in hosts_seen:
            if not any(s.hostname.lower() == h.lower() for s in case.hosts_in_scope):
                case.add_host(h, f"User {username} active on this host")
                added.append(h)

        save_case(case)
        return {
            "status": "ok",
            "username": username,
            "events_total": resp["hits"]["total"]["value"],
            "hosts_user_active_on": hosts_seen,
            "new_hosts_added_to_scope": added,
            "top_event_ids": [b["key"] for b in resp.get("aggregations", {}).get("by_event_id", {}).get("buckets", [])],
            "top_executables": [b["key"] for b in resp.get("aggregations", {}).get("by_executable", {}).get("buckets", [])],
            "top_data_types":  [b["key"] for b in resp.get("aggregations", {}).get("by_data_type", {}).get("buckets", [])],
            "sample_events": [h["_source"] for h in resp["hits"]["hits"][:10]],
        }
    except Exception as e:
        return {"status": "error", "message": str(e)}


def tool_pivot_to_host(case: Case, client: OpenSearch | None, index: str,
                       hostname: str, reason: str,
                       source_finding_id: str = None,
                       run_triage: bool = True) -> dict:
    """Add a new host to scope and immediately triage it (auto-pivot mode)."""
    case.add_host(hostname, reason)
    case.add_pivot("new_host", hostname, reason, source_finding_id)

    if run_triage:
        # Run the triage sweep against just this new host
        findings = run_all_detections(
            client, index, case.incident_window_start, case.incident_window_end,
            [hostname],
        )
        new_finding_count = 0
        for det_name, det_findings in findings.items():
            for f in det_findings:
                if f.get("_error"):
                    continue
                f.pop("finding_id", None)
                case.add_finding(**f)
                new_finding_count += 1
        case.mark_host_investigated(hostname)
        save_case(case)
        return {"status": "ok", "hostname": hostname,
                "triaged": True, "new_findings": new_finding_count,
                "detections_summary": {k: len([v for v in vs if not v.get("_error")])
                                       for k, vs in findings.items()}}

    save_case(case)
    return {"status": "ok", "hostname": hostname, "triaged": False}


def tool_search_ioc(case: Case, client: OpenSearch | None, index: str,
                    ioc_value: str, ioc_type: str = "auto") -> dict:
    """Search for any IOC (hash, IP, filename, domain, keyword) across the index."""
    if ioc_type == "auto":
        if len(ioc_value) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in ioc_value):
            ioc_type = "hash"
        elif ioc_value.count(".") == 3 and all(p.replace(":", "").isdigit() for p in ioc_value.split(".")):
            ioc_type = "ip"
        elif ioc_value.endswith((".exe", ".dll", ".ps1", ".bat", ".vbs")):
            ioc_type = "filename"
        else:
            ioc_type = "keyword"

    # Plaso schema: only `sha1` and `sha256_hash` exist as hash fields. There are
    # no source_address / destination_address fields — IPs live inside `message`.
    field_map = {
        "hash":     ["sha256_hash", "sha1.keyword", "imphash.keyword"],
        "ip":       [],  # not indexed structurally — fall through to message match
        "filename": ["filename", "executable.keyword", "path.keyword", "full_path.keyword"],
        "username": ["username.keyword"],
        "keyword":  [],
    }
    fields = field_map.get(ioc_type, [])
    should = [{"match_phrase": {"message": ioc_value}}]
    for field in fields:
        should.append({"term": {field: ioc_value}})

    query = {
        "query": {"bool": {"should": should, "minimum_should_match": 1}},
        "size": 50,
        "sort": [{"datetime_string": "asc"}],
        "aggs": {"by_host": {"terms": {"field": "hostname.keyword", "size": 20}}},
    }

    case.add_pivot("ioc_search", f"{ioc_type}:{ioc_value}", "IOC pivot search")

    if client is None:
        save_case(case)
        return {"status": "demo_mode", "ioc": ioc_value, "ioc_type": ioc_type, "query": query}

    try:
        resp = client.search(index=index, body=query)
        hosts_seen = [b["key"] for b in resp.get("aggregations", {}).get("by_host", {}).get("buckets", [])]
        save_case(case)
        return {
            "status": "ok",
            "ioc": ioc_value,
            "ioc_type": ioc_type,
            "total_matches": resp["hits"]["total"]["value"],
            "hosts_with_match": hosts_seen,
            "sample_events": [h["_source"] for h in resp["hits"]["hits"][:10]],
        }
    except Exception as e:
        return {"status": "error", "message": str(e)}


def tool_search_opensearch(case: Case, client: OpenSearch | None, index: str,
                           query: dict, purpose: str = "") -> dict:
    """Raw DSL passthrough."""
    case.log(f"Custom OpenSearch query: {purpose or '(no purpose given)'}")
    if client is None:
        save_case(case)
        return {"status": "demo_mode", "query": query}
    try:
        resp = client.search(index=index, body=query)
        save_case(case)
        return {
            "status": "ok",
            "total": resp["hits"]["total"]["value"],
            "hits": [h["_source"] for h in resp["hits"]["hits"][:30]],
            "aggregations": resp.get("aggregations", {}),
        }
    except Exception as e:
        return {"status": "error", "message": str(e)}


def tool_get_findings(case: Case, status: str = None, severity: str = None,
                      hostname: str = None) -> dict:
    """Retrieve findings filtered by status/severity/host."""
    findings = case.findings
    if status:    findings = [f for f in findings if f.status == status]
    if severity:  findings = [f for f in findings if f.severity == severity]
    if hostname:  findings = [f for f in findings if f.hostname.lower() == hostname.lower()]
    return {
        "status": "ok",
        "count": len(findings),
        "findings": [{
            "finding_id": f.finding_id,
            "timestamp": f.timestamp,
            "hostname": f.hostname,
            "username": f.username,
            "severity": f.severity,
            "confidence": f.confidence,
            "title": f.title,
            "description": f.description,
            "status": f.status,
            "detection_type": f.detection_type,
        } for f in findings],
    }


def tool_request_human_input(case: Case, question: str, context: str = "",
                             options: list[str] = None) -> dict:
    """
    SPECIAL TOOL — does not return immediately. Signals the orchestrator
    to pause and prompt the human. Result is filled in by orchestrator.
    """
    return {
        "_special": "human_input_required",
        "question": question,
        "context": context,
        "options": options or [],
    }


def tool_export_report(case: Case) -> dict:
    """Export findings as CSV + chronological timeline as Markdown."""
    from pathlib import Path
    from case_state import export_findings_csv, export_timeline_markdown, CASES_DIR

    out_dir = CASES_DIR / case.case_id
    out_dir.mkdir(exist_ok=True)
    csv_path = out_dir / "findings.csv"
    md_path = out_dir / "timeline.md"
    json_path = out_dir / "case.json"

    export_findings_csv(case, csv_path)
    export_timeline_markdown(case, md_path)
    save_case(case)
    # also copy the case JSON next to the report
    import shutil
    from case_state import case_path
    shutil.copy(case_path(case.case_id), json_path)

    return {
        "status": "ok",
        "csv_path": str(csv_path),
        "markdown_timeline": str(md_path),
        "case_json": str(json_path),
        "findings_exported": len(case.findings),
    }


def tool_import_hayabusa_scan(case: Case, directory: str,
                              min_severity: str = "info",
                              respect_window: bool = True,
                              dedupe: bool = True) -> dict:
    """Import Hayabusa CSV/JSON/JSONL scan results from a directory."""
    window_start = case.incident_window_start if respect_window else None
    window_end = case.incident_window_end if respect_window else None
    return import_hayabusa_to_case(
        case=case,
        directory=directory,
        window_start=window_start,
        window_end=window_end,
        min_severity=min_severity,
        dedupe=dedupe,
    )


def tool_scan_hayabusa_directory(directory: str) -> dict:
    """Inspect a directory for Hayabusa output files without importing."""
    from pathlib import Path
    result = hayabusa_scan_directory(Path(directory).expanduser().resolve())
    # Strip the heavy 'entries' field from the preview — just summary
    if "entries" in result:
        del result["entries"]
    return result


def tool_advance_phase(case: Case, new_phase: str, reason: str = "") -> dict:
    valid = ("scoping", "triage", "pivot", "reporting", "closed")
    if new_phase not in valid:
        return {"status": "error", "message": f"Phase must be one of {valid}"}
    old = case.current_phase
    case.current_phase = new_phase
    case.log(f"Phase: {old} → {new_phase}. {reason}")
    save_case(case)
    return {"status": "ok", "old_phase": old, "new_phase": new_phase}


# ───────────────────────── Tactic skill library ─────────────────────────
# The `tactics/` directory holds an OpenSearch detection library indexed by
# MITRE ATT&CK tactic. Loaded on demand to keep agent context narrow.

from pathlib import Path as _Path

_TACTICS_DIR = _Path(__file__).parent / "tactics"

_TACTIC_FILES = {
    "foundational":         "00-foundational.md",
    "initial-access":       "01-initial-access.md",
    "execution":            "02-execution.md",
    "persistence":          "03-persistence.md",
    "privilege-escalation": "04-privilege-escalation.md",
    "defense-evasion":      "05-defense-evasion.md",
    "credential-access":    "06-credential-access.md",
    "discovery":            "07-discovery.md",
    "lateral-movement":     "08-lateral-movement.md",
    "collection":           "09-collection.md",
    "command-and-control":  "10-command-and-control.md",
    "exfiltration":         "11-exfiltration.md",
    "impact":               "12-impact.md",
    "edr-telemetry":        "13-edr-telemetry.md",
}


def tool_list_tactics() -> dict:
    """Return the tactic catalogue (key -> filename) with availability flag."""
    catalogue = []
    for key, fname in _TACTIC_FILES.items():
        p = _TACTICS_DIR / fname
        catalogue.append({"tactic": key, "file": fname, "available": p.exists()})
    return {"status": "ok", "tactics": catalogue, "directory": str(_TACTICS_DIR)}


def tool_load_tactic(case: Case, tactic: str, user_consent_note: str = "") -> dict:
    """Load a single tactic file from the SKILL library after the user has
    consented to a SKILL detour. The agent must obtain consent via
    request_human_input first; user_consent_note records that consent in the
    case log for auditability."""
    fname = _TACTIC_FILES.get(tactic)
    if not fname:
        return {"status": "error",
                "message": f"Unknown tactic '{tactic}'. Valid: {sorted(_TACTIC_FILES)}"}
    p = _TACTICS_DIR / fname
    if not p.exists():
        return {"status": "error", "message": f"Tactic file not found: {p}"}
    if not user_consent_note or not user_consent_note.strip():
        return {"status": "error",
                "message": "Refused: load_tactic requires explicit user consent. "
                           "First call request_human_input to ask whether to pull "
                           "in the SKILL library, then pass the user's reply as "
                           "user_consent_note."}
    case.log(f"SKILL detour: loaded tactic '{tactic}'. User consent: {user_consent_note}")
    save_case(case)
    return {"status": "ok", "tactic": tactic, "file": fname,
            "consent_recorded": user_consent_note,
            "content": p.read_text(encoding="utf-8")}


# ───────────────────────── Tool schemas for Claude ─────────────────────────

TOOLS = [
    {
        "name": "set_incident_window",
        "description": "Set the time window for the investigation. ALL subsequent queries inherit this window. Set this in the scoping phase before running detections.",
        "input_schema": {
            "type": "object",
            "properties": {
                "start": {"type": "string", "description": "ISO 8601 datetime or OpenSearch relative (e.g. 'now-7d', '2024-01-15T00:00:00Z')"},
                "end":   {"type": "string", "description": "End datetime (optional, defaults to now)"},
            },
            "required": ["start"],
        },
    },
    {
        "name": "add_host_to_scope",
        "description": "Add a hostname to the active investigation scope. Detections respect this scope.",
        "input_schema": {
            "type": "object",
            "properties": {
                "hostname": {"type": "string"},
                "reason":   {"type": "string", "description": "Why this host is in scope (e.g. 'initial alert source')"},
            },
            "required": ["hostname", "reason"],
        },
    },
    {
        "name": "run_triage_sweep",
        "description": "PHASE 2 — Run the full battery of DFIR detections in parallel against the case window and host scope. Detections include: log_clearing, user_account_changes, ad_attacks, remote_management_tools, file_transfer_tools, suspicious_powershell, suspicious_logins, amcache_shimcache, suspicious_installs, credential_dumping, lateral_movement, persistence, brute_force, shadow_copy_deletion, lolbin_execution, wmi_persistence, process_injection, c2_network_beacons, dns_suspicious.",
        "input_schema": {
            "type": "object",
            "properties": {
                "detections": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional: subset of detections to run. Default = all.",
                },
            },
        },
    },
    {
        "name": "run_single_detection",
        "description": "Run one specific detection module (e.g. when re-running on a newly-added host).",
        "input_schema": {
            "type": "object",
            "properties": {
                "detection": {"type": "string", "description": "Detection name from triage sweep list"},
                "hostname":  {"type": "string", "description": "Optional: limit to this host"},
            },
            "required": ["detection"],
        },
    },
    {
        "name": "record_finding",
        "description": "Manually record a forensic finding the structured detections didn't catch. Use sparingly — prefer running detections.",
        "input_schema": {
            "type": "object",
            "properties": {
                "timestamp":      {"type": "string"},
                "hostname":       {"type": "string"},
                "detection_type": {"type": "string"},
                "severity":       {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                "confidence":     {"type": "string", "enum": ["high", "medium", "low"]},
                "title":          {"type": "string"},
                "description":    {"type": "string"},
                "username":       {"type": "string"},
                "event_id":       {"type": "integer"},
                "evidence":       {"type": "object"},
            },
            "required": ["timestamp", "hostname", "detection_type", "severity", "confidence", "title", "description"],
        },
    },
    {
        "name": "update_finding_status",
        "description": "Update a finding's status after human review. Use 'confirmed' for true positive, 'dismissed' for false positive, 'benign' for legitimate activity.",
        "input_schema": {
            "type": "object",
            "properties": {
                "finding_id":  {"type": "string"},
                "status":      {"type": "string", "enum": ["confirmed", "dismissed", "benign", "unconfirmed"]},
                "human_notes": {"type": "string"},
            },
            "required": ["finding_id", "status"],
        },
    },
    {
        "name": "pivot_to_user",
        "description": "Pivot the investigation to everything a user did in the incident window. Returns hosts touched, processes run, event ID distribution. Auto-adds new hosts to scope.",
        "input_schema": {
            "type": "object",
            "properties": {
                "username":          {"type": "string"},
                "reason":            {"type": "string"},
                "source_finding_id": {"type": "string", "description": "Finding that triggered this pivot"},
            },
            "required": ["username", "reason"],
        },
    },
    {
        "name": "pivot_to_host",
        "description": "AUTO-PIVOT — Add a new host to scope and immediately run the full triage sweep on it. Use this when lateral movement is detected.",
        "input_schema": {
            "type": "object",
            "properties": {
                "hostname":          {"type": "string"},
                "reason":            {"type": "string"},
                "source_finding_id": {"type": "string"},
                "run_triage":        {"type": "boolean", "default": True},
            },
            "required": ["hostname", "reason"],
        },
    },
    {
        "name": "search_ioc",
        "description": "Pivot search for an IOC across all data — hash, IP, filename, username, or keyword. Auto-detects type.",
        "input_schema": {
            "type": "object",
            "properties": {
                "ioc_value": {"type": "string"},
                "ioc_type":  {"type": "string", "enum": ["hash", "ip", "filename", "username", "keyword", "auto"]},
            },
            "required": ["ioc_value"],
        },
    },
    {
        "name": "search_opensearch",
        "description": (
            "Run a custom OpenSearch DSL query when no detection covers the need. "
            "The `query` argument is the FULL request body passed to _search "
            "(must include a top-level `query` clause; may also include `size`, "
            "`sort`, `aggs`). The index is plaso/log2timeline output — see the "
            "system prompt's FIELD GUIDE for the actual field names. Common "
            "pitfalls: there is NO `datetime`, `process_name`, `command_line`, "
            "`file_path`, `registry_key`, `source_address`, `logon_type`, "
            "`source_short`, `hash_sha1`, `hash_md5`, `target_image`, or "
            "`destination_ip` field. Use `datetime_string` for time range and "
            "sort, `event_identifier` (long) for event IDs, `hostname.keyword` / "
            "`username.keyword` for term filters, `key_path` for registry keys, "
            "`sha1` / `sha256_hash` for hashes, and `match_phrase` against "
            "`message` for everything else (process names, command lines, IPs, "
            "logon types, Sysmon EventData fields, etc.)."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "query":   {"type": "object"},
                "purpose": {"type": "string", "description": "What you're investigating"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "get_findings",
        "description": "Retrieve findings from case state with optional filters.",
        "input_schema": {
            "type": "object",
            "properties": {
                "status":   {"type": "string"},
                "severity": {"type": "string"},
                "hostname": {"type": "string"},
            },
        },
    },
    {
        "name": "request_human_input",
        "description": "PAUSE the agent and ask the human a question. Use when you need to confirm a destructive action, ask for direction at a phase boundary, or check a judgment call. Don't overuse.",
        "input_schema": {
            "type": "object",
            "properties": {
                "question": {"type": "string"},
                "context":  {"type": "string", "description": "What the human needs to know to answer"},
                "options":  {"type": "array", "items": {"type": "string"}},
            },
            "required": ["question"],
        },
    },
    {
        "name": "scan_hayabusa_directory",
        "description": "Inspect a directory for Hayabusa scan output files (CSV/JSON/JSONL) WITHOUT importing them. Use this first to preview what's available before calling import_hayabusa_scan. Returns file count, format detected, and detection counts per file.",
        "input_schema": {
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "Absolute path to directory containing Hayabusa output files"},
            },
            "required": ["directory"],
        },
    },
    {
        "name": "import_hayabusa_scan",
        "description": "Import Hayabusa scan results (Sigma rule detections from Windows Event Logs) from a directory of CSV/JSON/JSONL files into the case. Each Hayabusa detection becomes a finding with rule_id, level, channel, and tags preserved as evidence. The hostname from each detection auto-expands the case scope. Use this when the user provides a Hayabusa output directory — it gives the agent ground-truth Sigma rule hits to work from before / instead of running raw OpenSearch detections.",
        "input_schema": {
            "type": "object",
            "properties": {
                "directory":      {"type": "string", "description": "Absolute path to directory containing Hayabusa output"},
                "min_severity":   {"type": "string", "enum": ["info", "low", "medium", "high", "critical"],
                                   "description": "Skip detections below this severity (default: info, all)"},
                "respect_window": {"type": "boolean", "description": "Filter to incident window if set (default: true)"},
                "dedupe":         {"type": "boolean", "description": "Skip detections already imported (default: true)"},
            },
            "required": ["directory"],
        },
    },
    {
        "name": "advance_phase",
        "description": "Move to the next investigation phase. Phases: scoping → triage → pivot → reporting → closed.",
        "input_schema": {
            "type": "object",
            "properties": {
                "new_phase": {"type": "string", "enum": ["scoping", "triage", "pivot", "reporting", "closed"]},
                "reason":    {"type": "string"},
            },
            "required": ["new_phase"],
        },
    },
    {
        "name": "export_report",
        "description": "Export findings as CSV and chronological Markdown timeline. Use in the reporting phase.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "list_tactics",
        "description": "List the available MITRE ATT&CK tactic files in the SKILL library. Cheap; call this first when you need a custom OpenSearch detection that isn't covered by run_triage_sweep / run_single_detection.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "load_tactic",
        "description": "OPTIONAL DEEP-DIVE STEP. Load one tactic file from the SKILL library (tactics/) — only after the user has explicitly agreed to a SKILL detour via request_human_input. Returns the full markdown for one MITRE ATT&CK tactic with ready-to-use OpenSearch DSL bodies. Pick the tactic matching the analyst's question, copy a detection body, substitute placeholders, run via search_opensearch. Load ONE tactic at a time. Do not call this without prior user consent in the conversation; the canned detections are the default path.",
        "input_schema": {
            "type": "object",
            "properties": {
                "tactic": {
                    "type": "string",
                    "enum": list(_TACTIC_FILES.keys()),
                    "description": "Tactic key (e.g. 'lateral-movement', 'persistence', 'credential-access').",
                },
                "user_consent_note": {
                    "type": "string",
                    "description": "Brief note recording that the user agreed to the SKILL detour (e.g. quote/paraphrase of the user's reply to the request_human_input checkpoint). Required to make the consent auditable in the case log.",
                },
            },
            "required": ["tactic", "user_consent_note"],
        },
    },
]


# ───────────────────────── Dispatcher ─────────────────────────

def dispatch(name: str, inputs: dict, case: Case,
             client: OpenSearch | None, index: str) -> dict:
    table: dict[str, Callable] = {
        "set_incident_window":   lambda: tool_set_incident_window(case, **inputs),
        "add_host_to_scope":     lambda: tool_add_host_to_scope(case, **inputs),
        "run_triage_sweep":      lambda: tool_run_triage_sweep(case, client, index, **inputs),
        "run_single_detection":  lambda: tool_run_single_detection(case, client, index, **inputs),
        "record_finding":        lambda: tool_record_finding(case, **inputs),
        "update_finding_status": lambda: tool_update_finding_status(case, **inputs),
        "pivot_to_user":         lambda: tool_pivot_to_user(case, client, index, **inputs),
        "pivot_to_host":         lambda: tool_pivot_to_host(case, client, index, **inputs),
        "search_ioc":            lambda: tool_search_ioc(case, client, index, **inputs),
        "search_opensearch":     lambda: tool_search_opensearch(case, client, index, **inputs),
        "get_findings":          lambda: tool_get_findings(case, **inputs),
        "request_human_input":   lambda: tool_request_human_input(case, **inputs),
        "scan_hayabusa_directory":  lambda: tool_scan_hayabusa_directory(**inputs),
        "import_hayabusa_scan":     lambda: tool_import_hayabusa_scan(case, **inputs),
        "advance_phase":         lambda: tool_advance_phase(case, **inputs),
        "export_report":         lambda: tool_export_report(case),
        "list_tactics":          lambda: tool_list_tactics(**inputs),
        "load_tactic":           lambda: tool_load_tactic(case, **inputs),
    }
    fn = table.get(name)
    if not fn:
        return {"error": f"Unknown tool: {name}"}
    return fn()


# ───────────────────────── OpenAI schema converter ─────────────────────────

def tools_for_openai() -> list:
    """Convert Anthropic tool schemas to OpenAI function-calling format."""
    return [
        {
            "type": "function",
            "function": {
                "name": tool["name"],
                "description": tool["description"],
                "parameters": tool.get("input_schema", {"type": "object", "properties": {}}),
            },
        }
        for tool in TOOLS
    ]
