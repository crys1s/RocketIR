"""
Detection modules — each function returns a list of structured Finding-ready dicts.

The detections are designed to:
  1. Take a Case (so they know the time window, hosts in scope)
  2. Return structured findings (not raw hits) so the LLM doesn't have to parse logs
  3. Each detection can run independently — supports parallel tool execution
"""

from __future__ import annotations

import re
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from opensearchpy import OpenSearch


# ───── Helpers ─────

def _new_id() -> str:
    return f"F-{uuid.uuid4().hex[:8]}"


def _time_filter(case_window_start: str | None, case_window_end: str | None) -> dict:
    """Build OpenSearch time filter from case window."""
    rng: dict[str, Any] = {}
    if case_window_start:
        rng["gte"] = case_window_start
    if case_window_end:
        rng["lte"] = case_window_end
    if not rng:
        rng["gte"] = "now-7d"
    return {"range": {"datetime": rng}}


def _scope_filter(hosts: list[str]) -> dict | None:
    """Build OpenSearch host scope filter. Returns None if no hosts (means: all hosts)."""
    if not hosts:
        return None
    return {"terms": {"hostname.keyword": hosts}}


def _execute(client: OpenSearch | None, index: str, query: dict) -> dict:
    """Execute a query, return safe shape on failure / demo mode."""
    if client is None:
        return {"_demo_mode": True, "query": query, "hits": {"total": {"value": 0}, "hits": []}}
    try:
        return client.search(index=index, body=query)
    except Exception as e:
        return {"_error": str(e), "query": query, "hits": {"total": {"value": 0}, "hits": []}}


def _hits(resp: dict) -> list[dict]:
    return resp.get("hits", {}).get("hits", [])


def _src(hit: dict, field: str, default: Any = None) -> Any:
    return hit.get("_source", {}).get(field, default)


def _finding(detection_type: str, hit: dict, severity: str, confidence: str,
             title: str, description: str,
             evidence_fields: list[str] | None = None) -> dict:
    """Build a structured finding dict from a hit."""
    src = hit.get("_source", {})
    evidence = {f: src.get(f) for f in (evidence_fields or [])
                if src.get(f) is not None}
    if not evidence:
        evidence = {k: v for k, v in src.items()
                    if k in ("message", "event_identifier", "process_name",
                             "command_line", "registry_key", "file_path")
                    and v is not None}
    return {
        "finding_id": _new_id(),
        "timestamp": src.get("datetime", ""),
        "hostname": src.get("hostname", "unknown"),
        "username": src.get("username"),
        "event_id": src.get("event_identifier"),
        "detection_type": detection_type,
        "severity": severity,
        "confidence": confidence,
        "title": title,
        "description": description,
        "evidence": evidence,
    }


# ═══════════════════════════════════════════════════════════════════════════════
# DETECTIONS
# ═══════════════════════════════════════════════════════════════════════════════

def detect_log_clearing(client: OpenSearch | None, index: str,
                        window_start: str | None, window_end: str | None,
                        hosts: list[str]) -> list[dict]:
    """Event log cleared (Event ID 1102) or audit policy changes (4719)."""
    must = [
        _time_filter(window_start, window_end),
        {"terms": {"event_identifier": [1102, 1100, 4719]}},
    ]
    if scope := _scope_filter(hosts):
        must.append(scope)

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 50,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    for hit in _hits(resp):
        eid = _src(hit, "event_identifier")
        if eid == 1102:
            title = "Audit log cleared"
            desc = "Windows Security event log was cleared — strong indicator of attacker anti-forensics."
            sev, conf = "critical", "high"
        elif eid == 1100:
            title = "Event log service shut down"
            desc = "Event log service was stopped — possible anti-forensics attempt."
            sev, conf = "high", "high"
        else:  # 4719
            title = "Audit policy changed"
            desc = "System audit policy was modified — attacker may be disabling logging."
            sev, conf = "high", "medium"
        findings.append(_finding("log_clearing", hit, sev, conf, title, desc,
                                 ["datetime", "event_identifier", "username", "message"]))
    return findings


def detect_user_account_changes(client: OpenSearch | None, index: str,
                                window_start: str | None, window_end: str | None,
                                hosts: list[str]) -> list[dict]:
    """User created (4720), enabled (4722), pw reset (4724), priv group add (4728/4732/4756)."""
    must = [
        _time_filter(window_start, window_end),
        {"terms": {"event_identifier": [4720, 4722, 4724, 4728, 4732, 4756, 4738]}},
    ]
    if scope := _scope_filter(hosts):
        must.append(scope)

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 100,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    for hit in _hits(resp):
        eid = _src(hit, "event_identifier")
        if eid == 4720:
            title, desc = "New user account created", \
                "A new user account was created. Verify with HR / change management."
            sev, conf = "high", "medium"
        elif eid == 4722:
            title, desc = "Disabled account re-enabled", \
                "A previously disabled account was re-enabled — possible attacker re-activation."
            sev, conf = "high", "medium"
        elif eid == 4724:
            title, desc = "Password reset by admin", \
                "An admin reset another user's password — verify legitimacy."
            sev, conf = "medium", "medium"
        elif eid in (4728, 4732, 4756):
            title, desc = "User added to privileged group", \
                "Account added to a security-enabled group (potentially privileged). " \
                "Watch especially for additions to Administrators / Domain Admins."
            sev, conf = "high", "high"
        else:  # 4738
            title, desc = "User account modified", \
                "User account properties changed — attribute changes may indicate tampering."
            sev, conf = "medium", "low"
        findings.append(_finding("user_account_change", hit, sev, conf, title, desc,
                                 ["datetime", "event_identifier", "username", "message"]))
    return findings


def detect_ad_attacks(client: OpenSearch | None, index: str,
                      window_start: str | None, window_end: str | None,
                      hosts: list[str]) -> list[dict]:
    """Kerberoasting, AS-REP roasting, DCSync, Golden/Silver tickets."""
    must = [_time_filter(window_start, window_end)]
    if scope := _scope_filter(hosts):
        must.append(scope)

    # 4662 requires the replication phrase in-query so we never fetch and silently drop
    # generic object-access events that happen to be 4662
    must.append({
        "bool": {"should": [
            {"terms": {"event_identifier": [4769, 4768]}},
            {"bool": {"must": [
                {"term": {"event_identifier": 4662}},
                {"match_phrase": {"message": "DS-Replication-Get-Changes"}},
            ]}},
        ], "minimum_should_match": 1}
    })

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 200,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    for hit in _hits(resp):
        eid = _src(hit, "event_identifier")
        msg = (_src(hit, "message", "") or "").lower()

        if eid == 4769 and ("0x17" in msg or "rc4" in msg):
            findings.append(_finding(
                "ad_kerberoast", hit, "high", "medium",
                "Kerberoast attempt — RC4 service ticket request",
                "Service ticket requested with RC4-HMAC encryption (TGS-REQ etype 0x17). "
                "Possible Kerberoast against a service account.",
                ["datetime", "username", "service_name", "message"],
            ))
        elif eid == 4768 and "0x0" in msg and ("pre-authentication" in msg or "preauth" in msg):
            # Windows event text uses "Pre-Authentication Type:" — accept both hyphenated and
            # parser-normalized variants to reduce false negatives across different log shippers
            findings.append(_finding(
                "ad_asreproast", hit, "high", "medium",
                "AS-REP roast — pre-authentication disabled",
                "TGT requested for an account without Kerberos pre-authentication. "
                "Hash can be cracked offline.",
                ["datetime", "username", "message"],
            ))
        elif "ds-replication-get-changes" in msg:
            findings.append(_finding(
                "ad_dcsync", hit, "critical", "high",
                "Possible DCSync — directory replication rights used",
                "Directory replication right invoked from non-DC account. Strong DCSync indicator.",
                ["datetime", "username", "message"],
            ))
    return findings


def detect_remote_management_tools(client: OpenSearch | None, index: str,
                                   window_start: str | None, window_end: str | None,
                                   hosts: list[str]) -> list[dict]:
    """RMM tools: AnyDesk, TeamViewer, ConnectWise, Atera, Splashtop, ScreenConnect, etc."""
    rmm_indicators = [
        "anydesk", "teamviewer", "connectwise", "screenconnect", "atera",
        "splashtop", "logmein", "remotepc", "ammyy", "supremo", "syncro",
        "ninjarmm", "kaseya", "n-able", "datto", "rustdesk", "meshcentral",
        "pulseway", "bomgar", "beyondtrust",
    ]
    # Known exact binary names — terms query uses the inverted index, no leading wildcard cost
    rmm_binaries = [
        "anydesk.exe", "teamviewer.exe", "teamviewer_service.exe",
        "screenconnect.client.exe", "screenconnect.windowsclient.exe",
        "atera_agent.exe", "splashtop_streamer.exe", "logmein.exe",
        "rustdesk.exe", "meshagent.exe", "pulsewaymanager.exe",
        "bomgar-scc.exe", "beyondtrust.exe", "syncrodesktop.exe",
    ]

    must = [_time_filter(window_start, window_end)]
    if scope := _scope_filter(hosts):
        must.append(scope)

    # terms on known binaries + match_phrase on message/process_name avoids 60 leading wildcards
    should: list[dict] = [{"terms": {"process_name.keyword": rmm_binaries}}]
    for tool in rmm_indicators:
        should.append({"match_phrase": {"message": tool}})
        should.append({"match_phrase": {"process_name": tool}})

    resp = _execute(client, index, {
        "query": {"bool": {"must": must, "should": should, "minimum_should_match": 1}},
        "size": 100,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    seen: set[tuple] = set()
    for hit in _hits(resp):
        proc = (_src(hit, "process_name", "") or "").lower()
        path = (_src(hit, "file_path", "") or "").lower()
        msg = (_src(hit, "message", "") or "").lower()
        for tool in rmm_indicators:
            if tool in proc or tool in path or tool in msg:
                key = (_src(hit, "hostname"), tool)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(_finding(
                    "rmm_tool", hit, "high", "high",
                    f"Remote management tool detected: {tool}",
                    f"{tool.capitalize()} activity observed. Common attacker RMM tool — "
                    f"verify legitimate IT use.",
                    ["datetime", "process_name", "file_path", "username", "message"],
                ))
                break
    return findings


def detect_file_transfer_tools(client: OpenSearch | None, index: str,
                               window_start: str | None, window_end: str | None,
                               hosts: list[str]) -> list[dict]:
    """File transfer/exfil tools: rclone, megacmd, mega, FileZilla, WinSCP, curl/wget to suspicious URLs."""
    tools = ["rclone", "megacmd", "mega.exe", "filezilla", "winscp", "putty",
             "psftp", "scp.exe", "rsync"]
    should = [{"wildcard": {"process_name.keyword": f"*{t}*"}} for t in tools]
    should.append({"wildcard": {"command_line.keyword": "*rclone*--config*"}})  # correct order: binary then flag
    should.append({"wildcard": {"command_line.keyword": "*mega.nz*"}})
    should.append({"wildcard": {"command_line.keyword": "*Invoke-WebRequest*"}})
    should.append({"wildcard": {"command_line.keyword": "*BitsTransfer*"}})
    should.append({"wildcard": {"command_line.keyword": "*curl*-T*"}})

    must = [_time_filter(window_start, window_end)]
    if scope := _scope_filter(hosts):
        must.append(scope)

    resp = _execute(client, index, {
        "query": {"bool": {"must": must, "should": should, "minimum_should_match": 1}},
        "size": 100,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    for hit in _hits(resp):
        proc = (_src(hit, "process_name", "") or "").lower()
        cmd = (_src(hit, "command_line", "") or "").lower()

        if "rclone" in proc or "rclone" in cmd:
            findings.append(_finding(
                "file_transfer", hit, "critical", "high",
                "rclone executed — likely data exfiltration",
                "rclone is heavily abused for cloud exfiltration (Mega, Dropbox, S3). "
                "Review the config and destination immediately.",
                ["datetime", "process_name", "command_line", "username"],
            ))
        elif "mega" in proc or "mega.nz" in cmd:
            findings.append(_finding(
                "file_transfer", hit, "high", "high",
                "MEGA cloud transfer activity",
                "Mega.nz is a common exfiltration destination. Inspect uploaded files.",
                ["datetime", "process_name", "command_line", "username"],
            ))
        elif any(t in proc for t in ["winscp", "filezilla", "putty", "psftp", "scp"]):
            findings.append(_finding(
                "file_transfer", hit, "medium", "medium",
                f"SFTP/SCP client activity ({proc})",
                "File transfer client executed. Verify destination is authorized.",
                ["datetime", "process_name", "command_line", "username"],
            ))
        elif "bitstransfer" in cmd or "invoke-webrequest" in cmd:
            findings.append(_finding(
                "file_transfer", hit, "medium", "medium",
                "PowerShell file transfer (BITS / Invoke-WebRequest)",
                "PowerShell-based download — common in initial access and exfil.",
                ["datetime", "process_name", "command_line", "username"],
            ))
    return findings


def detect_suspicious_powershell(client: OpenSearch | None, index: str,
                                  window_start: str | None, window_end: str | None,
                                  hosts: list[str]) -> list[dict]:
    """Encoded PS, IEX, DownloadString, AMSI bypass, AV evasion."""
    suspicious_patterns = [
        ("-enc ", "encoded_command", "high"),
        ("-encodedcommand", "encoded_command", "high"),
        ("frombase64string", "base64_decode", "high"),
        ("iex(", "iex_invocation", "high"),
        ("invoke-expression", "iex_invocation", "high"),
        ("downloadstring", "remote_download", "critical"),
        ("downloadfile", "remote_download", "high"),
        ("net.webclient", "webclient_download", "medium"),
        ("invoke-mimikatz", "mimikatz", "critical"),
        ("invoke-bloodhound", "bloodhound", "critical"),
        ("amsiutils", "amsi_bypass", "critical"),
        ("amsi.dll", "amsi_bypass", "critical"),
        ("set-mppreference", "av_evasion", "high"),
        ("add-mppreference -exclusionpath", "av_evasion", "high"),
        ("disablerealtimemonitoring", "av_evasion", "critical"),
        ("system.management.automation.amsi", "amsi_bypass", "critical"),
        ("hidden", "hidden_window", "low"),
        ("nop -w hidden", "hidden_nop", "high"),
    ]

    must = [_time_filter(window_start, window_end)]
    if scope := _scope_filter(hosts):
        must.append(scope)

    must.append({"bool": {"should": [
        {"match": {"process_name": "powershell.exe"}},
        {"match": {"process_name": "pwsh.exe"}},
        {"match": {"process_name": "powershell_ise.exe"}},
    ], "minimum_should_match": 1}})

    # Pre-filter suspicious keywords in OpenSearch so the size cap only applies to
    # events that already matched — not to all PowerShell events in the window
    keyword_should = [{"match_phrase": {"command_line": kw}} for kw, _, _ in suspicious_patterns]
    must.append({"bool": {"should": keyword_should, "minimum_should_match": 1}})

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 500,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    sev_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    for hit in _hits(resp):
        cmd = (_src(hit, "command_line", "") or "").lower()
        if not cmd:
            continue
        matched = []
        max_sev = "low"
        for pattern, label, sev in suspicious_patterns:
            if pattern in cmd:
                matched.append(label)
                if sev_rank[sev] > sev_rank[max_sev]:
                    max_sev = sev

        if not matched:
            continue

        confidence = "high" if len(matched) > 1 else "medium"
        findings.append(_finding(
            "suspicious_powershell", hit, max_sev, confidence,
            f"Suspicious PowerShell: {', '.join(matched)}",
            f"PowerShell command line contained suspicious patterns: {', '.join(matched)}.",
            ["datetime", "process_name", "command_line", "parent_process_name", "username"],
        ))
    return findings


def detect_suspicious_logins(client: OpenSearch | None, index: str,
                             window_start: str | None, window_end: str | None,
                             hosts: list[str]) -> list[dict]:
    """All logon types (4624) + special analysis: 3 (network), 9 (newcredentials/PtH), 10 (RDP)."""
    must = [
        _time_filter(window_start, window_end),
        {"terms": {"event_identifier": [4624, 4625, 4634, 4647, 4648]}},
    ]
    if scope := _scope_filter(hosts):
        must.append(scope)

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 0,
        "aggs": {
            "by_logon_type": {"terms": {"field": "logon_type", "size": 12}},
            "by_user":       {"terms": {"field": "username.keyword", "size": 30}},
            "by_source_ip":  {"terms": {"field": "source_address.keyword", "size": 30}},
            "rdp_logins": {
                "filter": {"bool": {"must": [
                    {"term": {"event_identifier": 4624}},
                    {"term": {"logon_type": 10}},
                ]}},
                "aggs": {
                    "users":  {"terms": {"field": "username.keyword", "size": 20}},
                    "ips":    {"terms": {"field": "source_address.keyword", "size": 20}},
                },
            },
            "explicit_creds": {
                "filter": {"term": {"event_identifier": 4648}},
                "aggs": {
                    "users":  {"terms": {"field": "username.keyword", "size": 20}},
                },
            },
        },
    })

    findings = []
    aggs = resp.get("aggregations", {})

    rdp = aggs.get("rdp_logins", {})
    rdp_users = rdp.get("users", {}).get("buckets", [])
    rdp_ips = rdp.get("ips", {}).get("buckets", [])
    if rdp_users:
        findings.append({
            "finding_id": _new_id(),
            "timestamp": window_start or "",
            "hostname": ", ".join(hosts) if hosts else "multi-host",
            "username": ", ".join(b["key"] for b in rdp_users[:5]),
            "event_id": 4624,
            "detection_type": "rdp_logon",
            "severity": "medium",
            "confidence": "medium",
            "title": f"RDP logons observed ({rdp.get('doc_count', 0)} events)",
            "description": (
                f"Logon Type 10 (RemoteInteractive/RDP) sessions during the incident window. "
                f"Users: {', '.join(b['key'] for b in rdp_users[:10])}. "
                f"Source IPs: {', '.join(b['key'] for b in rdp_ips[:10])}."
            ),
            "evidence": {"rdp_users": rdp_users, "rdp_ips": rdp_ips},
        })

    explicit = aggs.get("explicit_creds", {})
    if explicit.get("doc_count", 0) > 0:
        findings.append({
            "finding_id": _new_id(),
            "timestamp": window_start or "",
            "hostname": ", ".join(hosts) if hosts else "multi-host",
            "username": ", ".join(b["key"] for b in explicit.get("users", {}).get("buckets", [])[:5]),
            "event_id": 4648,
            "detection_type": "explicit_credential_logon",
            "severity": "medium",
            "confidence": "medium",
            "title": f"Logons with explicit credentials ({explicit.get('doc_count', 0)} events)",
            "description": (
                "Event 4648 — logon attempted with explicit credentials. "
                "Common in PsExec, runas, and Pass-the-Hash scenarios."
            ),
            "evidence": {"users": explicit.get("users", {}).get("buckets", [])},
        })

    return findings


def detect_amcache_shimcache(client: OpenSearch | None, index: str,
                             window_start: str | None, window_end: str | None,
                             hosts: list[str]) -> list[dict]:
    """AmCache / ShimCache (AppCompat) entries showing program execution."""
    must = [
        _time_filter(window_start, window_end),
        {"bool": {"should": [
            {"match": {"source_short": "AMCACHE"}},
            {"match": {"parser": "amcache"}},
            {"match": {"source_short": "SHIMCACHE"}},
            {"match": {"parser": "appcompatcache"}},
        ], "minimum_should_match": 1}},
    ]
    if scope := _scope_filter(hosts):
        must.append(scope)

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 100,
        "sort": [{"datetime": "desc"}],
    })

    findings = []
    suspicious_paths = ["\\appdata\\", "\\temp\\", "\\users\\public\\",
                        "\\programdata\\", "\\$recycle.bin\\", "\\downloads\\"]
    for hit in _hits(resp):
        path = (_src(hit, "file_path", "") or "").lower()
        if not path:
            continue
        if any(s in path for s in suspicious_paths):
            findings.append(_finding(
                "amcache_suspicious_path", hit, "medium", "medium",
                "Executable in AmCache/ShimCache from writable path",
                f"Program execution recorded from suspicious location. "
                f"Path: {_src(hit, 'file_path', 'see message')}",
                ["datetime", "file_path", "hash_sha1", "message"],
            ))
    return findings


def detect_suspicious_installs(client: OpenSearch | None, index: str,
                               window_start: str | None, window_end: str | None,
                               hosts: list[str]) -> list[dict]:
    """MSI installs (1033, 1040), service installs (7045), driver loads."""
    must = [
        _time_filter(window_start, window_end),
        {"bool": {"should": [
            {"terms": {"event_identifier": [1033, 1040, 7045, 4697]}},
            {"wildcard": {"process_name.keyword": "*msiexec*"}},
        ], "minimum_should_match": 1}},
    ]
    if scope := _scope_filter(hosts):
        must.append(scope)

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 100,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    for hit in _hits(resp):
        eid = _src(hit, "event_identifier")
        if eid == 7045:
            findings.append(_finding(
                "service_install", hit, "high", "medium",
                "New Windows service installed",
                "Event 7045 — new service created. Common persistence/lateral mechanism (e.g. PSEXESVC).",
                ["datetime", "service_name", "service_file_name", "message"],
            ))
        elif eid == 4697:
            findings.append(_finding(
                "service_install", hit, "high", "medium",
                "Service installed (security log)",
                "Event 4697 — service installation logged in Security log.",
                ["datetime", "service_name", "message"],
            ))
        elif eid in (1033, 1040):
            findings.append(_finding(
                "msi_install", hit, "medium", "low",
                "MSI installer activity",
                f"MSI installer event ({eid}). Verify against known software deployments.",
                ["datetime", "message"],
            ))
    return findings


def detect_credential_dumping(client: OpenSearch | None, index: str,
                              window_start: str | None, window_end: str | None,
                              hosts: list[str]) -> list[dict]:
    """LSASS access (Sysmon 10), Mimikatz indicators, comsvcs.dll abuse."""
    must = [_time_filter(window_start, window_end)]
    if scope := _scope_filter(hosts):
        must.append(scope)

    must.append({"bool": {"should": [
        {"bool": {"must": [
            {"term": {"event_identifier": 10}},
            {"match": {"target_image": "lsass.exe"}},
        ]}},
        {"match_phrase": {"command_line": "comsvcs.dll, MiniDump"}},
        {"match_phrase": {"command_line": "sekurlsa::"}},
        {"match_phrase": {"command_line": "lsadump::"}},
        {"match_phrase": {"command_line": "procdump"}},
        {"wildcard": {"command_line.keyword": "*lsass.dmp*"}},
    ], "minimum_should_match": 1}})

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 50,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    for hit in _hits(resp):
        cmd = (_src(hit, "command_line", "") or "").lower()
        msg = (_src(hit, "message", "") or "").lower()

        if "comsvcs.dll" in cmd and "minidump" in cmd:
            findings.append(_finding(
                "credential_dump", hit, "critical", "high",
                "LSASS dump via comsvcs.dll (LOLBin)",
                "comsvcs.dll MiniDump function abused to dump LSASS memory.",
                ["datetime", "process_name", "command_line", "username"],
            ))
        elif "sekurlsa::" in cmd or "lsadump::" in cmd:
            findings.append(_finding(
                "credential_dump", hit, "critical", "high",
                "Mimikatz command syntax detected",
                "Mimikatz module commands (sekurlsa, lsadump) found in command line.",
                ["datetime", "process_name", "command_line", "username"],
            ))
        elif "procdump" in cmd and "lsass" in cmd:
            findings.append(_finding(
                "credential_dump", hit, "critical", "high",
                "ProcDump targeting LSASS",
                "Sysinternals ProcDump used against lsass.exe — credential theft.",
                ["datetime", "process_name", "command_line", "username"],
            ))
        elif "lsass.dmp" in cmd or "lsass.dmp" in msg:
            findings.append(_finding(
                "credential_dump", hit, "critical", "high",
                "LSASS memory dump file referenced",
                "Reference to lsass.dmp file — likely credential dumping output.",
                ["datetime", "process_name", "command_line"],
            ))
        elif _src(hit, "event_identifier") == 10 and "lsass" in msg:
            findings.append(_finding(
                "credential_dump", hit, "high", "medium",
                "Suspicious LSASS process access (Sysmon 10)",
                "Process accessed lsass.exe with elevated rights — possible credential dumping.",
                ["datetime", "source_image", "target_image", "granted_access"],
            ))
    return findings


def detect_lateral_movement(client: OpenSearch | None, index: str,
                            window_start: str | None, window_end: str | None,
                            hosts: list[str]) -> list[dict]:
    """PsExec, WMI, PowerShell remoting, SMB across hosts."""
    must = [_time_filter(window_start, window_end)]
    if scope := _scope_filter(hosts):
        must.append(scope)

    # Logon Type 9 only — NewCredentials is the PtH-specific indicator.
    # Types 3 and 10 are too noisy here; Type 10 is covered by detect_suspicious_logins.
    must.append({"bool": {"should": [
        {"match": {"process_name": "psexesvc.exe"}},
        {"wildcard": {"command_line.keyword": "*\\\\admin$*"}},
        {"wildcard": {"command_line.keyword": "*\\\\ipc$*"}},
        {"wildcard": {"command_line.keyword": "*wmiexec*"}},
        {"wildcard": {"command_line.keyword": "*Invoke-Command*-ComputerName*"}},
        {"wildcard": {"command_line.keyword": "*Enter-PSSession*"}},
        {"bool": {"must": [
            {"term": {"event_identifier": 4624}},
            {"term": {"logon_type": 9}},
        ]}},
    ], "minimum_should_match": 1}})

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 100,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    for hit in _hits(resp):
        cmd = (_src(hit, "command_line", "") or "").lower()
        proc = (_src(hit, "process_name", "") or "").lower()

        if "psexesvc" in proc:
            findings.append(_finding(
                "lateral_movement", hit, "high", "high",
                "PsExec service installed (PSEXESVC.EXE)",
                "PsExec service binary observed — classic lateral movement tool.",
                ["datetime", "process_name", "username", "hostname"],
            ))
        elif "wmiexec" in cmd:
            findings.append(_finding(
                "lateral_movement", hit, "high", "high",
                "wmiexec activity detected",
                "wmiexec.py / similar WMI lateral movement framework.",
                ["datetime", "command_line", "username"],
            ))
        elif "invoke-command" in cmd and "computername" in cmd:
            findings.append(_finding(
                "lateral_movement", hit, "medium", "medium",
                "PowerShell remoting (Invoke-Command -ComputerName)",
                "Remote PowerShell execution to another host.",
                ["datetime", "command_line", "username"],
            ))
        elif "enter-pssession" in cmd:
            findings.append(_finding(
                "lateral_movement", hit, "medium", "medium",
                "PowerShell remoting (Enter-PSSession)",
                "Interactive PS remoting to another host.",
                ["datetime", "command_line", "username"],
            ))
        elif _src(hit, "event_identifier") == 4624 and _src(hit, "logon_type") == 9:
            findings.append(_finding(
                "lateral_movement", hit, "high", "medium",
                "Logon Type 9 (NewCredentials) — possible Pass-the-Hash",
                "Logon Type 9 is common in PtH attacks (runas /netonly).",
                ["datetime", "username", "source_address", "logon_type"],
            ))
    return findings


def detect_persistence(client: OpenSearch | None, index: str,
                       window_start: str | None, window_end: str | None,
                       hosts: list[str]) -> list[dict]:
    """Scheduled tasks (4698/4702), Run keys, Startup folder, IFEO."""
    must = [_time_filter(window_start, window_end)]
    if scope := _scope_filter(hosts):
        must.append(scope)

    must.append({"bool": {"should": [
        {"terms": {"event_identifier": [4698, 4702]}},
        {"wildcard": {"registry_key.keyword": "*\\Run"}},
        {"wildcard": {"registry_key.keyword": "*\\RunOnce"}},
        {"wildcard": {"registry_key.keyword": "*Winlogon*"}},
        {"wildcard": {"registry_key.keyword": "*AppInit_DLLs*"}},
        {"wildcard": {"registry_key.keyword": "*Image File Execution Options*"}},
        {"wildcard": {"file_path.keyword": "*\\Startup\\*"}},
    ], "minimum_should_match": 1}})

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 100,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    for hit in _hits(resp):
        eid = _src(hit, "event_identifier")
        raw_regkey = _src(hit, "registry_key", "") or ""
        regkey = raw_regkey.lower()
        raw_path = _src(hit, "file_path", "") or ""
        path = raw_path.lower()

        if eid in (4698, 4702):
            findings.append(_finding(
                "persistence_sched_task", hit, "high", "medium",
                "Scheduled task created/modified",
                f"Event {eid} — scheduled task changes. Common persistence mechanism.",
                ["datetime", "task_name", "username", "message"],
            ))
        elif re.search(r"\\run(?:once)?$", regkey):
            findings.append(_finding(
                "persistence_run_key", hit, "high", "medium",
                f"Registry Run key modification: {raw_regkey}",
                "Run/RunOnce registry key change — autorun persistence.",
                ["datetime", "registry_key", "registry_value", "username"],
            ))
        elif "winlogon" in regkey:
            findings.append(_finding(
                "persistence_winlogon", hit, "high", "high",
                f"Winlogon registry modified: {raw_regkey}",
                "Winlogon hooks (Userinit/Shell) modified — strong persistence indicator.",
                ["datetime", "registry_key", "registry_value"],
            ))
        elif "appinit_dlls" in regkey:
            findings.append(_finding(
                "persistence_appinit", hit, "high", "high",
                "AppInit_DLLs registry modified",
                "AppInit_DLLs is a classic DLL injection persistence path.",
                ["datetime", "registry_key", "registry_value"],
            ))
        elif "image file execution" in regkey:
            findings.append(_finding(
                "persistence_ifeo", hit, "high", "high",
                "Image File Execution Options (IFEO) modified",
                "IFEO debugger key — used to hijack legit binary execution.",
                ["datetime", "registry_key", "registry_value"],
            ))
        elif "\\startup\\" in path:
            findings.append(_finding(
                "persistence_startup_folder", hit, "medium", "medium",
                f"Startup folder file: {raw_path}",
                "File written to user/system Startup folder.",
                ["datetime", "file_path", "username"],
            ))
    return findings


def detect_brute_force(client: OpenSearch | None, index: str,
                       window_start: str | None, window_end: str | None,
                       hosts: list[str]) -> list[dict]:
    """4625 / 4771 / 4776 spikes; correlated failures from same source."""
    must = [
        _time_filter(window_start, window_end),
        {"terms": {"event_identifier": [4625, 4771, 4776]}},
    ]
    if scope := _scope_filter(hosts):
        must.append(scope)

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 0,
        "aggs": {
            "by_source_user": {
                "terms": {"field": "source_address.keyword", "size": 30},
                "aggs": {"users": {"terms": {"field": "username.keyword", "size": 20}}},
            },
        },
    })

    findings = []
    for src_bucket in resp.get("aggregations", {}).get("by_source_user", {}).get("buckets", []):
        ip = src_bucket["key"]
        count = src_bucket["doc_count"]
        users = [u["key"] for u in src_bucket.get("users", {}).get("buckets", [])]

        if count >= 50 and len(users) >= 5:
            sev, conf, title = "critical", "high", "Password spray (many users from one IP)"
        elif count >= 20:
            sev, conf, title = "high", "high", "Brute force from single source IP"
        elif count >= 10:
            sev, conf, title = "medium", "medium", "Elevated failed logons from source IP"
        else:
            continue

        findings.append({
            "finding_id": _new_id(),
            "timestamp": window_start or "",
            "hostname": ", ".join(hosts) if hosts else "multi-host",
            "username": ", ".join(users[:5]),
            "event_id": 4625,
            "detection_type": "brute_force",
            "severity": sev,
            "confidence": conf,
            "title": f"{title} — {ip}",
            "description": f"{count} failed logon events from {ip} targeting {len(users)} distinct accounts: "
                           f"{', '.join(users[:10])}.",
            "evidence": {"source_ip": ip, "failure_count": count, "targeted_users": users},
        })
    return findings


# ═══════════════════════════════════════════════════════════════════════════════
# NEW DETECTIONS
# ═══════════════════════════════════════════════════════════════════════════════

def detect_shadow_copy_deletion(client: OpenSearch | None, index: str,
                                window_start: str | None, window_end: str | None,
                                hosts: list[str]) -> list[dict]:
    """vssadmin/wmic/wbadmin shadow copy deletion and BCDEdit recovery disable."""
    shadow_phrases = [
        "vssadmin delete shadows",
        "wmic shadowcopy delete",
        "wbadmin delete catalog",
        "bcdedit /set",
        "diskshadow",
    ]
    should = [{"match_phrase": {"command_line": p}} for p in shadow_phrases]
    should.append({"wildcard": {"command_line.keyword": "*recoveryenabled*no*"}})
    should.append({"wildcard": {"command_line.keyword": "*bootstatuspolicy*ignoreallfailures*"}})

    must = [_time_filter(window_start, window_end)]
    if scope := _scope_filter(hosts):
        must.append(scope)

    resp = _execute(client, index, {
        "query": {"bool": {"must": must, "should": should, "minimum_should_match": 1}},
        "size": 50,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    for hit in _hits(resp):
        cmd = (_src(hit, "command_line", "") or "").lower()

        if "vssadmin" in cmd and "delete" in cmd:
            findings.append(_finding(
                "shadow_copy_deletion", hit, "critical", "high",
                "vssadmin shadow copy deletion",
                "vssadmin used to delete shadow copies — hallmark ransomware pre-encryption step.",
                ["datetime", "process_name", "command_line", "username"],
            ))
        elif "wmic" in cmd and "shadowcopy" in cmd and "delete" in cmd:
            findings.append(_finding(
                "shadow_copy_deletion", hit, "critical", "high",
                "WMIC shadow copy deletion",
                "WMIC used to delete shadow copies — ransomware anti-recovery technique.",
                ["datetime", "process_name", "command_line", "username"],
            ))
        elif "wbadmin" in cmd and "delete" in cmd:
            findings.append(_finding(
                "shadow_copy_deletion", hit, "critical", "high",
                "wbadmin backup catalog deletion",
                "wbadmin delete catalog removes Windows backup metadata — anti-recovery.",
                ["datetime", "process_name", "command_line", "username"],
            ))
        elif "bcdedit" in cmd and ("recoveryenabled" in cmd or "bootstatuspolicy" in cmd):
            findings.append(_finding(
                "shadow_copy_deletion", hit, "high", "high",
                "BCDEdit recovery disabled",
                "Boot configuration modified to disable recovery — common ransomware step.",
                ["datetime", "process_name", "command_line", "username"],
            ))
        elif "diskshadow" in cmd:
            findings.append(_finding(
                "shadow_copy_deletion", hit, "high", "medium",
                "Diskshadow executed",
                "Diskshadow is a LOLBin abused for shadow copy manipulation and NTDS.dit extraction.",
                ["datetime", "process_name", "command_line", "username"],
            ))
    return findings


def detect_lolbin_execution(client: OpenSearch | None, index: str,
                            window_start: str | None, window_end: str | None,
                            hosts: list[str]) -> list[dict]:
    """Living-off-the-Land binaries: certutil, mshta, regsvr32, wscript, cscript, rundll32, etc."""
    # (proc_name_fragment, suspicious_arg_fragments, severity, confidence, title, description)
    rules: list[tuple[str, list[str], str, str, str, str]] = [
        ("certutil", ["-urlcache", "-decode", "http"],
         "critical", "high",
         "certutil used for download/decode",
         "certutil abused to download files or decode base64 — common dropper technique."),
        ("mshta", ["http", "vbscript:", "javascript:"],
         "high", "high",
         "mshta executing remote/script content",
         "mshta loading remote content or inline script — common HTA dropper."),
        ("regsvr32", ["/s", "scrobj", "http"],
         "high", "high",
         "regsvr32 Squiblydoo / remote COM load",
         "regsvr32 loading COM object or remote script — AppLocker bypass."),
        ("wscript", ["\\appdata\\", "\\temp\\", "\\programdata\\", "http"],
         "high", "medium",
         "wscript executing from writable/temp path",
         "Windows Script Host running from a user-writable or temp location."),
        ("cscript", ["\\appdata\\", "\\temp\\", "\\programdata\\", "http"],
         "high", "medium",
         "cscript executing from writable/temp path",
         "cscript running from user-writable or temp location."),
        ("rundll32", ["javascript:", "http", "\\temp\\", ",#"],
         "high", "medium",
         "rundll32 with suspicious arguments",
         "rundll32 executing inline script or loading from non-standard location."),
        ("msiexec", ["http", "\\temp\\"],
         "high", "medium",
         "msiexec silent install from network/temp",
         "MSI silent install from remote URL or temp path — possible trojanized package."),
        ("odbcconf", ["/a", "regsvr"],
         "high", "high",
         "odbcconf LOLBin DLL execution",
         "odbcconf /a {REGSVR ...} loads arbitrary DLLs — AppLocker bypass."),
        ("bitsadmin", ["/transfer", "/addfile", "http"],
         "high", "high",
         "BITSAdmin file download",
         "BITSAdmin used to download file — common attacker download method."),
    ]

    should = []
    for proc, args, *_ in rules:
        for arg in args:
            should.append({"bool": {"must": [
                {"match": {"process_name": proc}},
                {"match_phrase": {"command_line": arg}},
            ]}})

    must = [_time_filter(window_start, window_end)]
    if scope := _scope_filter(hosts):
        must.append(scope)

    resp = _execute(client, index, {
        "query": {"bool": {"must": must, "should": should, "minimum_should_match": 1}},
        "size": 200,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    for hit in _hits(resp):
        proc = (_src(hit, "process_name", "") or "").lower()
        cmd = (_src(hit, "command_line", "") or "").lower()
        for proc_name, arg_list, sev, conf, title, desc in rules:
            if proc_name in proc and any(a.lower() in cmd for a in arg_list):
                findings.append(_finding(
                    f"lolbin_{proc_name}", hit, sev, conf, title, desc,
                    ["datetime", "process_name", "command_line", "parent_process_name", "username"],
                ))
                break
    return findings


def detect_wmi_persistence(client: OpenSearch | None, index: str,
                           window_start: str | None, window_end: str | None,
                           hosts: list[str]) -> list[dict]:
    """WMI event subscription persistence (Sysmon 19/20/21) and wmic subscription commands."""
    must = [_time_filter(window_start, window_end)]
    if scope := _scope_filter(hosts):
        must.append(scope)

    must.append({"bool": {"should": [
        {"terms": {"event_identifier": [19, 20, 21]}},
        {"bool": {"must": [
            {"match": {"process_name": "wmic"}},
            {"match_phrase": {"command_line": "subscription"}},
        ]}},
    ], "minimum_should_match": 1}})

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 100,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    for hit in _hits(resp):
        eid = _src(hit, "event_identifier")
        cmd = (_src(hit, "command_line", "") or "").lower()

        if eid == 19:
            findings.append(_finding(
                "wmi_persistence", hit, "high", "high",
                "WMI event filter created (Sysmon 19)",
                "WMI EventFilter registered — first step of a WMI subscription persistence chain.",
                ["datetime", "event_namespace", "name", "query", "username"],
            ))
        elif eid == 20:
            findings.append(_finding(
                "wmi_persistence", hit, "high", "high",
                "WMI event consumer created (Sysmon 20)",
                "WMI EventConsumer registered — executes payload when filter condition fires.",
                ["datetime", "name", "type", "destination", "username"],
            ))
        elif eid == 21:
            findings.append(_finding(
                "wmi_persistence", hit, "critical", "high",
                "WMI subscription bound (Sysmon 21)",
                "WMI FilterToConsumerBinding created — subscription is now active and will execute on trigger.",
                ["datetime", "consumer", "filter", "username"],
            ))
        elif "wmic" in cmd and "subscription" in cmd:
            findings.append(_finding(
                "wmi_persistence", hit, "high", "medium",
                "wmic subscription command",
                "wmic command targeting WMI subscriptions — possible persistence creation or enumeration.",
                ["datetime", "process_name", "command_line", "username"],
            ))
    return findings


def detect_process_injection(client: OpenSearch | None, index: str,
                             window_start: str | None, window_end: str | None,
                             hosts: list[str]) -> list[dict]:
    """Sysmon Event 8 (CreateRemoteThread) and Event 25 (ProcessTampering)."""
    # Common legitimate CreateRemoteThread sources (JIT compilers, AV, crash reporters)
    _benign_sources = {
        "svchost.exe", "csrss.exe", "werfault.exe", "wmiprvse.exe",
        "msiexec.exe", "taskhostw.exe",
    }

    must = [
        _time_filter(window_start, window_end),
        {"terms": {"event_identifier": [8, 25]}},
    ]
    if scope := _scope_filter(hosts):
        must.append(scope)

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 200,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    for hit in _hits(resp):
        eid = _src(hit, "event_identifier")
        src_img = (_src(hit, "source_image", "") or "").lower()
        tgt_img = (_src(hit, "target_image", "") or "").lower()
        src_proc = src_img.rsplit("\\", 1)[-1]
        tgt_proc = tgt_img.rsplit("\\", 1)[-1]

        if eid == 8:
            if src_proc in _benign_sources:
                continue
            sev = "critical" if "lsass" in tgt_img else "high"
            findings.append(_finding(
                "process_injection", hit, sev, "medium",
                f"CreateRemoteThread: {src_proc} → {tgt_proc}",
                f"Remote thread created from {src_img} into {tgt_img}. "
                f"Common injection technique (shellcode, DLL injection).",
                ["datetime", "source_image", "target_image", "start_address", "start_module", "username"],
            ))
        elif eid == 25:
            findings.append(_finding(
                "process_injection", hit, "high", "high",
                f"Process tampering detected: {tgt_proc}",
                "Sysmon detected process image tampering — indicates process hollowing or herpaderping.",
                ["datetime", "image", "type", "username"],
            ))
    return findings


def detect_c2_network_beacons(client: OpenSearch | None, index: str,
                              window_start: str | None, window_end: str | None,
                              hosts: list[str]) -> list[dict]:
    """Sysmon Event 3: outbound connections from suspicious processes or to non-standard ports."""
    _suspicious_initiators = [
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe",
        "msiexec.exe", "schtasks.exe", "wmic.exe",
    ]
    _rfc1918 = re.compile(
        r"^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|::1$|^$)"
    )
    _common_ports = {80, 443, 8080, 8443, 53, 25, 587, 465}

    must = [
        _time_filter(window_start, window_end),
        {"term": {"event_identifier": 3}},
        {"term": {"initiated": True}},
        {"bool": {"should": [{"match": {"process_name": p}} for p in _suspicious_initiators],
                  "minimum_should_match": 1}},
    ]
    if scope := _scope_filter(hosts):
        must.append(scope)

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 200,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    seen: set[tuple] = set()
    for hit in _hits(resp):
        proc = (_src(hit, "process_name", "") or "").lower()
        dst_ip = _src(hit, "destination_ip", "") or ""
        dst_port = _src(hit, "destination_port") or 0
        dst_host = _src(hit, "destination_hostname", "") or ""

        if _rfc1918.match(dst_ip):
            continue

        key = (proc, dst_ip, dst_port)
        if key in seen:
            continue
        seen.add(key)

        dest_label = dst_host or dst_ip
        sev = "high" if dst_port not in _common_ports else "medium"
        conf = "high" if any(p in proc for p in ("powershell", "mshta", "wscript", "cscript")) else "medium"

        findings.append(_finding(
            "c2_network_beacon", hit, sev, conf,
            f"Suspicious outbound connection: {proc} → {dest_label}:{dst_port}",
            f"{proc} made an outbound connection to {dest_label} on port {dst_port}. "
            f"Verify this is expected behavior.",
            ["datetime", "process_name", "destination_ip", "destination_port",
             "destination_hostname", "source_port", "username"],
        ))
    return findings


def detect_dns_suspicious(client: OpenSearch | None, index: str,
                          window_start: str | None, window_end: str | None,
                          hosts: list[str]) -> list[dict]:
    """Sysmon Event 22: DNS queries from suspicious processes or to suspicious domains."""
    _suspicious_tlds = (".onion", ".bit", ".top", ".xyz", ".tk", ".pw", ".cc")
    _suspicious_initiators = {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe",
    }
    _dga_re = re.compile(r"^[a-z0-9]{20,}\.", re.IGNORECASE)

    must = [
        _time_filter(window_start, window_end),
        {"term": {"event_identifier": 22}},
    ]
    if scope := _scope_filter(hosts):
        must.append(scope)

    resp = _execute(client, index, {
        "query": {"bool": {"must": must}},
        "size": 500,
        "sort": [{"datetime": "asc"}],
    })

    findings = []
    seen: set[tuple] = set()
    for hit in _hits(resp):
        proc_raw = _src(hit, "process_name", "") or ""
        proc = proc_raw.lower()
        proc_short = proc.rsplit("\\", 1)[-1]
        query_name = (_src(hit, "query_name", "") or "").lower()
        if not query_name:
            continue

        key = (proc_short, query_name)
        if key in seen:
            continue
        seen.add(key)

        if proc_short in _suspicious_initiators:
            findings.append(_finding(
                "dns_suspicious_process", hit, "high", "high",
                f"Suspicious DNS query from {proc_short}: {query_name}",
                f"{proc_short} issued a DNS query for {query_name} — unexpected for this process.",
                ["datetime", "process_name", "query_name", "query_results", "username"],
            ))
        elif any(query_name.endswith(tld) for tld in _suspicious_tlds):
            findings.append(_finding(
                "dns_suspicious_tld", hit, "high", "medium",
                f"Query to suspicious TLD: {query_name}",
                f"DNS query to a high-risk TLD domain: {query_name}.",
                ["datetime", "process_name", "query_name", "query_results"],
            ))
        elif _dga_re.match(query_name):
            findings.append(_finding(
                "dns_possible_dga", hit, "medium", "low",
                f"Possible DGA domain: {query_name}",
                f"Long random-looking subdomain queried — possible DGA C2 beacon: {query_name}.",
                ["datetime", "process_name", "query_name"],
            ))
    return findings


# ───── Registry of all detections ─────

ALL_DETECTIONS = {
    "log_clearing":            detect_log_clearing,
    "user_account_changes":    detect_user_account_changes,
    "ad_attacks":              detect_ad_attacks,
    "remote_management_tools": detect_remote_management_tools,
    "file_transfer_tools":     detect_file_transfer_tools,
    "suspicious_powershell":   detect_suspicious_powershell,
    "suspicious_logins":       detect_suspicious_logins,
    "amcache_shimcache":       detect_amcache_shimcache,
    "suspicious_installs":     detect_suspicious_installs,
    "credential_dumping":      detect_credential_dumping,
    "lateral_movement":        detect_lateral_movement,
    "persistence":             detect_persistence,
    "brute_force":             detect_brute_force,
    "shadow_copy_deletion":    detect_shadow_copy_deletion,
    "lolbin_execution":        detect_lolbin_execution,
    "wmi_persistence":         detect_wmi_persistence,
    "process_injection":       detect_process_injection,
    "c2_network_beacons":      detect_c2_network_beacons,
    "dns_suspicious":          detect_dns_suspicious,
}


def run_all_detections(client: OpenSearch | None, index: str,
                       window_start: str | None, window_end: str | None,
                       hosts: list[str],
                       detections: list[str] = None) -> dict[str, list[dict]]:
    """Run a battery of detections in parallel using a thread pool."""
    to_run = [(name, ALL_DETECTIONS[name]) for name in (detections or list(ALL_DETECTIONS.keys()))
              if name in ALL_DETECTIONS]
    results: dict[str, list[dict]] = {}

    with ThreadPoolExecutor(max_workers=min(len(to_run), 10)) as pool:
        futures = {
            pool.submit(fn, client, index, window_start, window_end, hosts): name
            for name, fn in to_run
        }
        for future in as_completed(futures):
            name = futures[future]
            try:
                results[name] = future.result()
            except Exception as e:
                results[name] = [{"_error": f"{name} failed: {e}"}]

    return results
