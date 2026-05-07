# RocketIR v1 — Plan-and-Execute Investigation Orchestrator

An agentic AI program for DFIR triage and threat hunting against log2timeline data
in OpenSearch. Built around a structured Case state, phased investigation,
configurable human checkpoints, and auto-pivoting on lateral movement.

## Architecture

```
┌──────────────────────────────────────────────────────────┐
│                    dfir_agent.py (REPL)                  │
│  ┌────────────────────────────────────────────────────┐  │
│  │   Phase-aware system prompt builder                │  │
│  │   scoping → triage → pivot → reporting → closed    │  │
│  └────────────────────────────────────────────────────┘  │
│                         ↓                                │
│  ┌────────────────────────────────────────────────────┐  │
│  │   Agent loop (Claude claude-sonnet-4-20250514 + tool use)        │  │
│  │   parallel tool calls supported                    │  │
│  └────────────────────────────────────────────────────┘  │
│                         ↓                                │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐    │
│  │ agent_tools  │  │ detections   │  │  case_state  │    │
│  │  14 tools    │  │  13 modules  │  │   JSON disk  │    │
│  └──────────────┘  └──────────────┘  └──────────────┘    │
│         ↓                  ↓                  ↓          │
│  ┌──────────────────────────────────────────────────┐    │
│  │            OpenSearch (log2timeline)             │    │
│  └──────────────────────────────────────────────────┘    │
└──────────────────────────────────────────────────────────┘
```

## Investigation phases

| Phase       | Goal                                                                |
|-------------|---------------------------------------------------------------------|
| `scoping`   | Establish time window, initial host(s), incident context            |
| `triage`    | Run the 13 detection modules in parallel against scope              |
| `pivot`     | Attribute findings to users, expand scope via lateral movement      |
| `reporting` | Export CSV + chronological timeline + final analyst summary         |
| `closed`    | Investigation done — case state preserved                           |

## Detection modules (13)

All run in parallel during the triage sweep. Each returns structured findings, not raw hits.

| Module                    | Triggers                                                            |
|---------------------------|---------------------------------------------------------------------|
| `log_clearing`            | Event 1102 (cleared), 1100 (svc stopped), 4719 (audit policy)       |
| `user_account_changes`    | 4720, 4722, 4724, 4728, 4732, 4738, 4756 — creates/resets/group adds |
| `ad_attacks`              | Kerberoast (4769 RC4), AS-REP roast (4768 no preauth), DCSync       |
| `remote_management_tools` | AnyDesk, TeamViewer, ScreenConnect, Atera, Splashtop, RustDesk, etc.|
| `file_transfer_tools`     | rclone, MEGA, WinSCP, FileZilla, BITS, Invoke-WebRequest            |
| `suspicious_powershell`   | -enc, IEX, DownloadString, AMSI bypass, AV evasion, Mimikatz syntax |
| `suspicious_logins`       | All logon types (4624) — RDP (10), explicit creds (4648)            |
| `amcache_shimcache`       | Execution from AppData/Temp/Public/Recycle.Bin                      |
| `suspicious_installs`     | 7045 (svc install), 4697, 1033/1040 MSI                             |
| `credential_dumping`      | LSASS access (Sysmon 10), comsvcs.dll MiniDump, Mimikatz, ProcDump  |
| `lateral_movement`        | PsExec, wmiexec, PSRemoting, Logon Type 9 (PtH), 4624 type 3        |
| `persistence`             | Sched tasks, Run keys, Winlogon, AppInit_DLLs, IFEO, Startup folder |
| `brute_force`             | 4625/4771/4776 spikes, password spray (1 IP, many users)            |

## Configurable interaction modes

You choose at startup how aggressively the agent pauses:

| Mode      | Behavior                                                        |
|-----------|-----------------------------------------------------------------|
| `finding` | Pause after every significant finding for confirmation          |
| `phase`   | Pause only at phase boundaries (recommended default)            |
| `major`   | Pause only at major decisions (close case, big scope expansion) |
| `manual`  | Never auto-pause — run fully autonomously                       |

## Auto-pivot

When the agent finds lateral movement evidence (logon to a new host, RDP source, etc.),
it calls `pivot_to_host(hostname, run_triage=True)` which:

1. Adds the new host to scope
2. Immediately runs the full triage sweep against the new host
3. Notifies you in the output

You don't approve each pivot — the agent expands the investigation autonomously.

## Setup

```bash
pip install -r requirements.txt

export ANTHROPIC_API_KEY="sk-ant-..."
export OPENSEARCH_HOST="localhost"        # default: localhost
export OPENSEARCH_PORT="9200"             # default: 9200
export OPENSEARCH_INDEX="*"               # default: * (all indices)
export OPENSEARCH_USER=""                 # optional
export OPENSEARCH_PASS=""                 # optional

python dfir_agent.py
```

If OpenSearch is unreachable, the agent runs in **demo mode** — it still produces
correct DSL queries and forensic methodology, but doesn't execute against a live
cluster.

## Case persistence

Every case lives at `cases/CASE-YYYYMMDD-HHMMSS-xxxxxx.json`. State includes:

- Incident window
- Hosts in scope (with investigation status)
- All findings (with status, evidence, related findings)
- Pivot queue
- Human decisions (audit trail)
- Investigation log (narrative breadcrumbs)

You can resume any case at startup.

## Reports

`export` (or the agent's `export_report` tool) writes to `cases/<case_id>/`:

- `findings.csv` — CSV of all findings (for SOC ticket import)
- `timeline.md` — Chronological markdown timeline (analyst-readable)
- `case.json` — Full case dump

## REPL commands

| Command                  | Effect                                              |
|--------------------------|-----------------------------------------------------|
| `help`                   | Show command list                                   |
| `status`                 | Print case summary                                  |
| `findings [severity]`    | List findings, optionally filtered                  |
| `hosts`                  | List hosts in scope                                 |
| `phase <name>`           | Manually advance phase                              |
| `mode <interaction>`     | Change interaction mode mid-case                    |
| `export`                 | Run report export                                   |
| `save`                   | Force-save case state                               |
| `exit` / `quit`          | Save and exit                                       |

Anything else is sent to the agent.

## Example session

```
[scoping] dfir> The SIEM alerted on encoded PowerShell from DESKTOP-FIN-01 at 2026-04-25 03:00 UTC.
              Look back 48 hours from that point.

   ⚙  set_incident_window  {start: '2026-04-23T03:00:00Z', end: '2026-04-25T03:00:00Z'}
      ✓ ok
   ⚙  add_host_to_scope    {hostname: 'DESKTOP-FIN-01', reason: 'initial alert source'}
      ✓ ok
   ⚙  advance_phase        {new_phase: 'triage'}

[triage] dfir>  (agent continues automatically)

   ⚙  run_triage_sweep
      ✓ 14 new findings
        • log_clearing: 1
        • suspicious_powershell: 4
        • lateral_movement: 2
        • credential_dumping: 1
        • ...

   [Agent narrates findings, identifies attack chain, pivots to user 'svcaccount',
    discovers second compromised host DESKTOP-DC-01, auto-pivots, runs triage there...]
```

## What's different from v1

- **Persistent case state** vs. ephemeral chat history
- **Phased prompts** that change as the investigation progresses
- **Structured detections** that return findings, not raw log dumps
- **13 detection modules** vs. the previous 5
- **Auto-pivot** on lateral movement
- **Human-in-the-loop** with 4 configurable aggression levels
- **CSV + Markdown report export**
- **Multi-case support** with resume

## Hayabusa integration

[Hayabusa](https://github.com/Yamato-Security/hayabusa) is a fast Sigma-based Windows
Event Log threat hunting tool. If you've already run Hayabusa on a host's `.evtx`
files, the agent can ingest those scan results directly — they're high-confidence
Sigma rule hits curated by the community, and they take precedence over the
heuristic detections that run against raw OpenSearch data.

### Supported formats

The importer auto-detects all three Hayabusa output formats in a directory:

- `*.csv` — `hayabusa csv-timeline` output
- `*.json` — `hayabusa json-timeline` (single JSON array)
- `*.jsonl` / `*.ndjson` — `hayabusa json-timeline -L` (line-delimited)

### Three ways to import

**1. CLI flag at startup (auto-import after case selection):**

```bash
python dfir_agent.py --hayabusa /path/to/hayabusa/output/
```

**2. REPL command (any time):**

```
[scoping] dfir> hayabusa /path/to/hayabusa/output/
✓ Imported 47 findings (skipped: 0 duplicates, 0 out of window, 12 below threshold)
   ⚡ Auto-added hosts: DESKTOP-DC-01, DESKTOP-WS-03
   Severity: critical=8, high=15, medium=24
   Top categories: credential_dump=8, lateral_movement=6, suspicious_powershell=5...

[scoping] dfir> hayabusa scan /path/to/hayabusa/output/
✓ 3 files, 156 detections
   • csv     89 detections — /path/to/hayabusa/output/timeline.csv
   • jsonl   42 detections — /path/to/hayabusa/output/dc01.jsonl
   • jsonl   25 detections — /path/to/hayabusa/output/ws03.jsonl
```

**3. Conversational (agent will call the tools itself):**

```
> I have Hayabusa scan results in /tmp/incident-001/hayabusa/. Import those, 
  then use them to inform the triage.
```

### What gets preserved

Each Hayabusa detection becomes a `Finding` with the rule metadata kept as evidence:

| Field           | Source                                                  |
|-----------------|---------------------------------------------------------|
| `severity`      | Mapped from Hayabusa `level`: crit→critical, med→medium |
| `confidence`    | Heuristic from level + rule title ("Possible..."→medium)|
| `detection_type`| Auto-categorized from rule title (16 categories)        |
| `title`         | `[Hayabusa] <rule title>`                               |
| `evidence`      | rule_id, rule_author, channel, level, tags, raw details |
| `hostname`      | Hayabusa Computer field — auto-expands case scope       |

### Smart handling

- **Auto-scope expansion** — if Hayabusa flags a host that's not in case scope, it's added automatically (with the rule that flagged it as the reason)
- **Dedupe** — re-importing the same directory won't duplicate findings (matched by rule_id + timestamp + host)
- **Window respect** — by default, only detections within the case window are imported. Toggle with `respect_window=False` if you want everything.
- **Severity floor** — `min_severity` parameter lets you filter out the noise (e.g. only import medium and above)
- **Timestamp normalization** — Hayabusa's `2026-04-25 02:14:32 +00:00` format is normalized to ISO 8601 for proper sorting against other findings

### Generating Hayabusa output

If you don't have Hayabusa output yet:

```bash
# CSV output (most common)
hayabusa csv-timeline -d /path/to/evtx-files -o output.csv -U

# JSONL output (richer, recommended for the agent)
hayabusa json-timeline -d /path/to/evtx-files -o output.jsonl -L -U
```

The `-U` flag forces UTC timestamps which match OpenSearch better.



The agent assumes log2timeline / plaso / Winlogbeat field names. Common ones:

```
datetime, timestamp_desc, source_short, event_identifier, message,
username, hostname, process_name, command_line, parent_process_name,
registry_key, registry_value, file_path, source_address, logon_type,
hash_md5, hash_sha1, hash_sha256, target_image, granted_access
```

If your index uses different field names, adjust `detections.py`.
