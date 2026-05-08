---
name: opensearch-detections
description: Use this skill whenever investigating a security incident in OpenSearch against a plaso (log2timeline) index. Triggers on any analyst request to hunt for adversary activity — phishing, execution, persistence, privilege escalation, defense evasion, credential theft, discovery, lateral movement, collection, command-and-control, exfiltration, or impact. Also use whenever the user mentions "detections", "hunt", "MITRE", "ATT&CK", "case index", a specific Windows event ID (4624, 4625, 4688, 4720, 7045, 1102, etc.), a plaso data type (windows:evtx:record, fs:stat:ntfs, windows:registry:run, etc.), an adversary tactic name, an EDR product (Defender, SentinelOne, Sophos, Cylance, Trellix), or any RMM tool (AnyDesk, TeamViewer, Atera, Splashtop, MeshAgent, etc.). Use this skill to produce OpenSearch Query DSL bodies — never Splunk SPL, Lucene, DQL, or Kibana syntax.
---

# OpenSearch Detection Rules — Plaso Schema

A library of OpenSearch Query DSL detections for incident response, organized by MITRE ATT&CK
tactic. Designed for agents that ingest a plaso (log2timeline) index and call
`client.search(index=case_index, body=query)`.

This `SKILL.md` is the router. The actual detection bodies live in `tactics/` — load only the
file matching the investigation phase you're in.

---

## OpenSearch Query Rules (non-negotiable)

- All searches must be raw OpenSearch REST API request bodies.
- Never emit Splunk SPL, Lucene syntax, DQL, Kibana KQL, or dashboard-only fields.
- Every query is sent to `client.search(index=case_index, body=query)`. The active case index is
  bound at runtime — do not hard-code it; use the placeholder `{case_index}` in examples.
- Use `bool` / `must` / `filter` / `range` / `match` / `match_phrase` / `term` / `terms` /
  `query_string` / aggregations as appropriate.
- Prefer keyword fields (`hostname.keyword`, `username.keyword`) for exact matching.
- Use ISO-8601 timestamps for time filtering — *not* OpenSearch date math like `now-7d`. The
  plaso `datetime_string` field is a keyword, and date math only works on `date` fields. Compute
  ISO strings on the python side.

---

## Plaso schema cheat-sheet

The index is populated by plaso. ECS-style fields like `process_name`, `command_line`,
`source_address`, `destination_ip`, `destination_port`, `logon_type`, `parent_process_name`
**do not exist**. The relevant detail lives inside `message` (and sometimes `xml_string`) and
must be matched with `match_phrase`, not `term`.

Available fields:

- `datetime_string` (keyword) — ISO-8601 timestamp, sortable lexicographically
- `event_identifier` (long) — Windows event ID
- `data_type` (keyword) — e.g. `windows:evtx:record`, `windows:registry:key_value`
- `parser` (keyword) — e.g. `winevtx`, `mft`, `amcache`
- `source_name` (keyword/text) — evtx provider name
- `message` (text) — reconstructed human-readable message; rich detail lives here
- `xml_string` (text) — raw EventData XML for evtx
- `hostname` (text+kw) and `host_name` (kw) — populated depending on artefact
- `username` (text+kw) — use `username.keyword` for term queries
- `key_path`, `value_name`, `values` — registry artefacts
- `filename`, `path`, `executable`, `command_line_arguments` — execution / file artefacts
- `sha1`, `sha256_hash`, `imphash` — hashes

Host scope filter (covers both populations):

```json
{"bool": {"should": [
  {"terms": {"hostname.keyword": ["{host1}", "{host2}"]}},
  {"terms": {"host_name": ["{host1}", "{host2}"]}}
], "minimum_should_match": 1}}
```

---

## How to use this skill

### Step 1 — Identify the investigation phase

Match the analyst's question or the case state to a MITRE tactic. Then load the matching file
from `tactics/`. **Do not load multiple tactic files at once unless the user is explicitly
running a multi-phase sweep** — they're substantial and the whole point of splitting them is to
keep your context narrow.

| If the user asks about… | Load this tactic file |
|---|---|
| Phishing, malicious links/attachments, drive-by | `tactics/01-initial-access.md` |
| What ran, processes, PowerShell, LOLBins, Amcache, Prefetch | `tactics/02-execution.md` |
| Services, scheduled tasks, Run keys, autoruns, account creation | `tactics/03-persistence.md` |
| Zerologon, escalation, privilege group changes | `tactics/04-privilege-escalation.md` |
| Log clearing, AV/firewall tampering, evasion | `tactics/05-defense-evasion.md` |
| LSASS, Kerberoast, AS-REP, brute force, WDigest | `tactics/06-credential-access.md` |
| Network/share/user/security-software discovery | `tactics/07-discovery.md` |
| RDP, SMB, WMI, PsExec, SSH, lateral hops | `tactics/08-lateral-movement.md` |
| Archives (7-Zip, WinRAR), email crawling, file staging | `tactics/09-collection.md` |
| RMM tools (Atera, Splashtop, Mesh, AnyDesk), beaconing, SRUM | `tactics/10-command-and-control.md` |
| WinSCP, rclone, file uploads, exfil channels | `tactics/11-exfiltration.md` |
| Ransomware, SDelete, data destruction | `tactics/12-impact.md` |
| EDR / AV alerts (Defender, SentinelOne, Sophos, Cylance, Trellix) | `tactics/13-edr-telemetry.md` |
| General timeline, MFT census, browsing forensics | `tactics/00-foundational.md` |

If the question crosses tactics (e.g. "what did this user do") use the **Phase Recipes** below.

### Step 2 — Pick the detection(s)

Inside the tactic file, the table at the top lists every detection in that tactic by number and
title. Find the one matching the analyst's intent and use its OpenSearch Query DSL body
verbatim.

If the table also lists "Adjacent / cross-tactic detections", those live in another tactic
file — load that file only if the cross-tactic detection is what the analyst actually wants.

### Step 3 — Substitute placeholders

Every detection body uses placeholders. Replace them before issuing `client.search`:

| Placeholder | Source | Example |
|---|---|---|
| `{case_index}` | Active case binding | `case-2026-05-08` |
| `{window_start}` | Case time window start | `2026-05-01T00:00:00.000000+00:00` |
| `{window_end}` | Case time window end | `2026-05-08T23:59:59.999999+00:00` |
| `{target_user}` | Pivot from a finding | `kdavidson` |
| `{target_ip}` | Pivot from a finding | `10.5.32.165` |
| `{task_name}` | Specific scheduled task | `MicrosoftEdgeUpdateTaskMachineCore` |
| `{file_substring}` | Filename hunt | `lsass.dmp` |
| `{search_string}` | Free-text pivot | `kill.bat` |
| `{peer_ip}` | OpenSSH peer | `10.22.4.78` |
| `{host1}`, `{host2}` | Hosts in scope | `WORKSTATION-01` |

If the time window is unavailable, omit the `range.datetime_string` clause and let the
python-side default in `detections.py` apply (a 7-day window computed in Python).

### Step 4 — Hand the result to `client.search`

```python
from opensearchpy import OpenSearch
client = OpenSearch(...)
response = client.search(index=case_index, body=query)
```

The query bodies here are designed to match the helper conventions in `detections.py`
(`_time_filter`, `_scope_filter`, `_execute`, `_finding`). New detections added to
`detections.py` should follow the same shape.

---

## Phase-driven investigation recipes

When the analyst is running a *whole phase* of an investigation, these are the recommended
tactic-file bundles. Load each tactic file in turn rather than trying to load everything at
once.

**Phase 1 — Triage / scope confirmation.** Establish *whether* something happened and *when*.
Load `00-foundational.md` (timeline + browsing) and `13-edr-telemetry.md` (any AV/EDR alerts
that already fired), then `05-defense-evasion.md` to check log clearing.

**Phase 2 — Initial access reconstruction.** Load `01-initial-access.md`, then
`00-foundational.md` for the surrounding browsing context.

**Phase 3 — Execution mapping.** Load `02-execution.md`. Pull `13-edr-telemetry.md` if you
haven't already.

**Phase 4 — Credential & escalation hunt.** Load `06-credential-access.md`, then
`04-privilege-escalation.md`.

**Phase 5 — Persistence sweep.** Load `03-persistence.md`. Cross-reference into
`10-command-and-control.md` for RMM-based persistence (Atera, MeshAgent).

**Phase 6 — Lateral movement reconstruction.** Load `08-lateral-movement.md`. Cross-reference
back into `06-credential-access.md` for adjacent failed-logon evidence.

**Phase 7 — Discovery / staging / collection.** Load `07-discovery.md` then `09-collection.md`.

**Phase 8 — Exfil & impact.** Load `11-exfiltration.md` then `12-impact.md`. Pull
`10-command-and-control.md` for SRUM volume signals.

---

## Notes for adapting / extending

- **Splunk `transaction` and `eventstats` don't translate.** OpenSearch can't natively join
  events. For correlation detections (RDP duration, logon-session matching, Service+UAL
  correlation), pull the relevant event populations sorted by time and correlate on the python
  side. The `detections.py` helpers do this already.
- **Don't fabricate ECS fields.** When converting a Splunk query that uses `EventCode`,
  `LogonType`, `IpAddress`, or `WorkstationName` as fields, those fields don't exist in plaso.
  Filter using `match_phrase` against `message` (or `xml_string`) and extract the values via
  regex on the python side.
- **`size` defaults are conservative.** Detections fan out from a few hundred to a few thousand
  hits depending on event volume. If a detection is dropping events you care about, raise
  `size` rather than running multiple narrower queries.
- **Aggregations are preferred over raw hits for triage.** Several detections (failed logons,
  SRUM beaconing, master file-access) ship with `aggs` versions — use those when the analyst
  asks for counts, top users, or scanning patterns.

---

## Bundled resources

```
opensearch-detections/
├── SKILL.md                                  (this file — always loaded)
└── tactics/                                  (load on-demand by phase)
    ├── 00-foundational.md
    ├── 01-initial-access.md
    ├── 02-execution.md
    ├── 03-persistence.md
    ├── 04-privilege-escalation.md
    ├── 05-defense-evasion.md
    ├── 06-credential-access.md
    ├── 07-discovery.md
    ├── 08-lateral-movement.md
    ├── 09-collection.md
    ├── 10-command-and-control.md
    ├── 11-exfiltration.md
    ├── 12-impact.md
    └── 13-edr-telemetry.md
```

Each tactic file is self-contained: it lists its detections, notes adjacencies to other
tactics, and contains the OpenSearch Query DSL body for every primary detection in that tactic.
