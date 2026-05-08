# TA0003 — Persistence

How the adversary maintains access across reboots: services, scheduled tasks, autoruns / Run keys, account creation, modified shortcuts.

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 7 | Account Creation (4720) |
| 8 | Account Creation / Enabling / Deletion (4720, 4722, 4726) |
| 35 | Service Install (7045) — General |
| 36 | Suspicious Service Install (7045 + LOLBin paths) |
| 37 | Registry-based Service Install (`windows:registry:service`) |
| 44 | Scheduled Task Cache (`task_scheduler:task_cache:entry`) |
| 45 | TaskScheduler Operational Events (broad list) |
| 46 | Scheduled Task Author from Registry |
| 47 | TaskScheduler Event 200 (Action Started) |
| 48 | TaskScheduler 200 — PowerShell Action |
| 51 | Run / RunOnce Persistence (Shell-Core Event 9707) |
| 52 | Suspicious Autorun (tvnserver / telnet from Run keys) |
| 53 | Run Key Registry Artefacts (`windows:registry:run`) |

**Adjacent / cross-tactic detections** (defined in another tactic file but useful here):

- `#18` — see Initial Access — LNK persistence (T1547.009)
- `#41` — see Lateral Movement — service install + UAL correlation (PsExec lands as both)
- `#49` — see C2 — Atera RMM agent persists via service/registry
- `#84` — see C2 — MeshAgent persists via registry

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 7. Account Creation (4720)

**MITRE:** T1136.001 / T1136.002 — Create Account: Local / Domain.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "Microsoft-Windows-Security-Auditing"}},
        {"term": {"event_identifier": 4720}},
        {"term": {"timestamp_desc": "Creation Time"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 200,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 8. Account Creation / Enabling / Deletion (4720, 4722, 4726)

**MITRE:** T1136 (creation), T1098 (account manipulation).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "Microsoft-Windows-Security-Auditing"}},
        {"terms": {"event_identifier": [4720, 4722, 4726]}}
      ],
      "filter": [
        {"prefix": {"timestamp_desc": "Creat"}},
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 200,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 35. Service Install (7045) — General

**MITRE:** T1543.003 — Create or Modify System Process: Windows Service.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Service Control Manager"}},
        {"term": {"event_identifier": 7045}},
        {"prefix": {"timestamp_desc": "Creat"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 200,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 36. Suspicious Service Install (7045 + LOLBin paths)

**MITRE:** T1543.003 + T1569.002 — Service Execution; commonly indicates PsExec/lateral movement.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Service Control Manager"}},
        {"term": {"event_identifier": 7045}},
        {"prefix": {"timestamp_desc": "Creat"}},
        {"bool": {"should": [
          {"match_phrase": {"message": "ADMIN$"}},
          {"match_phrase": {"message": "COMSPEC"}},
          {"match_phrase": {"message": "\\pipe\\"}},
          {"match_phrase": {"message": "powershell"}},
          {"match_phrase": {"message": "cmd.exe"}},
          {"match_phrase": {"message": "PSEXESVC"}},
          {"match_phrase": {"message": "ProcessHacker"}},
          {"match_phrase": {"message": "rundll32"}},
          {"match_phrase": {"message": "ssh"}}
        ], "minimum_should_match": 1}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ],
      "must_not": [
        {"match_phrase": {"message": "MpKs"}},
        {"match_phrase": {"message": "CrowdStrike"}},
        {"match_phrase": {"message": "Sentinel"}},
        {"match_phrase": {"message": "Carbon Black"}},
        {"match_phrase": {"message": "CB Defense"}},
        {"match_phrase": {"message": "Trend Micro"}}
      ]
    }
  },
  "size": 200,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 37. Registry-based Service Install (`windows:registry:service`)

**MITRE:** T1543.003.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:registry:service"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 500,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 44. Scheduled Task Cache (`task_scheduler:task_cache:entry`)

**MITRE:** T1053.005 — Scheduled Task.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "task_scheduler:task_cache:entry"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 500,
  "sort": [{"datetime_string": "asc"}]
}
```

By specific task name (substitute `{task_name}`):

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "task_scheduler:task_cache:entry"}},
        {"match_phrase": {"message": "{task_name}"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 200,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 45. TaskScheduler Operational Events (broad list)

**MITRE:** T1053.005 — Scheduled Task.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Microsoft-Windows-TaskScheduler"}},
        {"term": {"timestamp_desc": "Creation Time"}},
        {"terms": {"event_identifier": [
          100, 101, 102, 103, 106, 107, 108, 110, 111, 118, 119,
          129, 135, 140, 141, 142, 200, 201, 203,
          301, 310, 311, 314, 317, 318, 319, 322, 325, 329, 332,
          400, 411, 700
        ]}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 1000,
  "sort": [{"datetime_string": "asc"}]
}
```

Focused on registration (106) / process creation (129) / deletion (141):

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Microsoft-Windows-TaskScheduler"}},
        {"terms": {"event_identifier": [106, 129, 141]}},
        {"term": {"timestamp_desc": "Creation Time"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 500,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 46. Scheduled Task Author from Registry

**MITRE:** T1053.005 — Scheduled Task (forensic enrichment).

```json
{
  "query": {
    "bool": {
      "must": [
        {"wildcard": {"key_path.keyword": "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\*"}},
        {"match_phrase": {"message": "Author"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 500,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 47. TaskScheduler Event 200 (Action Started)

**MITRE:** T1053.005.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Microsoft-Windows-TaskScheduler"}},
        {"term": {"event_identifier": 200}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 500,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 48. TaskScheduler 200 — PowerShell Action

**MITRE:** T1053.005 + T1059.001.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Microsoft-Windows-TaskScheduler"}},
        {"term": {"event_identifier": 200}},
        {"match_phrase": {"message": "powershell"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 500,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 51. Run / RunOnce Persistence (Shell-Core Event 9707)

**MITRE:** T1547.001 — Boot or Logon Autostart Execution: Run Keys.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "Microsoft-Windows-Shell-Core"}},
        {"term": {"event_identifier": 9707}},
        {"term": {"timestamp_desc": "Creation Time"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 500,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 52. Suspicious Autorun (tvnserver / telnet from Run keys)

**MITRE:** T1547.001 + T1219.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "Microsoft-Windows-Shell-Core"}},
        {"term": {"event_identifier": 9707}},
        {"term": {"timestamp_desc": "Creation Time"}},
        {"bool": {"should": [
          {"match_phrase": {"message": "tvnserver.exe"}},
          {"match_phrase": {"message": "telnet.exe"}}
        ], "minimum_should_match": 1}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 100,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 53. Run Key Registry Artefacts (`windows:registry:run`)

**MITRE:** T1547.001 — Run Keys / Startup Folder.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:registry:run"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 500,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---
