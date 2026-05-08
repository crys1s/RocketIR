# TA0002 — Execution

What the adversary ran: process creation, scripting interpreters, LOLBins, forensic execution evidence (Amcache, UserAssist, ShimCache, Prefetch).

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 17 | PowerShell Host Application (Events 400, 600, 4100) |
| 19 | PowerShell ScriptBlock Logging (Event 4104) |
| 20 | PowerShell ScriptBlock — Multi-Host Aggregation (4104) |
| 21 | Amcache Execution Evidence |
| 22 | UserAssist Execution Evidence |
| 23 | ShimCache (AppCompatCache) Execution Evidence |
| 31 | Process Creation (4688) |
| 32 | Sysinternals EULA Accepted |
| 34 | PowerShell `Start-Process` (Sysinternals tool launch) |
| 86 | Prefetch Execution |
| 91 | Custom String Match (e.g. `kill.bat`) |

**Adjacent / cross-tactic detections** (defined in another tactic file but useful here):

- `#18` — see Initial Access — LNK execution
- `#65` — see Initial Access — downloaded file execution
- `#81` — see Initial Access — local file launched via browser
- `#48` — see Persistence — scheduled task running PowerShell

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 17. PowerShell Host Application (Events 400, 600, 4100)

**MITRE:** T1059.001 — PowerShell.

```json
{
  "query": {
    "bool": {
      "must": [
        {"bool": {"should": [
          {"term": {"source_name.keyword": "PowerShell"}},
          {"term": {"source_name.keyword": "Microsoft-Windows-PowerShell"}}
        ], "minimum_should_match": 1}},
        {"terms": {"event_identifier": [400, 600, 4100]}},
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

## 19. PowerShell ScriptBlock Logging (Event 4104)

**MITRE:** T1059.001 — PowerShell (script-block).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"event_identifier": 4104}},
        {"term": {"source_name.keyword": "Microsoft-Windows-PowerShell"}}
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

## 20. PowerShell ScriptBlock — Multi-Host Aggregation (4104)

**MITRE:** T1059.001 — PowerShell.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"event_identifier": 4104}},
        {"term": {"source_name.keyword": "Microsoft-Windows-PowerShell"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 0,
  "aggs": {
    "by_message": {
      "terms": {"field": "message.keyword", "size": 100},
      "aggs": {
        "hostnames": {"terms": {"field": "hostname.keyword", "size": 50}},
        "latest": {"max": {"field": "datetime_string"}}
      }
    }
  }
}
```

---

---

## 21. Amcache Execution Evidence

**MITRE:** T1204 — User Execution (forensic evidence of program execution).

```json
{
  "query": {
    "bool": {
      "must": [
        {"wildcard": {"path": "*amcache.hve"}}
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

Alternative (when plaso emits a dedicated amcache parser):

```json
{
  "query": {
    "bool": {
      "must": [
        {"bool": {"should": [
          {"term": {"parser": "amcache"}},
          {"term": {"data_type": "windows:registry:amcache"}},
          {"term": {"data_type": "windows:registry:amcache:programs"}}
        ], "minimum_should_match": 1}}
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

## 22. UserAssist Execution Evidence

**MITRE:** T1204 — User Execution.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:registry:userassist"}}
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

## 23. ShimCache (AppCompatCache) Execution Evidence

**MITRE:** T1204 — User Execution / persistence forensic evidence.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:registry:appcompatcache"}},
        {"wildcard": {"path": "*\\*"}}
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

## 31. Process Creation (4688)

**MITRE:** T1059 — Command and Scripting Interpreter (broad telemetry); T1106 — Native API.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"event_identifier": 4688}},
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"timestamp_desc": "Creation Time"}}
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

---

---

## 32. Sysinternals EULA Accepted

Indicates first-time use of a Sysinternals tool (PsExec, ProcDump, etc.) on a host.

**MITRE:** T1218 — System Binary Proxy Execution; T1059 (forensic anchor).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:registry:key_value"}},
        {"wildcard": {"key_path.keyword": "*Software\\Sysinternals\\*"}},
        {"term": {"timestamp_desc": "Content Modification Time"}},
        {"match_phrase": {"message": "EulaAccepted"}}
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

## 34. PowerShell `Start-Process` (Sysinternals tool launch)

**MITRE:** T1059.001 — PowerShell; T1218 — System Binary Proxy Execution.

```json
{
  "query": {
    "bool": {
      "must": [
        {"bool": {"should": [
          {"term": {"source_name.keyword": "PowerShell"}},
          {"term": {"source_name.keyword": "Microsoft-Windows-PowerShell"}}
        ], "minimum_should_match": 1}},
        {"terms": {"event_identifier": [400, 600, 4100]}},
        {"match_phrase": {"message": "Start-Process"}}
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

## 86. Prefetch Execution

**MITRE:** T1204 — User Execution (forensic execution evidence).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:prefetch:execution"}}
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

## 91. Custom String Match (e.g. `kill.bat`)

**MITRE:** T1059.003 — Windows Command Shell (commonly batch-script attack tooling).

```json
{
  "query": {
    "bool": {
      "must": [
        {"match_phrase": {"message": "{search_string}"}}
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
