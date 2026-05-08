# TA0005 — Defense Evasion

Attempts to disable, evade, or hide from defenses: log clearing, AV/firewall tampering, registry modifications, file deletion.

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 10 | Defender Disabled (5001, 5010, 5012) |
| 24 | Windows Firewall Rule Changes (2004, 2005, 2006, 2008) |
| 42 | Event Log Cleared — Eventlog Provider 104 |
| 43 | Security Log Cleared — Event 1102 |
| 68 | WMI Client Failure (Event 5858) — AV Enumeration |
| 78 | WDigest `UseLogonCredential = 1` (Mimikatz Prep) |

**Adjacent / cross-tactic detections** (defined in another tactic file but useful here):

- `#32` — see Execution — Sysinternals tools used as signed-binary proxy (T1218)
- `#33` — see Impact — SDelete is destructive but also evidence-erasing (T1070.004)

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 10. Defender Disabled (5001, 5010, 5012)

**MITRE:** T1562.001 — Impair Defenses: Disable or Modify Tools.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "Microsoft-Windows-Windows Defender"}},
        {"terms": {"event_identifier": [5001, 5010, 5012]}},
        {"term": {"timestamp_desc": "Creation Time"}}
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

## 24. Windows Firewall Rule Changes (2004, 2005, 2006, 2008)

**MITRE:** T1562.004 — Impair Defenses: Disable or Modify System Firewall.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"timestamp_desc": "Creation Time"}},
        {"term": {"source_name.keyword": "Microsoft-Windows-Windows Firewall With Advanced Security"}},
        {"terms": {"event_identifier": [2004, 2005, 2006, 2008]}}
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

## 42. Event Log Cleared — Eventlog Provider 104

**MITRE:** T1070.001 — Indicator Removal: Clear Windows Event Logs.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "Microsoft-Windows-Eventlog"}},
        {"term": {"event_identifier": 104}},
        {"term": {"timestamp_desc": "Creation Time"}}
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

## 43. Security Log Cleared — Event 1102

**MITRE:** T1070.001 — Clear Windows Event Logs.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "Microsoft-Windows-Eventlog"}},
        {"term": {"event_identifier": 1102}},
        {"term": {"timestamp_desc": "Creation Time"}}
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

Combined 104 + 1102 (the analyst's "All - busted" multisearch):

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "Microsoft-Windows-Eventlog"}},
        {"terms": {"event_identifier": [104, 1102]}},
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

## 68. WMI Client Failure (Event 5858) — AV Enumeration

**MITRE:** T1518.001 — Software Discovery: Security Software Discovery.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Microsoft-Windows-WMI-Activity"}},
        {"term": {"event_identifier": 5858}}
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

Refined to AV-enumeration (`SecurityCenter2`):

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Microsoft-Windows-WMI-Activity"}},
        {"term": {"event_identifier": 5858}},
        {"match_phrase": {"message": "SecurityCenter2"}}
      ],
      "must_not": [
        {"match_phrase": {"message": " AND "}}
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

## 78. WDigest `UseLogonCredential = 1` (Mimikatz Prep)

**MITRE:** T1112 — Modify Registry; T1003.001 — LSASS Memory (preparation).

```json
{
  "query": {
    "bool": {
      "must": [
        {"wildcard": {"data_type": "*windows:registry:key_value*"}},
        {"wildcard": {"key_path.keyword": "HKEY_LOCAL_MACHINE\\SYSTEM\\*ControlSet*\\Control\\SecurityProviders\\WDigest"}},
        {"match_phrase": {"values": "UseLogonCredential"}}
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
