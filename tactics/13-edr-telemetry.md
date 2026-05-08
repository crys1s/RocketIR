# — — EDR / AV Detection Telemetry

Pre-existing EDR / AV alert telemetry from Defender, SentinelOne, Sophos, Cylance, Trellix. Not a MITRE tactic — these are detection signals from defensive products that fired *during* the incident. Pull these first in triage to anchor the timeline and identify what the security stack already noticed.

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 9 | Windows Defender — Malware/PUP Detected (1116, 1117) |
| 11 | Defender Detection History (av:defender:detection_history) |
| 12 | Defender Sample Submitted (Event 2050) |
| 13 | Defender Event 1011 Detail |
| 14 | SentinelOne Detections (Events 31, 32, 68) |
| 15 | SentinelOne Process Telemetry (Events 6, 12, 13, 14, 27, 91) |
| 16 | Sophos Detections (Events 16, 42) |
| 76 | Cylance Service Events |
| 79 | Trellix Endpoint Security (alert telemetry, dropping noisy IDs) |

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 9. Windows Defender — Malware/PUP Detected (1116, 1117)

**MITRE:** T1204 — User Execution (malicious payload landed); companion to T1562.001.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "Microsoft-Windows-Windows Defender"}},
        {"terms": {"event_identifier": [1116, 1117]}},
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

## 11. Defender Detection History (av:defender:detection_history)

**MITRE:** T1204 / T1562.001.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "av:defender:detection_history"}}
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

## 12. Defender Sample Submitted (Event 2050)

**MITRE:** T1562.001 (companion telemetry).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Microsoft-Windows-Windows Defender"}},
        {"term": {"event_identifier": 2050}},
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

## 13. Defender Event 1011 Detail

**MITRE:** T1562.001 / T1204.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"event_identifier": 1011}},
        {"wildcard": {"source_name.keyword": "*Defender*"}}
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

## 14. SentinelOne Detections (Events 31, 32, 68)

**MITRE:** T1204 / T1059.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "SentinelOne"}},
        {"terms": {"event_identifier": [31, 32, 68]}},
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

## 15. SentinelOne Process Telemetry (Events 6, 12, 13, 14, 27, 91)

**MITRE:** T1059 — Command and Scripting Interpreter (telemetry surface).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "SentinelOne"}},
        {"terms": {"event_identifier": [6, 12, 13, 14, 27, 91]}},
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

## 16. Sophos Detections (Events 16, 42)

**MITRE:** T1204 — User Execution (Sophos detection telemetry).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"terms": {"event_identifier": [16, 42]}},
        {"wildcard": {"source_name.keyword": "*Sophos*"}}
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

## 76. Cylance Service Events

**MITRE:** T1204 — User Execution (EDR detection telemetry).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "CylanceSvc"}}
      ],
      "must_not": [
        {"match_phrase": {"message": "wermgr.exe"}}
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

## 79. Trellix Endpoint Security (alert telemetry, dropping noisy IDs)

**MITRE:** T1204.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Trellix Endpoint Security"}},
        {"term": {"timestamp_desc": "Creation Time"}}
      ],
      "must_not": [
        {"terms": {"event_identifier": [1118, 1119, 1120, 1121]}}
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
