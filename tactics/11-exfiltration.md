# TA0010 — Exfiltration

Data leaving the environment.

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 60 | WinSCP TA IP Hunt (Registry) |
| 73 | Splashtop — File Downloaded From Victim (Event 1100) |
| 90 | rclone Exfiltration |

**Adjacent / cross-tactic detections** (defined in another tactic file but useful here):

- `#85` — see Discovery — 4663 evidences which files were transferred
- `#80` — see C2 — SRUM byte volumes flag exfil-scale traffic

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 60. WinSCP TA IP Hunt (Registry)

**MITRE:** T1048 — Exfiltration over Alternative Protocol (SFTP/SCP); T1219 (transfer client).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:registry:key_value"}},
        {"wildcard": {"key_path.keyword": "*SOFTWARE\\Martin Prikryl\\WinSCP 2\\*"}},
        {"bool": {"should": [
          {"match_phrase": {"message": "SshHostKeys"}},
          {"match_phrase": {"message": "LastFingerprints"}},
          {"match_phrase": {"message": "CDCache"}}
        ], "minimum_should_match": 1}}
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

## 73. Splashtop — File Downloaded From Victim (Event 1100)

**MITRE:** T1041 — Exfiltration over C2 Channel; T1219.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "Splashtop Streamer"}},
        {"term": {"timestamp_desc": "Creation Time"}},
        {"term": {"event_identifier": 1100}}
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

## 90. rclone Exfiltration

**MITRE:** T1567 — Exfiltration Over Web Service (rclone-to-cloud).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:srum:network_usage"}},
        {"term": {"timestamp_desc": "Recorded Time"}},
        {"wildcard": {"application": "*rclone.exe"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 0,
  "aggs": {
    "per_week": {
      "date_histogram": {"field": "datetime_timestamp", "fixed_interval": "1w"},
      "aggs": {
        "bytes_sent": {"sum": {"field": "bytes_sent"}},
        "bytes_received": {"sum": {"field": "bytes_received"}}
      }
    }
  }
}
```

---

---
