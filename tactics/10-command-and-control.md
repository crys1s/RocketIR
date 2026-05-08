# TA0011 — Command and Control

Adversary command channel, RMM tooling, beaconing.

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 49 | Atera RMM Agent Registry |
| 50 | SRUM RAT / Beaconing Detection |
| 72 | Splashtop — File Uploaded to Victim (Event 1101) |
| 74 | Splashtop — Session Connect / Disconnect (1000, 1001) |
| 80 | SRUM Network Usage (per-application bytes) |
| 84 | MeshAgent Server URL (RMM persistence) |
| 87 | SRUM Application Usage |

**Adjacent / cross-tactic detections** (defined in another tactic file but useful here):

- `#52` — see Persistence — tvnserver/telnet autorun is also C2 channel
- `#77` — see Lateral Movement — TightVNC is both

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 49. Atera RMM Agent Registry

**MITRE:** T1219 — Remote Access Tools.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:registry:key_value"}},
        {"term": {"key_path.keyword": "HKEY_LOCAL_MACHINE\\Software\\ATERA Networks\\AlphaAgent"}}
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

## 50. SRUM RAT / Beaconing Detection

**MITRE:** T1071 — Application Layer Protocol; T1219 — Remote Access Tools.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:srum:network_usage"}},
        {"wildcard": {"application": "*.exe"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 0,
  "aggs": {
    "per_day": {
      "date_histogram": {"field": "datetime_timestamp", "fixed_interval": "1d"},
      "aggs": {
        "by_app": {
          "terms": {"field": "application.keyword", "size": 100, "min_doc_count": 21},
          "aggs": {
            "user": {"terms": {"field": "user_identifier.keyword", "size": 5}},
            "host": {"terms": {"field": "hostname.keyword", "size": 5}}
          }
        }
      }
    }
  }
}
```

---

---

## 72. Splashtop — File Uploaded to Victim (Event 1101)

**MITRE:** T1105 — Ingress Tool Transfer; T1219 — Remote Access Tools.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "Splashtop Streamer"}},
        {"term": {"timestamp_desc": "Creation Time"}},
        {"term": {"event_identifier": 1101}}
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

## 74. Splashtop — Session Connect / Disconnect (1000, 1001)

**MITRE:** T1219 — Remote Access Tools.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "Splashtop Streamer"}},
        {"term": {"timestamp_desc": "Creation Time"}},
        {"terms": {"event_identifier": [1000, 1001]}}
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

## 80. SRUM Network Usage (per-application bytes)

**MITRE:** T1071 — Application Layer Protocol; aggregation aids exfil-volume detection.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:srum:network_usage"}},
        {"bool": {"should": [
          {"wildcard": {"application": "*.exe"}},
          {"term": {"application": "System\\SMB"}}
        ], "minimum_should_match": 1}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 0,
  "aggs": {
    "by_application": {
      "terms": {"field": "application.keyword", "size": 100},
      "aggs": {
        "bytes_sent": {"sum": {"field": "bytes_sent"}},
        "bytes_received": {"sum": {"field": "bytes_received"}},
        "by_user": {"terms": {"field": "user_identifier.keyword", "size": 10}}
      }
    }
  }
}
```

---

---

## 84. MeshAgent Server URL (RMM persistence)

**MITRE:** T1219 — Remote Access Tools.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:registry:key_value"}},
        {"bool": {"should": [
          {"term": {"key_path.keyword": "HKEY_CURRENT_USER\\Software\\Classes\\Software\\Open Source\\Mesh Agent"}},
          {"term": {"key_path.keyword": "HKEY_LOCAL_MACHINE\\Software\\Open Source\\Mesh Agent"}}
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

## 87. SRUM Application Usage

**MITRE:** T1071 (telemetry surface) / T1204.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:srum:application_usage"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 0,
  "aggs": {
    "by_app": {
      "terms": {"field": "application.keyword", "size": 100},
      "aggs": {
        "fg_bytes_read": {"sum": {"field": "foreground_bytes_read"}},
        "fg_bytes_written": {"sum": {"field": "foreground_bytes_written"}},
        "bg_bytes_read": {"sum": {"field": "background_bytes_read"}},
        "bg_bytes_written": {"sum": {"field": "background_bytes_written"}},
        "users": {"terms": {"field": "user_identifier.keyword", "size": 10}}
      }
    }
  }
}
```

---

---
