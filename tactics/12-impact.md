# TA0040 — Impact

Destructive actions: ransomware, data destruction, log/file wiping for impact.

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 33 | SDelete Usage (4656 with `%%1537` — DELETE access) |
| 89 | Akira Ransomware Readme |

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 33. SDelete Usage (4656 with `%%1537` — DELETE access)

**MITRE:** T1485 — Data Destruction; T1070.004 — File Deletion.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"event_identifier": 4656}},
        {"match_phrase": {"message": "%%1537"}}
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

## 89. Akira Ransomware Readme

**MITRE:** T1486 — Data Encrypted for Impact.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "fs:stat:ntfs"}},
        {"term": {"timestamp_desc": "Creation Time"}},
        {"match_phrase": {"message": "akira_readme.txt"}}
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
