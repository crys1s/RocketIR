# — — Foundational / Cross-Cutting

Broad timeline hunts and forensic enumerations useful at any phase. Read this first when scoping a new case.

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 1 | General Timeline Hunt (creation events except evtx with no creation time) |
| 2 | MFT Creation Timeline |
| 59 | TypedURLs (IE / Edge) |
| 63 | IE / Edge Webcache (Containers) |
| 64 | Chrome History (page_visited) |
| 66 | Firefox History |

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 1. General Timeline Hunt (creation events except evtx with no creation time)

**Splunk:**
```spl
NOT ((windows:evtx:record AND NOT "Creation Time") OR (fs:stat:ntfs AND NOT "Creation Time"))
| table _time timestamp_desc hostname data_type event_identifier message
```

**MITRE:** N/A — foundational hunt.

```json
{
  "query": {
    "bool": {
      "must_not": [
        {"bool": {"must": [
          {"term": {"data_type": "windows:evtx:record"}},
          {"bool": {"must_not": [{"term": {"timestamp_desc": "Creation Time"}}]}}
        ]}},
        {"bool": {"must": [
          {"term": {"data_type": "fs:stat:ntfs"}},
          {"bool": {"must_not": [{"term": {"timestamp_desc": "Creation Time"}}]}}
        ]}}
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

## 2. MFT Creation Timeline

**Splunk:** `parser IN (mft, filestat)` with `path_hints{0}`.

**MITRE:** N/A — foundational.

```json
{
  "query": {
    "bool": {
      "filter": [
        {"terms": {"parser": ["mft", "filestat"]}},
        {"term": {"timestamp_desc": "Creation Time"}},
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

## 59. TypedURLs (IE / Edge)

**MITRE:** T1185 — Browser Session Hijacking (forensic surface); T1204.001 — Malicious Link.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:registry:typedurls"}},
        {"match_phrase": {"message": "Entries"}}
      ],
      "must_not": [
        {"match_phrase": {"message": "go.microsoft.com/fwlink/p/?LinkId"}}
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

## 63. IE / Edge Webcache (Containers)

**MITRE:** T1185 — Browser Session Hijacking surface.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "msie:webcache:container"}}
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

## 64. Chrome History (page_visited)

**MITRE:** T1185.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "chrome:history:page_visited"}}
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

## 66. Firefox History

**MITRE:** T1185.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "firefox:places:page_visited"}}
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
