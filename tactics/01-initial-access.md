# TA0001 — Initial Access

How the adversary got in: phishing, malicious attachments, drive-by downloads, links followed by users.

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 18 | LNK Files with Command-Line Arguments |
| 65 | Chrome File Downloads |
| 67 | Phish Hunting — Local File Opened a URL |
| 81 | Webcache `@file:///` References |

**Adjacent / cross-tactic detections** (defined in another tactic file but useful here):

- `#59` — browsing forensic — corroborates phishing/visit patterns
- `#63` — browsing forensic — corroborates phishing/visit patterns
- `#64` — browsing forensic — corroborates phishing/visit patterns
- `#66` — browsing forensic — corroborates phishing/visit patterns

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 18. LNK Files with Command-Line Arguments

**MITRE:** T1204.002 — User Execution: Malicious File; T1547.009 — Shortcut Modification.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:lnk:link"}}
      ],
      "must_not": [
        {"match_phrase": {"message": "Not a time"}},
        {"term": {"command_line_arguments.keyword": ""}}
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

## 65. Chrome File Downloads

**MITRE:** T1105 — Ingress Tool Transfer; T1204 — User Execution.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "chrome:history:file_downloaded"}},
        {"term": {"timestamp_desc": "End Time"}}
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

## 67. Phish Hunting — Local File Opened a URL

**MITRE:** T1566.001 — Spearphishing Attachment; T1204.002 — Malicious File.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "chrome:history:page_visited"}},
        {"match_phrase": {"message": "clicked"}},
        {"match_phrase": {"message": "Visit from: file"}}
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

## 81. Webcache `@file:///` References

**MITRE:** T1204.002 — User Execution: Malicious File (local file launched via browser).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "msie:webcache:container"}},
        {"match_phrase": {"url": "@file"}},
        {"match_phrase": {"message": "visited"}}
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
