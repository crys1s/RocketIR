# TA0004 — Privilege Escalation

Adversary attempts to gain higher-level privileges.

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 94 | Zerologon (4742 + 4624 anonymous logon) |

**Adjacent / cross-tactic detections** (defined in another tactic file but useful here):

- `#31` — see Execution — process creation chain often reveals escalation
- `#8` — see Persistence — privilege group additions

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 94. Zerologon (4742 + 4624 anonymous logon)

**MITRE:** T1068 — Exploitation for Privilege Escalation; T1210 — Exploitation of Remote Services (CVE-2020-1472).

```json
{
  "query": {
    "bool": {
      "must": [
        {"terms": {"event_identifier": [4742, 4624]}},
        {"bool": {"should": [
          {"match_phrase": {"message": "ANONYMOUS LOGON"}},
          {"match_phrase": {"message": "S-1-0"}},
          {"match_phrase": {"message": "anonymous"}}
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
