# TA0006 — Credential Access

Credential theft: LSASS dumping, Kerberoasting, brute force, password reset abuse, WDigest enabling.

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 25 | Kerberoasting (4769 with RC4 Encryption) |
| 26 | AS-REP Roasting (4768 — Pre-Auth Disabled) |
| 27 | Credential Validation Failures (4776) |
| 29 | Failed Logons (4625) — Brute Force Aggregation |
| 70 | LSASS Memory Dump File (`lsass.dmp`) |

**Adjacent / cross-tactic detections** (defined in another tactic file but useful here):

- `#78` — see Defense Evasion — WDigest UseLogonCredential=1 enables plaintext credential capture (T1003.001 prep)

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 25. Kerberoasting (4769 with RC4 Encryption)

**MITRE:** T1558.003 — Kerberoasting.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Microsoft-Windows-Security-Auditing"}},
        {"term": {"event_identifier": 4769}},
        {"term": {"timestamp_desc": "Creation Time"}},
        {"match_phrase": {"message": "Kerberos"}},
        {"bool": {"should": [
          {"match_phrase": {"message": "0x17"}},
          {"match_phrase": {"message": "rc4"}}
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

## 26. AS-REP Roasting (4768 — Pre-Auth Disabled)

**MITRE:** T1558.004 — AS-REP Roasting.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"event_identifier": 4768}},
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Microsoft-Windows-Security-Auditing"}},
        {"term": {"timestamp_desc": "Creation Time"}},
        {"bool": {"should": [
          {"match_phrase": {"message": "Pre-Authentication Type:\t0"}},
          {"match_phrase": {"message": "preauth"}}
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

## 27. Credential Validation Failures (4776)

**MITRE:** T1110 — Brute Force; T1078 — Valid Accounts (failed validation often precedes valid use).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"event_identifier": 4776}},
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

## 29. Failed Logons (4625) — Brute Force Aggregation

**MITRE:** T1110 — Brute Force.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Microsoft-Windows-Security-Auditing"}},
        {"term": {"event_identifier": 4625}},
        {"term": {"timestamp_desc": "Creation Time"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ],
      "must_not": [
        {"match_phrase": {"message": "Source Network Address:\t127.0.0.1"}},
        {"match_phrase": {"message": "Source Network Address:\tLOCAL"}},
        {"match_phrase": {"message": "Source Network Address:\t-"}}
      ]
    }
  },
  "size": 0,
  "aggs": {
    "by_user": {
      "terms": {"field": "username.keyword", "size": 50, "min_doc_count": 5},
      "aggs": {
        "earliest": {"min": {"field": "datetime_string"}},
        "latest": {"max": {"field": "datetime_string"}},
        "hosts": {"terms": {"field": "hostname.keyword", "size": 20}}
      }
    }
  }
}
```

Per-target focused (single user — substitute `{target_user}`):

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"event_identifier": 4625}},
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Microsoft-Windows-Security-Auditing"}},
        {"match_phrase": {"message": "Account Name:\t\t{target_user}"}}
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

## 70. LSASS Memory Dump File (`lsass.dmp`)

**MITRE:** T1003.001 — LSASS Memory.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "fs:stat:ntfs"}},
        {"term": {"timestamp_desc": "Creation Time"}},
        {"match_phrase": {"message": "lsass.dmp"}}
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
