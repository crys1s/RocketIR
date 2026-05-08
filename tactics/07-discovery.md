# TA0007 — Discovery

Adversary reconnaissance: network scanning, file/share enumeration, account discovery, security software discovery.

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 6 | Advanced IP Scanner Usage (Event 10028) |
| 38 | UAL — File Server Access Enumeration |
| 40 | UAL — High-Volume (Network Scanning) |
| 69 | WordWheelQuery (Explorer Search MRU) |
| 71 | MFT Extension Census (file-type discovery aid) |
| 85 | Object Access Auditing (Event 4663) |
| 88 | MFT Lookup by Filename (substitute `{file_substring}`) |

**Adjacent / cross-tactic detections** (defined in another tactic file but useful here):

- `#68` — see Defense Evasion — WMI 5858 SecurityCenter2 enumeration (also Software Discovery T1518.001)
- `#83` — see Lateral Movement — share mapping is also recon

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 6. Advanced IP Scanner Usage (Event 10028)

**MITRE:** T1046 — Network Service Discovery.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"event_identifier": 10028}},
        {"term": {"timestamp_desc": "Creation Time"}},
        {"match_phrase": {"message": "advanced"}}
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

## 38. UAL — File Server Access Enumeration

**MITRE:** T1135 — Network Share Discovery; T1083 — File and Directory Discovery.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:user_access_logging:clients"}},
        {"bool": {"should": [
          {"term": {"role_identifier": "{10a9226f-50ee-49d8-a393-9a501d47ce04}"}},
          {"term": {"role_name": "File Server"}}
        ], "minimum_should_match": 1}},
        {"wildcard": {"pathspec.location": "*Current*"}}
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

## 40. UAL — High-Volume (Network Scanning)

**MITRE:** T1046 — Network Service Discovery (file-server enumeration).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:user_access_logging:clients"}},
        {"bool": {"should": [
          {"term": {"role_identifier": "{10a9226f-50ee-49d8-a393-9a501d47ce04}"}},
          {"term": {"role_name": "File Server"}}
        ], "minimum_should_match": 1}}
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
        "by_src_ip": {
          "terms": {"field": "source_ip_address.keyword", "size": 20, "min_doc_count": 11},
          "aggs": {
            "users": {"terms": {"field": "authenticated_username.keyword", "size": 10}},
            "systems": {"terms": {"field": "hostname.keyword", "size": 10}}
          }
        }
      }
    }
  }
}
```

---

---

## 69. WordWheelQuery (Explorer Search MRU)

**MITRE:** T1083 — File and Directory Discovery.

```json
{
  "query": {
    "bool": {
      "must": [
        {"match_phrase": {"message": "WordWheelQuery"}}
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

## 71. MFT Extension Census (file-type discovery aid)

**MITRE:** T1083 — File and Directory Discovery (forensic, not adversarial).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"parser": "mft"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 0,
  "aggs": {
    "by_extension": {
      "terms": {
        "script": {
          "source": "def p = doc['filename'].size() == 0 ? '' : doc['filename'].value; def i = p.lastIndexOf('.'); return i < 0 ? '' : p.substring(i).toLowerCase();",
          "lang": "painless"
        },
        "size": 200
      }
    }
  }
}
```

---

---

## 85. Object Access Auditing (Event 4663)

**MITRE:** T1083 — File and Directory Discovery; T1041 (when followed by exfil).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "Microsoft-Windows-Security-Auditing"}},
        {"term": {"event_identifier": 4663}}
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

## 88. MFT Lookup by Filename (substitute `{file_substring}`)

**MITRE:** T1083.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "fs:stat:ntfs"}},
        {"match_phrase": {"message": "{file_substring}"}}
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
