# TA0009 — Collection

Data being staged or aggregated: archives, mailbox collection, file access patterns indicative of staging.

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 3 | Archive File Creation — Multi-Extension and Single |
| 4 | PowerShell `Compress-Archive` |
| 5 | Archive Tool Registry Artefacts (7-Zip / WinRAR / WinZip / PS Compress-Archive — multisearch) |
| 61 | WinRAR History |
| 62 | 7-Zip History |
| 75 | Email Crawler Logs (mailbox enumeration / collection) |
| 93 | Master File-Access Hunt (Ronan's master query) |

**Adjacent / cross-tactic detections** (defined in another tactic file but useful here):

- `#85` — see Discovery — 4663 reveals file access for collection

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 3. Archive File Creation — Multi-Extension and Single

Hunts for `.7z`, `.rar`, `.zip`, `.partN` files written to disk via MFT/filestat.

**MITRE:** T1560.001 — Archive Collected Data via Utility (staging for exfil).

```json
{
  "query": {
    "bool": {
      "filter": [
        {"terms": {"parser": ["mft", "filestat"]}},
        {"term": {"timestamp_desc": "Creation Time"}},
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ],
      "must": [
        {"query_string": {
          "query": "filename:(*.7z OR *.rar OR *.zip OR *.part1 OR *.part01) OR path:(*.7z OR *.rar OR *.zip)",
          "default_operator": "OR"
        }}
      ],
      "must_not": [
        {"wildcard": {"filename": "\\Program Files*"}},
        {"wildcard": {"filename": "\\ProgramData\\*"}},
        {"match_phrase": {"message": "PROPS"}},
        {"match_phrase": {"message": "zip.info"}}
      ]
    }
  },
  "size": 500,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 4. PowerShell `Compress-Archive`

**MITRE:** T1560.001 — Archive via Utility (PowerShell cmdlet).

```json
{
  "query": {
    "bool": {
      "must": [
        {"bool": {"should": [
          {"term": {"source_name.keyword": "PowerShell"}},
          {"term": {"source_name.keyword": "Microsoft-Windows-PowerShell"}}
        ], "minimum_should_match": 1}},
        {"match_phrase": {"message": "Compress-Archive"}}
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

## 5. Archive Tool Registry Artefacts (7-Zip / WinRAR / WinZip / PS Compress-Archive — multisearch)

**MITRE:** T1560.001 — Archive Collected Data.

```json
{
  "query": {
    "bool": {
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ],
      "should": [
        {"bool": {"must": [
          {"bool": {"should": [
            {"term": {"source_name.keyword": "PowerShell"}},
            {"term": {"source_name.keyword": "Microsoft-Windows-PowerShell"}}
          ], "minimum_should_match": 1}},
          {"match_phrase": {"message": "Compress-Archive"}}
        ]}},
        {"bool": {"must": [
          {"term": {"data_type": "windows:registry:key_value"}},
          {"wildcard": {"key_path.keyword": "*SOFTWARE\\7-Zip\\Compression*"}},
          {"bool": {"should": [
            {"match_phrase": {"values": "CopyHistory"}},
            {"match_phrase": {"values": "FolderHistory"}},
            {"match_phrase": {"values": "PathHistory"}},
            {"match_phrase": {"values": "ArcHistory"}}
          ], "minimum_should_match": 1}}
        ]}},
        {"bool": {"must": [
          {"term": {"data_type": "winrar:history"}},
          {"term": {"key_path.keyword": "HKEY_CURRENT_USER\\SOFTWARE\\WinRAR\\ArcHistory"}}
        ]}},
        {"bool": {"must": [
          {"term": {"data_type": "winrar:history"}},
          {"term": {"key_path.keyword": "HKEY_CURRENT_USER\\SOFTWARE\\WinRAR\\ArcName"}}
        ]}},
        {"term": {"key_path.keyword": "HKEY_CURRENT_USER\\Software\\Nico Mak Computing\\WinZip\\mru\\archives"}}
      ],
      "minimum_should_match": 1
    }
  },
  "size": 300,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 61. WinRAR History

**MITRE:** T1560.001 — Archive via Utility (WinRAR).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "winrar:history"}}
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

## 62. 7-Zip History

**MITRE:** T1560.001.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:registry:key_value"}},
        {"wildcard": {"key_path.keyword": "*SOFTWARE\\7-Zip\\*"}},
        {"bool": {"should": [
          {"match_phrase": {"values": "CopyHistory"}},
          {"match_phrase": {"values": "FolderHistory"}},
          {"match_phrase": {"values": "PathHistory"}},
          {"match_phrase": {"values": "ArcHistory"}}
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

## 75. Email Crawler Logs (mailbox enumeration / collection)

**MITRE:** T1114 — Email Collection.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "EmailCrawler"}},
        {"term": {"timestamp_desc": "Creation Time"}},
        {"match_phrase": {"message": "Total"}}
      ],
      "must_not": [
        {"match_phrase": {"message": "Appliance"}},
        {"match_phrase": {"message": "ERROR"}}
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

## 93. Master File-Access Hunt (Ronan's master query)

Returns user-attributable file-access events from the union of registry MRU artefacts, shell items, jumplists, webcache, LNK, UserAssist, WinRAR, Chrome downloads, TypedURLs, MUICache.

**MITRE:** T1083 — File and Directory Discovery; T1005 — Data from Local System.

```json
{
  "query": {
    "bool": {
      "must": [
        {"bool": {"should": [
          {"term": {"data_type": "windows:registry:bagmru"}},
          {"term": {"data_type": "windows:shell_item:file_entry"}},
          {"term": {"data_type": "msie:webcache:container"}},
          {"term": {"data_type": "windows:registry:mrulistex"}},
          {"term": {"data_type": "windows:lnk:link"}},
          {"term": {"data_type": "olecf:dest_list:entry"}},
          {"term": {"data_type": "windows:registry:userassist"}},
          {"term": {"data_type": "winrar:history"}},
          {"term": {"data_type": "chrome:history:file_downloaded"}},
          {"term": {"data_type": "windows:registry:typedurls"}},
          {"bool": {"must": [
            {"term": {"data_type": "windows:registry:key_value"}},
            {"match_phrase": {"message": "MuiCache"}},
            {"match_phrase": {"message": "Shell"}}
          ]}}
        ], "minimum_should_match": 1}}
      ],
      "must_not": [
        {"match_phrase": {"message": "go.microsoft.com"}},
        {"match_phrase": {"message": "knownfolder:{"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 5000,
  "sort": [{"datetime_string": "asc"}]
}
```

Per-user / per-system anomaly-detection variant (use the python side for the std-dev / outlier flagging the original Splunk does with `eventstats`):

```json
{
  "query": {
    "bool": {
      "must": [
        {"bool": {"should": [
          {"term": {"data_type": "windows:registry:bagmru"}},
          {"term": {"data_type": "windows:shell_item:file_entry"}},
          {"term": {"data_type": "msie:webcache:container"}},
          {"term": {"data_type": "windows:registry:mrulistex"}},
          {"term": {"data_type": "windows:lnk:link"}}
        ], "minimum_should_match": 1}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 0,
  "aggs": {
    "by_user_system": {
      "multi_terms": {
        "terms": [
          {"field": "username.keyword"},
          {"field": "hostname.keyword"}
        ],
        "size": 200
      },
      "aggs": {
        "unique_paths": {"cardinality": {"field": "path.keyword"}},
        "data_types": {"terms": {"field": "data_type", "size": 20}},
        "earliest": {"min": {"field": "datetime_string"}},
        "latest": {"max": {"field": "datetime_string"}}
      }
    }
  }
}
```

---

---
