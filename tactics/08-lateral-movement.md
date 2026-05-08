# TA0008 — Lateral Movement

Adversary movement between hosts: RDP, SMB, WMI, PsExec, SSH, remote logons.

---

## Detections in this tactic

| # | Detection title (lookup) |
|---|---|
| 28 | Successful Logons (4624) |
| 30 | Logon Session Correlation (4624 → 4634) |
| 39 | UAL — Single User / IP Focused (substitute placeholders) |
| 41 | Service Install + UAL Correlation (windowed transaction) |
| 54 | RDP — TerminalServices LocalSessionManager (21, 23, 24, 25, 140) |
| 55 | RDP Session Duration (21 + 24 only) |
| 56 | RDP Outbound — Mstsc Connection History Registry |
| 57 | RDP Outbound — TerminalServices-ClientActiveXCore Event 1024 |
| 58 | RDP Saved Connections (winreg/mstsc_rdp parser) |
| 77 | TightVNC Server Events |
| 82 | OpenSSH Event 4 (Connection Telemetry) |
| 83 | Network Drive Mapping (`windows:registry:network_drive`) |
| 92 | RDP Sessions with `mvdedup`-Style Cloud Variant |

**Adjacent / cross-tactic detections** (defined in another tactic file but useful here):

- `#29` — see Credential Access — failed logons often precede successful lateral hops

---

## Detection bodies

Each detection below contains the OpenSearch Query DSL body to send to `client.search(index=case_index, body=query)`. Substitute `{window_start}`, `{window_end}`, and any other placeholders as documented in `SKILL.md`.

## 28. Successful Logons (4624)

**MITRE:** T1078 — Valid Accounts; T1021 — Remote Services (when LogonType 3/10).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"term": {"source_name.keyword": "Microsoft-Windows-Security-Auditing"}},
        {"term": {"event_identifier": 4624}},
        {"term": {"timestamp_desc": "Creation Time"}}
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

Aggregated by user / logon type for triage:

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"event_identifier": 4624}},
        {"term": {"source_name.keyword": "Microsoft-Windows-Security-Auditing"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ]
    }
  },
  "size": 0,
  "aggs": {
    "by_user": {"terms": {"field": "username.keyword", "size": 50}},
    "by_host": {"terms": {"field": "hostname.keyword", "size": 50}},
    "rdp_logons": {
      "filter": {"match_phrase": {"message": "Logon Type:\t\t10"}},
      "aggs": {"users": {"terms": {"field": "username.keyword", "size": 30}}}
    },
    "network_logons": {
      "filter": {"match_phrase": {"message": "Logon Type:\t\t3"}},
      "aggs": {"users": {"terms": {"field": "username.keyword", "size": 30}}}
    }
  }
}
```

---

---

## 30. Logon Session Correlation (4624 → 4634)

**MITRE:** T1078 — Valid Accounts.

OpenSearch has no native equivalent of Splunk `transaction`. Pull both event types ordered by time and let the python side correlate by `Logon ID` extracted from `message`.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:evtx:record"}},
        {"terms": {"event_identifier": [4624, 4634]}},
        {"term": {"timestamp_desc": "Creation Time"}}
      ],
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ],
      "must_not": [
        {"match_phrase": {"message": "Logon ID:\t\t0x3e7"}}
      ]
    }
  },
  "size": 5000,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 39. UAL — Single User / IP Focused (substitute placeholders)

**MITRE:** T1078 — Valid Accounts.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:user_access_logging:clients"}},
        {"term": {"timestamp_desc": "First Access Time"}},
        {"term": {"authenticated_username.keyword": "{target_user}"}},
        {"term": {"source_ip_address.keyword": "{target_ip}"}}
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

## 41. Service Install + UAL Correlation (windowed transaction)

**MITRE:** T1021.002 — SMB/Windows Admin Shares; T1543.003 — Service Persistence.

OpenSearch can't natively join. Pull both event populations in time-order and correlate in python.

```json
{
  "query": {
    "bool": {
      "filter": [
        {"range": {"datetime_string": {"gte": "{window_start}", "lte": "{window_end}"}}}
      ],
      "should": [
        {"bool": {"must": [
          {"term": {"event_identifier": 7045}},
          {"term": {"data_type": "windows:evtx:record"}},
          {"term": {"source_name.keyword": "Service Control Manager"}},
          {"prefix": {"timestamp_desc": "Creat"}},
          {"bool": {"should": [
            {"match_phrase": {"message": "ADMIN$"}},
            {"match_phrase": {"message": "COMSPEC"}},
            {"match_phrase": {"message": "\\pipe\\"}},
            {"match_phrase": {"message": "powershell"}},
            {"match_phrase": {"message": "cmd.exe"}},
            {"match_phrase": {"message": "PSEXESVC"}},
            {"match_phrase": {"message": "ProcessHacker"}},
            {"match_phrase": {"message": "rundll32"}},
            {"match_phrase": {"message": "ssh"}}
          ], "minimum_should_match": 1}}
        ]}},
        {"bool": {"must": [
          {"term": {"data_type": "windows:user_access_logging:clients"}},
          {"bool": {"should": [
            {"term": {"role_identifier": "{10a9226f-50ee-49d8-a393-9a501d47ce04}"}},
            {"term": {"role_name": "File Server"}}
          ], "minimum_should_match": 1}}
        ]}}
      ],
      "minimum_should_match": 1
    }
  },
  "size": 1000,
  "sort": [{"datetime_string": "asc"}]
}
```

---

---

## 54. RDP — TerminalServices LocalSessionManager (21, 23, 24, 25, 140)

**MITRE:** T1021.001 — Remote Services: Remote Desktop Protocol.

```json
{
  "query": {
    "bool": {
      "must": [
        {"terms": {"event_identifier": [21, 23, 24, 25, 140]}},
        {"term": {"source_name.keyword": "Microsoft-Windows-TerminalServices-LocalSessionManager"}},
        {"term": {"timestamp_desc": "Creation Time"}}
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

## 55. RDP Session Duration (21 + 24 only)

**MITRE:** T1021.001.

OpenSearch returns both events; correlation by SessionID extracted from `xml_string` happens in python.

```json
{
  "query": {
    "bool": {
      "must": [
        {"terms": {"event_identifier": [21, 24, 25]}},
        {"term": {"source_name.keyword": "Microsoft-Windows-TerminalServices-LocalSessionManager"}},
        {"term": {"timestamp_desc": "Creation Time"}}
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

## 56. RDP Outbound — Mstsc Connection History Registry

**MITRE:** T1021.001 — RDP (outbound view from registry of saved targets).

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:registry:mstsc:connection"}},
        {"wildcard": {"key_path.keyword": "HKEY_CURRENT_USER\\Software\\Microsoft\\Terminal Server Client\\Servers\\*"}}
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

## 57. RDP Outbound — TerminalServices-ClientActiveXCore Event 1024

**MITRE:** T1021.001 — RDP outbound connection events.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"event_identifier": 1024}},
        {"term": {"source_name.keyword": "Microsoft-Windows-TerminalServices-ClientActiveXCore"}},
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

## 58. RDP Saved Connections (winreg/mstsc_rdp parser)

**MITRE:** T1021.001.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"parser": "winreg/mstsc_rdp"}},
        {"wildcard": {"key_path.keyword": "HKEY_CURRENT_USER\\Software\\Microsoft\\Terminal Server Client\\Servers\\*"}}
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

## 77. TightVNC Server Events

**MITRE:** T1219 — Remote Access Tools; T1021.005 — Remote Services: VNC.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"source_name.keyword": "tvnserver"}},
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

## 82. OpenSSH Event 4 (Connection Telemetry)

**MITRE:** T1021.004 — Remote Services: SSH.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"event_identifier": 4}},
        {"match_phrase": {"message": "openssh"}}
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

Focused on a particular peer IP (substitute `{peer_ip}`):

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"event_identifier": 4}},
        {"match_phrase": {"message": "openssh"}},
        {"match_phrase": {"message": "{peer_ip}"}}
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

## 83. Network Drive Mapping (`windows:registry:network_drive`)

**MITRE:** T1021.002 — SMB/Windows Admin Shares; T1135 — Network Share Discovery.

```json
{
  "query": {
    "bool": {
      "must": [
        {"term": {"data_type": "windows:registry:network_drive"}}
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

## 92. RDP Sessions with `mvdedup`-Style Cloud Variant

Same as detection 54 — the analyst's `mvdedup` step is a Splunk-side multivalue-flatten and has no OpenSearch equivalent (multivalues come back as arrays inherently). Use detection 54.

**MITRE:** T1021.001.

---

---
