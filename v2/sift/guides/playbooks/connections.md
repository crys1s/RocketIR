# Connections to unknown addresses

ATT&CK: T1071, T1571, T1572, T1105

## Answer
1. Which program connected, from which host, to where?
2. Is it regular, and when did it start and stop?
3. Which other hosts talk to the same place?

## Run
```text
search_events {"ip": "ADDRESS"}
run_query {"why": "which programs talk to which addresses, rarest first", "query": {"term": {"event_id": 3}}, "aggs": {"to": {"terms": {"field": "dst_ip", "size": 50, "order": {"_count": "asc"}}, "aggs": {"by": {"terms": {"field": "proc_name", "size": 5}}}}}, "limit": 0}
run_query {"why": "how regular the traffic to one address is", "query": {"term": {"dst_ip": "ADDRESS"}}, "aggs": {"per_hour": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h"}}}, "limit": 0}
search_events {"event_ids": [22], "image": "IMAGE"}
programs_run {"artifact": "srum", "image": "IMAGE"}
```
For regular traffic, export it and measure the gaps in a script. Then check the firewall or proxy log for the same address.

## Looks the same but is innocent
- Updates, telemetry and monitoring agents connect at fixed intervals too.
- Large cloud and CDN addresses host both good and bad. The address alone says little: use the name and the program.

## Can't show
- Sysmon event 3 is the main record of connections, and many hosts don't have it. case_status and the answer's notes say which.
- Sysmon doesn't record how much was sent. SRUM or a firewall log might.
- Long random-looking names can mean DNS tunnelling, but you need DNS logs or Sysmon event 22 to see it.

## Stop and ask
Before anyone looks up, visits or scans the address from your network. The attacker may see it. If traffic runs to the end of the
evidence, say so at once: it may still be active.

## Done when
You have the program, the first and last contact, and every host that made it.
