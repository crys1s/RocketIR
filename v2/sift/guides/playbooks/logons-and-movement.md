# Logons and movement between hosts

ATT&CK: T1078, T1021, T1569.002, T1047

## Answer
1. Which account, from which host to which host, how and when?
2. Is that normal for this account?
3. What did it do in the first minutes after?

## Run
```text
logons {"user": "USER", "limit": 50}
run_query {"why": "where this account logs on from, to see what is normal", "query": {"bool": {"filter": [{"term": {"event_id": 4624}}, {"term": {"user": "USER"}}]}}, "aggs": {"host": {"terms": {"field": "image", "size": 50}, "aggs": {"from": {"terms": {"field": "src_ip", "size": 20}}, "first": {"min": {"field": "@timestamp"}}}}}, "limit": 0}
logons {"outcome": "explicit_credentials", "image": "IMAGE"}
search_events {"event_ids": [7045, 4697], "image": "IMAGE"}
search_events {"event_ids": [1149, 21, 22, 25], "image": "IMAGE"}
user_activity {"artifact": "remote_desktop", "image": "IMAGE"}
```
Build the chain one hop at a time: source, account, method, target, time. Check both ends of each hop.

| Method | On the target |
|---|---|
| Remote Desktop | Logon type 10, or 7 for a reconnect. Type 3 often comes just before |
| PsExec and similar | Logon type 3, then a new service (7045) within seconds |
| WMI | Logon type 3, then a program started by `WmiPrvSE.exe` |
| WinRM | Logon type 3, then a program started by `wsmprovhost.exe` |

## Looks the same but is innocent
- Administrators do all of this. Check their usual workstation and hours, then ask.
- Scanners cause bursts of failed logons on every host at once.
- Backup and service accounts log on at the same time every night.

## Can't show
- `src_ip` can be a VPN, NAT or jump host, so it isn't always the person's own machine.
- 4648 is on the source, 4624 on the target. If only one host was collected, half the picture is missing.
- Order across hosts is only as good as the clocks.

## Stop and ask
Before going beyond the hosts in scope. Before saying a person did it: an account did.

## Done when
Each hop has a record from both ends, or a note saying why not.
