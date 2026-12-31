# Credential theft

ATT&CK: T1003, T1558, T1550

## Answer
1. How were credentials taken, and on which host?
2. Which accounts could be exposed there?
3. Where were those accounts used afterwards?

## Run
```text
run_query {"why": "commands that dump credentials", "query": {"bool": {"must": [{"terms": {"event_id": [1, 4688]}}], "minimum_should_match": 1, "should": [{"wildcard": {"proc_cmd": {"value": "*comsvcs*", "case_insensitive": true}}}, {"wildcard": {"proc_cmd": {"value": "*lsass*", "case_insensitive": true}}}, {"wildcard": {"proc_cmd": {"value": "*hklm\\\\sam*", "case_insensitive": true}}}, {"wildcard": {"proc_cmd": {"value": "*ntds*", "case_insensitive": true}}}]}}, "fields": ["user", "proc_parent", "proc_cmd"]}
search_events {"text": "lsass.exe", "event_ids": [10]}
run_query {"why": "service tickets with old RC4 encryption", "query": {"bool": {"filter": [{"term": {"event_id": 4769}}, {"term": {"win.TicketEncryptionType": "0x17"}}]}}, "fields": ["user", "src_ip", "win.ServiceName"]}
search_events {"text": "1131f6ad", "event_ids": [4662]}
logons {"image": "IMAGE", "outcome": "success", "limit": 50}
```
List every account that logged on to that host before the dump. Those are the ones exposed. Then follow each with
[logons-and-movement.md](logons-and-movement.md).

## Looks the same but is innocent
- Antivirus and monitoring tools open LSASS all the time. Look at which program, and how rare it is.
- Domain controllers replicate with each other, so 4662 from a DC's own account is normal. From a person it isn't.
- Old systems and some service accounts still use RC4. Many different services asked for in minutes is the sign.

## Can't show
- A dump command shows an attempt. The dump file on disk shows it worked. Neither shows which passwords were in it.
- LSASS access (Sysmon 10) is only recorded where Sysmon was set up for it.
- Use of a stolen password looks like a normal logon. Only the place, time and pattern differ.

## Stop and ask
As soon as an administrator or service account looks exposed. That widens the case. Never write out a password or hash you find.

## Done when
You have the method, the exposed accounts, and what each one did next.
