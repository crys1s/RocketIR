# Ransomware

ATT&CK: T1486, T1490, T1489, T1562.001

## Answer
1. When did encryption start on each host, and which program did it?
2. How was it spread, and from which host?
3. How long were they inside before, and did data leave?
4. Which backups and hosts were left alone?

## Run
```text
run_query {"why": "commands that remove recovery options", "query": {"bool": {"must": [{"terms": {"event_id": [1, 4688]}}], "minimum_should_match": 1, "should": [{"wildcard": {"proc_cmd": {"value": "*vssadmin*", "case_insensitive": true}}}, {"wildcard": {"proc_cmd": {"value": "*shadowcopy*", "case_insensitive": true}}}, {"wildcard": {"proc_cmd": {"value": "*bcdedit*", "case_insensitive": true}}}, {"wildcard": {"proc_cmd": {"value": "*wbadmin*", "case_insensitive": true}}}]}}, "fields": ["user", "proc_parent", "proc_cmd"]}
run_query {"why": "file changes per minute, to find when encryption began", "query": {"bool": {"filter": [{"term": {"image": "IMAGE"}}, {"terms": {"data_type": ["fs:ntfs:usn_change", "fs:stat:ntfs"]}}, {"range": {"@timestamp": {"gte": "START", "lte": "END"}}}]}}, "aggs": {"per_minute": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1m", "min_doc_count": 200}}}, "limit": 0}
search_events {"event_ids": [7045, 4698]}
search_events {"event_ids": [5001, 7036], "image": "IMAGE"}
rare_values {"field": "proc_group", "max_hosts": 50, "limit": 50}
```
Encryption is the last step, so work **backwards**. Find the earliest host, then the account that spread it, then how that account was
taken, then the first entry. Use [logons-and-movement.md](logons-and-movement.md), [credential-theft.md](credential-theft.md),
[data-theft.md](data-theft.md) and [first-entry.md](first-entry.md).
The program on many hosts within minutes is the encryptor. Here "rare" is the wrong test: look for what suddenly became common.

## Looks the same but is innocent
- Backup software manages shadow copies too. Look for deleting, and at the parent.
- Updates and antivirus scans also touch many files at once. Encryption adds a new extension and a note in each folder.

## Can't show
- Encrypted or wiped logs. Hosts that were spared, the domain controller and the firewall matter more than usual.
- A ransom note's claim of stolen data is a claim. Check it with the data theft playbook.
- Hypervisor encryption leaves little inside the virtual machines. Ask for the hypervisor's logs.

## Stop and ask
At once if encryption may still be running, or a backup is still connected. Never contact the attacker or open links in the note.

## Done when
You have the first host, the account, the way in, the time inside, and a straight answer on data theft.
