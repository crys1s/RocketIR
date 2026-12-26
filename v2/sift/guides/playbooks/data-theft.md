# Data theft

ATT&CK: T1074, T1560, T1041, T1567, T1052

## Answer
1. What data was collected, and from where?
2. Did it leave, how, and how much?
3. If you can't tell, exactly which record is missing?

## Run
```text
run_query {"why": "archive and copy tools", "query": {"bool": {"must": [{"terms": {"event_id": [1, 4688]}}], "minimum_should_match": 1, "should": [{"wildcard": {"proc_cmd": {"value": "*7z*", "case_insensitive": true}}}, {"wildcard": {"proc_cmd": {"value": "*rar*", "case_insensitive": true}}}, {"wildcard": {"proc_cmd": {"value": "*rclone*", "case_insensitive": true}}}, {"wildcard": {"proc_cmd": {"value": "*robocopy*", "case_insensitive": true}}}]}}, "fields": ["user", "proc_parent", "proc_cmd"]}
file_activity {"path_contains": "\\Windows\\Temp\\", "image": "IMAGE", "start": "START", "end": "END"}
user_activity {"artifact": "browsing", "image": "IMAGE", "start": "START", "end": "END"}
user_activity {"artifact": "shellbags", "image": "IMAGE"}
programs_run {"artifact": "srum", "image": "IMAGE"}
search_events {"text": "USBSTOR", "image": "IMAGE"}
```
Work through three separate steps and keep them apart: **looked at**, **packed up**, **sent out**. Each needs its own records.
Compare the archive's size with bytes sent in SRUM or the firewall log.

## Looks the same but is innocent
- Backups pack and send large amounts nightly. Check the account, the program and the time.
- People zip files to mail them. Look at the size, the folder and who owns the data.

## Can't show
- An archive on disk is not proof that it left. No connection log means you can't rule it out either. Say both.
- File names inside an archive with encrypted headers can't be read.
- A shortcut or shellbag shows someone opened a folder, not that they copied it.
- A deleted archive may live on in the USN journal, which often goes back only days.

## Stop and ask
Before you write that data was, or wasn't, stolen. That can start legal deadlines, so the investigator decides the wording.

## Done when
Each of the three steps is shown, ruled out with evidence, or marked "can't tell" with the missing record named.
