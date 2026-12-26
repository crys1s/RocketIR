# First entry: download, attachment, link

ATT&CK: T1566, T1204, T1189

## Answer
1. What arrived, when, from where, and for which user?
2. Was it opened, and did it run something?
3. Who else got the same thing?

## Run
```text
user_activity {"artifact": "browsing", "image": "IMAGE", "start": "START", "end": "END"}
user_activity {"path_contains": "\\Downloads\\", "image": "IMAGE"}
run_query {"why": "script hosts and Office starting other programs", "query": {"bool": {"filter": [{"terms": {"event_id": [1, 4688]}}, {"terms": {"proc_name": ["wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe"]}}]}}, "fields": ["user", "proc_parent", "proc_cmd"]}
file_activity {"name": "FILE"}
```
Then `timeline_around` the download, 5 minutes each side. The first program after it matters most.
Search every host for the file name and the site.

## Looks the same but is innocent
- Software someone fetched on purpose. Check whether it came from the vendor's site and was installed normally.
- Logon scripts run by wscript, and installers run by msiexec, on many hosts at once.

## Can't show
- A browser record shows the download, not that the file was opened. You need a process, Prefetch, BAM or UserAssist.
- Mail isn't collected, so the message itself has to come from the investigator. Ask for it.
- Private browsing and cleared history leave nothing here. The file system may still have the file.

## Stop and ask
Before you name the person who clicked as the cause.

## Done when
You can say what arrived and what ran first, or name the missing evidence that stops you.
