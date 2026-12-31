# PowerShell

ATT&CK: T1059.001, T1027, T1105

## Answer
1. What does the command start, and where is the rest stored?
2. What started it, and as which user?
3. What did it download, drop or start?

## Run
```text
search_events {"command_contains": "powershell", "image": "IMAGE", "start": "START", "end": "END"}
search_events {"event_ids": [4104], "image": "IMAGE"}
run_query {"why": "encoded, hidden or downloading PowerShell", "query": {"bool": {"must": [{"terms": {"event_id": [1, 4688]}}], "minimum_should_match": 1, "should": [{"wildcard": {"proc_cmd": {"value": "* -e* *", "case_insensitive": true}}}, {"wildcard": {"proc_cmd": {"value": "*hidden*", "case_insensitive": true}}}, {"wildcard": {"proc_cmd": {"value": "*http*", "case_insensitive": true}}}]}}, "fields": ["user", "proc_parent", "proc_cmd"]}
```
Decode the command itself (Base64, UTF-16LE) in a script, and save it with `rir-run`. Never run what you decoded.
If it only loads something else, stop there: note where that is stored, its size and hash. Don't unpack it or describe how it works.
A long script is split over several 4104 records. Join them by ScriptBlockId, in MessageNumber order.

## Looks the same but is innocent
- Management tools (Intune, SCCM, inventory agents) use `-EncodedCommand` and `Bypass` every day. Decode it, check the parent, and count hosts.
- The same command on every host at one time is usually a rollout.

## Can't show
- 4104 records the script only when logging was on. Without it, Windows keeps only blocks it finds suspicious.
- 4688 has the command line only if that audit setting was on. An empty command isn't an empty action.
- `ConsoleHost_history.txt` in the user's profile holds typed commands. It isn't loaded, so extract it from the image.

## Stop and ask
If the decoded script contains a password or key. Report where it is, not what it is.

## Done when
You can say in a sentence or two what the command starts, its parent, and what it left behind.
