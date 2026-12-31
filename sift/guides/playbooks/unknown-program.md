# Unknown program

ATT&CK: T1059, T1036, T1105

## Answer
1. Did it run, or was it only there?
2. What started it, as which user, and what did it start?
3. How did it get there, and is it on other hosts?

## Run
```text
programs_run {"name": "FILE"}
process_executions {"name": "FILE"}
file_activity {"name": "FILE"}
rare_values {"field": "proc_group", "max_hosts": 1, "limit": 50}
```
Look at its folder, its parent and its time. System names in the wrong folder (`svchost.exe` outside System32) are a strong sign.
Check for files created beside it within a minute or two.

## Looks the same but is innocent
- Updaters and installers unpack to Temp and ProgramData with random names. Look for the installer just before.
- Admin tools such as PsExec, and inventory agents. Compare with "Known and normal" in the briefing, then ask.

## Can't show
- Shimcache and Amcache show the file was present, not that it ran. Prefetch, BAM and process events show it ran.
- Prefetch is normally off on Windows Server. Nothing there means nothing.
- You can't tell what the program does from its name. If the file is needed, extract it with The Sleuth Kit and hash it. Never run it or take it apart: a brief mention is enough, and deeper analysis is for a malware analyst.

## Stop and ask
Before looking a hash up anywhere outside the lab: it can tell an attacker they were found. Before calling a file malware on its name alone.

## Done when
You can say whether it ran, how it arrived and which hosts have it.
