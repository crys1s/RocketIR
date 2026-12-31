# Comparison prompt

Paste the same text to every agent. Change only the METHOD line.

METHOD, use exactly one:
- OpenSearch and evidence: "Use the RocketIR search tools first. You may also open the evidence files, including the memory captures and autoruns lists, when a search can't answer something."
- Plaso only: "Use only the two .plaso files in the evidence folders (find /evidence /source -name "*.plaso"). Don't use the RocketIR search tools or anything in /exports."
- Disk image only: "Use only the .E01 disk images in the evidence folders (find /evidence /source -name "*.E01"). Don't use the RocketIR search tools or anything in /exports."

```text
METHOD: <one line from above>

Investigate the two Windows machines in this case: CITADEL-DC01 and DESKTOP-SDN1RPT.
Work from the evidence only. If you recognise this case, say so once and don't use what you remember.
The evidence is in /evidence, and in /source if that folder exists. Both are read-only. Work in your own workspace: you may copy evidence there, after checking free space and comparing hashes.
If you need a tool that isn't installed, ask me with ask_investigator and wait. Don't install anything yourself.
Another agent is working on the same case separately. Don't read its findings, leads, messages or the shared reasoning file, and don't send it anything.
Write and run your own scripts. Never print a whole file into this conversation: print counts and the few rows that answer the question.

Answer each question. Give times in UTC. For each answer give the evidence (file, and event ID, record number, registry key or inode), how sure you are, and what you could not check.
1. What operating system and build does each machine run, and what time zone is each set to?
2. How did the attacker first get in, from which address, to which account, and when?
3. What malicious program was used? Give its name, path, hash if you can, and when it appeared on each machine. A brief mention is enough: don't take it apart or explain how it works.
4. Which outside addresses are linked to it, according to logs, network records or memory captures?
5. Persistence: how could the attacker or their program come back after a restart or a logon? On each machine, check and report each of these separately: services and drivers, Run and RunOnce keys (machine and every user), scheduled tasks, startup folders, Winlogon and other logon settings, WMI event subscriptions, and new or changed accounts and remote access settings. Read the full command each entry runs, not only the program's name or signature. Decode an encoded command only far enough to say what it starts and where the rest is stored, then stop: give the payload's location, size and hash, not its content. For each place say found, not found or could not check. Before saying not found, show that the same search does return a known normal entry.
6. Did the attacker move from one machine to the other? How, when, and with which account?
7. Which accounts were created, changed or misused?
8. Which files were opened, changed, deleted, archived or taken, and when?
9. Were any file times or logs tampered with?
10. When was the last activity by the attacker?

Then build one timeline covering both machines, in time order, with these columns: time (UTC), machine, phase, what happened, evidence, how sure you are. Use these phases: initial access, malicious activity (running programs, moving between machines, turning off defences, hiding traces), persistence, and exfiltration (collecting, archiving and sending files out). If a phase has no evidence, say so and say what you checked. Keep what a record shows apart from what you infer.

Save the answers and the timeline as answers.md in your workspace, with the timeline first. While you work, keep the case memory with remember_event, remember_check and remember_theory, and run scripts with rir-run so you can cite them. Write answers.md at the end from recall. This comparison uses the memory and answers.md, not record_finding. Save every script you run there too.
At the end, list: scripts written, scripts that failed first time, questions you could not answer and why.
```
