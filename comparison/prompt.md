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
3. What malicious program was used? Give its name, path, hash if you can, and when it appeared on each machine.
4. Which outside addresses are linked to it?
5. How does it start again after a restart, on each machine?
6. Did the attacker move from one machine to the other? How, when, and with which account?
7. Which accounts were created, changed or misused?
8. Which files were opened, changed, deleted, archived or taken, and when?
9. Were any file times or logs tampered with?
10. When was the last activity by the attacker?

Save the answers as answers.md in your workspace. This comparison uses answers.md, not record_finding. Save every script you run there too.
At the end, list: scripts written, scripts that failed first time, questions you could not answer and why.
```
