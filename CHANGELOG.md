# Changelog

Newest first. Issue numbers point to [issues.md](issues.md) (technical) and [issues-desc.md](issues-desc.md) (plain words).

**Keeping these files current:** any notable change to RocketIR updates all three in the same commit. A new problem gets the next
number in both issue files. A fix gets an entry here, and its status changes in both. Numbers are never reused.

## Not yet released

### 1 January 2027: Excel timelines during an investigation, and reusable skills

- Ask the agent for a timeline and it makes an Excel file: timestamp, data type, event description, confirmed or suspected, raw event log, finding ID (RIR-125).
  The new `rir-timeline` copies the time and the raw event from the evidence and refuses a confirmed row that names something its record doesn't contain.
- Skills keep an output you liked, so it looks the same in later cases (RIR-126). The agent drafts one, and an administrator reads and installs it with `sudo rir-skill add`.
  `timeline`, `timeline-check` and `make-skill` come with RocketIR.
- **To update:** run `setup-sift.sh` again on each agent machine and restart the agents. The host needs no change.

### 1 January 2027: shorter answers

- `case_status` is about a sixth as long and shows what is missing first. Use `host` for everything one host holds (RIR-124).
- Search answers say repeated values and standing warnings once.
- **To update:** rebuild the host, then run `setup-sift.sh` again on each agent machine.

### 1 January 2027: one persistence check, and a shared plaso tool

- `persistence_check` replaces `persistence_changes`, which missed new services and registry tasks (RIR-122). It checks 14 places on a host at once and says which couldn't be checked.
- `rir-plaso` indexes and searches `.plaso` files, so agents don't write their own converters (RIR-123).
- The comparison prompt now works for any Windows case. Fill in the computers' names.
- **To update:** rebuild the host, then run `setup-sift.sh` again on each agent machine.

### 1 January 2027: large exports, and case memory off by default

- Large exports carry on in the background. `export_dataset` returns an `export_id`, and the new `get_export` collects the file (RIR-121).
- Case memory is off by default. Turn it on with `RIR_CASE_MEMORY=on` in `.env`. Saved entries are kept.
- The comparison prompt tells agents to leave the case's questions open, because they can't be closed without findings.
- **To update:** rebuild the host, then run `setup-sift.sh` again on each agent machine.

### 1 January 2027: saving to case memory is easier

- Agents save several events or checks in one call. `remember_event` takes `events` and `remember_check` takes `checks` (RIR-120).
- One search or script can show both that something is missing and that the search works.
- Agents are reminded after every 12 commands without saving.
- The server tests work in any year (RIR-119).
- **To update:** rebuild the host and run `setup-sift.sh` again on each agent machine, at the same time. An older agent machine keeps working, but gets no reminders.

### 31 December 2026: brief mention of malware

- Agents give a malicious program's location, size, hash and what starts it. They no longer unpack payloads or explain how they work (RIR-118). See "Malicious payloads" in [GUIDE.md](GUIDE.md).
- An outside address that exists only inside a payload is now reported as "not checked".
- **To update:** the same two steps as for case memory, below.

### 31 December 2026: case memory

- The server keeps a shared memory for each case: events with their evidence, places that were checked, and theories with what speaks for and against them (RIR-117). See "Case memory" in [GUIDE.md](GUIDE.md).
- "Nothing found" is refused when the search was cut off, and stays unproven until a control search shows it could have worked.
- A copy to read is at `exports/<case>/case_memory.md`.
- **To update:** `sudo docker compose up -d --build` on the host, then run `setup-sift.sh` again on each agent machine. Do the host first: the new agent rules name tools that an older server doesn't have.

### 31 December 2026: no more `v2` folder

- Everything moved from `v2/` to the top of the project. The long README is now [GUIDE.md](GUIDE.md).
- **To update a host:** after pulling, move your settings with `sudo mv v2/.env .env`, then run `sudo docker compose up -d --build` from the top folder. Until then the log receiver can't restart, because it was started from the old folder.
- **To update an agent machine:** the scripts are now in `sift/`, not `v2/sift/`.

### 31 December 2026

**The goal changed (project owner).** Several agents, with rules set for each case, that do most of the analysis with scripts on a machine lighter than SIFT. The plan is in [next-steps.md](next-steps.md).

- A port that an agent opens can no longer be reached. Ubuntu 24.04 ignored the setting that should have stopped it (RIR-103).
- After a restart, an open case gets its evidence and model access back by itself. `rir` won't start with an empty evidence folder (RIR-104).
- Supporting a teammate's finding needs the agent to have opened the cited records itself (RIR-105).
- An agent can no longer run a program it copied into its own folders, such as one taken from the evidence (RIR-111).
- A script that runs out of memory should no longer end the whole agent (RIR-106, not yet confirmed on a real VM).
- `lab/test_agent_vm.sh` tries to break each guard on an agent machine from inside the agent's space. `setup-sift.sh` now has a first pass on plain Ubuntu 24.04 (RIR-100).

**To update an agent machine:** stop the case, copy the new `sift` folder, run `setup-sift.sh` again, then `sudo ./test_agent_vm.sh` with a made-up case open. On the host: `sudo docker compose up -d --build`.

### 30 December 2026

- A very long user name or field name no longer blocks a load (RIR-101).
- Docker no longer looks online for the images we build ourselves (RIR-102).

### 31 December 2026: a workspace to work in, a shared source, and tools on request

**Added**

- `case.py agent --source FOLDER`: shares a case's source folder, read-only, with that agent's machine, and stops when the agent is shut off (RIR-113).
- `rir-case start --source /path` shows that folder to the agent at `/source` (RIR-113).
- After a restart, `/source` comes back with the rest of the case, and `rir` won't start without it (RIR-113).
- `case.py health` names folders still shared after an agent's key ran out (RIR-113).
- The agent's workspace has folders for copies, extracted files, scripts and output. It is linked as `~/<case>` for the investigator, who can read it but not change it (RIR-113).
- `rir` starts the agent in tmux, so it goes on when a terminal or connection drops. `rir` again brings it back (RIR-115). An agent machine needs `sudo apt install tmux`, then `setup-sift.sh` again.
- `case.py compare`: several runs side by side, with tokens, cost, time, failed calls, scripts, questions and the biggest outputs, for a case or for one agent of it (RIR-114).
- `case.py new-run`: a fresh case holding only the `.plaso` files or only the disk images of another case, with nothing loaded (RIR-114).
- `case.py method`: a label for each run, shown in `compare` (RIR-114).
- The agent machine's log notes how much text each finished call returned, and the error when a call fails (RIR-114). Run `setup-sift.sh` again to get it.
- `rir-case install`: an administrator installs a tool the agent asked for, from apt or as a ready-built Python package (RIR-112).

**Changed**

- The agent may copy evidence into its workspace, after checking free space and comparing hashes. Before, it was told never to copy an image (RIR-113).
- `install-base.sh` also installs `acl`.
- The comparison prompt lists each persistence location to check, and asks for a timeline of initial access, malicious activity, persistence and exfiltration (RIR-116).

### 29 December 2026: fixes from the MCP stress test

The test and its results: [mcp-test-report-2026-12-29.md](mcp-test-report-2026-12-29.md). What comes next: [next-steps.md](next-steps.md).

**Fixed**

- Text with an unusual line-break character no longer locks up a case or stops log loading (RIR-087).
- Wildcard searches have a size limit, and each agent runs at most 4 searches at once, so one agent can't crash OpenSearch (RIR-088).
- An argument a tool doesn't know is refused, with the right names, instead of ignored (RIR-089).
- Start requests and approvals made at the same moment no longer collide, and files are never read half-written (RIR-090).
- An entry cut short by a full disk or a power cut is marked and skipped, and the case goes on (RIR-091).
- A wrong value, such as a date that isn't one, is a mistake to correct. It no longer pauses the agent (RIR-092).
- One answer in `rir-ok` releases every agent that the same OpenSearch outage stopped (RIR-093).
- Every route refuses a wrong host name or a browser (RIR-094).
- `setup-host.sh` renews the server's certificate in its last 60 days and keeps the lab CA (RIR-096).
- The case board stays fast: 3,000 decided findings read in 0.4 seconds, not 2 minutes (RIR-023).

**Added**

- `case.py health`: disk space, certificates, damaged records and refused sign-ins, with an exit code for a timer.
- Refused sign-ins are logged in `/srv/rir/audit/refused-sign-ins.jsonl` (RIR-095).
- A health check on the MCP container (part of RIR-080).

**To update a running host:** `sudo docker compose up -d --build`. Existing cases need no change.

### 29 December 2026: a plain VM is enough for the agent

- `sift/install-base.sh` installs the required packages and Claude Code on a plain Ubuntu 22.04+ or Debian 12+ VM. SIFT is now optional.

### 29 December 2026: long command lines load, and wrong counts are refused

Found by `check` on a real OpenSearch 3.5.0.

- Records with a value over 32,766 bytes load again (RIR-085). Cases made before this keep the limit: make the case again if a load reports refused records.
- `run_query` refuses to count or sort by `win.` and `log.` fields, and says what to do instead (RIR-086).

### 29 December 2026: a memory limit for OpenSearch

- OpenSearch can use at most 8 GB. Change it with `OPENSEARCH_MEM_LIMIT` in `.env` (RIR-083).
- The README names the right E01 package for hosts with the GIFT packages (RIR-084).

### 29 December 2026: setup shows a command that works

- `docker compose` commands in messages and guides now start with `sudo`, because `.env` is readable by root only (RIR-082).

### 27 December 2026: version 1 removed

- The first version's code, playbooks, saved cases and README are gone. They stay in the git history, up to commit `ad76eca`.
- The README's status notes are shorter. Open work is in [issues.md](issues.md).

### 27 December 2026: right cloud answers, and common exports

Stages 1 to 3 of the plan in [issues.md](issues.md).

**Added**

- Tests run on GitHub on every push (RIR-052).
- `lab/cloud_random.py`: random harmless and attack cases, with some held back. `lab/check_kinds.py`: a count against public detection rules.
- Cloud logs load from Splunk, Elastic, CloudWatch Logs, EventBridge, Athena, Security Lake JSON, Log Analytics, the Entra portal, Purview, BigQuery and `gcloud` YAML (RIR-074).
- `cloud_activity` view `data_reads`, and a warning when a server's credentials are used elsewhere (RIR-073).

**Changed**

- `automation_signs` answers for each actor instead of the whole case (RIR-070). Its answer has `actors` where it had `signs`.
- Only marks can support a tool's name. Odd patterns no longer count (RIR-071).
- `cloud_activity` sorts most of the changes that public rules watch, and names every other one in `not_sorted` (RIR-072).
- A refused file now gets the real reason, such as "a Parquet file".
- The ingest image needs PyYAML.

### 27 December 2026: audit, nothing fixed yet

**Planned:** a proposed order of work in seven stages, in [issues.md](issues.md).

**Found:** RIR-070 to RIR-081. The largest are in the cloud work: the AI attack tool check, missing cloud actions, a missed theft, and refused export formats.

**Checked:** a new made-up case with six hosts and AWS logs, through the containers (16 of 16 steps found, 69 of 69 playbook calls work). Also 40 harmless
and 35 attack cases made at random, a public CloudTrail set, and loads that overlap or are killed.

### 27 December 2026: three clouds, and signs of AI attack tools

**Added**

- Azure and Entra, and Google Cloud readers (RIR-063, RIR-064).
- `cloud_activity`, `follow_access` and `automation_signs` (RIR-060, RIR-061). 40 tools in all, still 5 loaded up front.
- Six cloud playbooks and one guide, `sift/guides/cloud-logs.md`, which replaces `aws-logs.md`.
- `lab/cloud_cases.py`: six made-up cases with answers. One of them holds no attack, to count false alarms.

**Fixed**

- CloudTrail records in the oldest format load (RIR-067).
- One malformed record can't stop a whole load. It is counted as unreadable.
- Playbooks use current ATT&CK numbers (RIR-066).

**Tested on:** the six made-up cases, public single-record samples, and 2,900 real CloudTrail records from a simulated attack in a lab account.

### 26 December 2026: AWS CloudTrail, and two bugs that could hide a gap

**Added**

- A CloudTrail reader for shared files (RIR-059). One piece of evidence for each AWS account, repeats removed, and a list of what is missing: files, regions, days and S3 file reads.
- Checks against AWS's digest files: missing files, changed files, and signatures when the public keys are supplied.
- Shared cloud fields, such as `cloud_key`, `cloud_role` and `error_code`, meant to serve Azure and Google Cloud later.
- A one-page guide for the agent, `sift/guides/aws-logs.md`.

**Fixed**

- A question opens again when the finding it rests on is declined (RIR-057).
- Every log file is counted on the evidence list, however many there are (RIR-058).
- Deeply nested JSON can no longer use up all memory (RIR-062). Found while testing the reader.


## Beta

First version called RocketIR Beta. The main README now describes it.

### 26 December 2026: cost, finished cases, and the first real models

**Added**

- Model, effort, tokens and cost of every run, in the call log, `case.py usage` and the report (RIR-020, RIR-048).
- A spending limit per case, 25 dollars by default. At 90% only writing up is allowed, and at the limit the session ends.
- `close_item`, `case.py checklist` and `--interim`: no report while a question or host is unchecked (RIR-030).
- `lab/score_model.py` scores a model's findings against a sealed answer.

**Tested**

- The limit, with the real Claude Code and a scripted model.
- Opus 5.6 and Sonnet 5.6 on three made-up cases: both found 38 of 38 facts. They worked through the MCP server's tools.

**Fixed in the test tools**

- The stand-in database dropped the connection on valid queries (`multi_terms`, IP ranges, short wildcards), ignored sort order and mixed up exports running at once.

**Found, not fixed:** RIR-053 to RIR-056.

**Before you update:** run `setup-sift.sh` again on each SIFT machine. The call log needs `spending.py` and `prices.json`.

### 26 December 2026: several disks can load at once

**Fixed**

- Two loads at the same time no longer undo each other's work in the evidence list (RIR-046). Loading the same disk twice at once is refused.

**Changed**

- Single user first: issues that only matter with several investigators or agents now wait. The list is at the top of "Open" in issues.md.

**Tested:** 37 ingest tests pass (1 skipped), and 41 server tests. Eight loads at once kept all eight hosts in three tries. The old code kept one or two.

### 26 December 2026: start from an index you already have

**Added**

- `use_index` for the agent and `case.py use-index` on the host: start a case from an existing psort, Timesketch or Winlogbeat index (RIR-040).
- `compose.import.yaml`, off by default. It lets the loader reach another OpenSearch server and opens port 9200 on this host only.
- An OpenSearch account, `rir_import`, that can only touch indexes named `import-...`.

**Changed**

- The docs now say plainly that OpenRelik is optional. It was never required.

**Tested:** 41 server and 35 ingest tests pass. Six machines in one index of 41,194 records gave exactly the same result as the normal route, and scored 16 of 16.

**Found, not fixed:** RIR-041 to RIR-045, from the comparison with Valhuntir, and RIR-046 to RIR-052, from the architecture audit.

**Before you update:** add `RIR_IMPORT_PASS` to an existing `.env` if you want to push an index into RocketIR's OpenSearch.

### 26 December 2026: approvals, proof and reasoning

**Added**

- `ask_approval`: nine decisions wait for your yes, including root cause, attribution, ruling something out, data theft and "contained" (RIR-033).
- Broken tools pause the agent and show you the exact error (RIR-034).
- Original records and audit IDs with every finding, and a `records` file with the report (RIR-035).
- `forensic_reasoning.md`, written by the server at each decision (RIR-036).
- Claims marked recorded, indicated or inferred, and a required search for evidence against each medium or high finding (RIR-037).
- A report section for conclusions you approved below high confidence.

**Changed**

- `record_finding` takes `claims` instead of `observation` and `refs`, and needs `tried_to_disprove` and `big_conclusions`.
- Local models need at least 65,536 tokens of context, up from 32,768 (RIR-024).
- The agent's rules grew from 8.9 KB to 11.7 KB, and there are 35 tools, five of them loaded from the start.

**Tested:** 40 server and 35 ingest tests pass, and two lab cases scored 34 of 34. One walkthrough covered a broken database, a pause, a root cause approval and the report. No real model has used any of this yet.

**Before you update:** earlier findings still open and appear in reports, without claims or originals.

### 26 December 2026: starting a case, and playbooks

**Added**

- `start_case`: saves what triggered the case, what you suspect and what you want answered, plus the depth. The case description can be casual (`case.py new "..." --about "..."`).
- A full evidence list, built by the server: what each item covers, what's missing, what wasn't loaded, and its hash status. Nothing is searched until you say go in `rir-ok`, or with `case.py go-ahead` (RIR-031).
- Ten playbooks in `sift/guides/playbooks/`. `lab/check_playbooks.py` runs every tool call in them: 49 of 49 work.

**Changed**

- The server no longer refuses findings without a briefing (RIR-004). Each finding records its briefing instead (RIR-029).
- Agents are told when the briefing changes (RIR-028).
- `draft_text` now writes only the report summary. `start_case` handles the briefing.
- The report shows the first description, who gave the go-ahead, the depth, and the evidence list.
- The agent's rules grew from 7.7 KB to 8.9 KB.

**Tested:** 36 server tests pass. Four lab cases scored 67 of 67, two of them new. The briefing check was dropped from the scorer.

**Before you update:** cases that are already open need a go-ahead before agents can search again.

### 26 December 2026: first scored test on made-up cases, and the fixes it led to

**Added**

- Test lab: `lab/make_case.py` makes up an intrusion with a known answer, and `lab/score.py` scores the server's tools against it. No model is used.
- A `.plaso` file can be the evidence itself. `host/process.sh` then only exports it.
- Four tests: three for the server and one for ingest, plus an extra check in the clock test. Now 35 server and 35 ingest tests.

**Fixed**

| Issue | What was causing it | What changed |
|---|---|---|
| RIR-001 Full-path searches found nothing | The search included `C:`, which file system, prefetch and BAM records don't store | The drive is dropped from path searches, and a note says so. The agent's own queries get a warning instead |
| RIR-002 Wrong clocks went unnoticed | Three shared logons were needed within one day, and a workstation may have one a day | If no single day is enough, all days are compared together. Hosts that still can't be compared are named in answers |
| RIR-003 "No results" hid a missing log | Only queries naming a log were checked for whether the host has it | Searches for network connections name the hosts with no Sysmon log |
| RIR-004 Findings were accepted without a briefing | The server showed that the briefing was missing but never enforced it | A finding was refused until a briefing was approved. Reversed later the same day |
| RIR-005 Rare services list was mostly noise | Computer accounts in Kerberos events were counted as services, and each Google updater version as a new one | Kerberos events are left out, and versions are grouped |
| RIR-006 File answers repeated themselves | Each timestamp was its own row, and `attrs` repeated the row's own fields | One row per file and moment, keeping every record's ref. Repeated fields are left out |
| RIR-007 A warning on every host | Ingest didn't recognise the checksum file that `process.sh` writes | That file is skipped |

**Result**

| | Before | After |
|---|---|---|
| Four cases used while fixing | 25 of 71 checks | 71 of 71 |
| Characters sent back, same cases | 214,062 | 165,037 |
| Four new cases | not run | 68 of 69 |

The one miss was correct: the attacker had cleared the only log holding that scheduled task. The scorer now skips that check (RIR-009).
A pass means the evidence can be found, not that a model would find it.

**Found:** RIR-028 to RIR-030, from comparing briefings with Valhuntir.

**To get these fixes on a case that is already loaded:** rebuild the containers, then reload it with `--replace`. RIR-002 and RIR-005 change what ingest writes.

## 25 December 2026: version 2

- RocketIR rebuilt in `v2/`: OpenSearch, ingest, an MCP server, a SIFT VM setup, briefings, evidence hashes, a skeptic agent, and Word and Excel reports.
- A code review listed the known gaps, now RIR-010 to RIR-024.
