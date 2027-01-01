# Issues

Technical descriptions. For plain words, see [issues-desc.md](issues-desc.md). For what changed and when, see [CHANGELOG.md](CHANGELOG.md).

Severity: **high** can lead to a wrong conclusion or an unsafe approval, **medium** misleads or wastes effort, **low** is a nuisance.

## Fixed

### RIR-001 Path searches with a drive letter miss records (high)

- **Seen:** `file_activity` with `C:\Windows\Temp\7za` returned `no_results`. `\Windows\Temp\7za` returned the file.
- **Cause:** `contains()` built a wildcard from the path as typed. Events store `C:\Windows\x`, the MFT and prefetch store `\Windows\x`, and BAM stores `\Device\HarddiskVolume3\Windows\x`.
- **Risk:** an agent copying a path from an event would conclude the file never existed.
- **Fix:** `in_path()` in `mcp/server.py` strips `C:`, `\\?\C:` and `\??\C:`. `run_query` runs the agent's query as written, so it warns instead, even when some rows match.
- **Side effect:** a search for `C:\x` also matches `D:\x`. The answer says so.
- **Test:** `test_silence_is_explained`

### RIR-002 Clock differences between hosts missed (high)

- **Seen:** WS-21 ran 1,092 seconds slow. All four workstations were listed as `unknown`, with no warning in answers.
- **Cause:** `between()` in `ingest/clock.py` needed three matching logon GUIDs on the same day. The test data also lacked the ticket event (4769) Windows writes for a workstation logon, see RIR-008.
- **Risk:** events from different hosts put in the wrong order.
- **Fix:** days are pooled when no single day is enough. `clock_notes()` names hosts that couldn't be compared.
- **Remaining limit:** a clock that changed during the period can be missed when days are pooled.
- **Test:** `test_between_hosts`

### RIR-003 "No results" didn't say the host has no network log (high)

- **Seen:** `search_events` for event 3 on FS01 said only `no_results`. FS01 has no Sysmon log.
- **Cause:** missing logs were only reported when a query named the channel.
- **Risk:** reading silence as proof that no data left.
- **Fix:** `no_network_log()` adds a note for event 3, any address search, and queries on destination fields.
- **Remaining limit:** it only checks that a Sysmon log exists, not that Sysmon was set to record connections. Windows Filtering Platform events (5156) aren't counted.
- **Test:** `test_silence_is_explained`

### RIR-004 Findings accepted with no briefing (closed: works as intended)

- **Seen:** `record_finding` saved a draft on a case with no approved briefing.
- **History:** first fixed by refusing such findings. The project owner decided against that on 26 December 2026, so the refusal was removed.
- **Now:** each finding records which briefing it was made under, or that there was none, and the report says so. Searching waits for the go-ahead on the evidence list instead.
- **Test:** `test_findings_need_no_briefing`

### RIR-005 `service_group` filled with noise (medium)

- **Seen:** 36 to 46 of the 37 to 48 rare services in each test case were noise.
- **Cause:** event 4769 has a `ServiceName` field that holds an account such as `WS-07$`. The version pattern in `ingest/groups.py` also needed a separator before the number, which `GoogleUpdaterService131.0.6395.67` lacks.
- **Fix:** events 4768 to 4771 get no `service_group`, and a version at the end of a service name becomes `{version}`.
- **Test:** `test_service_groups`

### RIR-006 Repeated data in file answers (low)

- **Seen:** one file came back as two rows for two timestamps at the same moment, and `attrs` repeated the name and path.
- **Cause:** plaso writes a record per timestamp, and rows were returned as stored.
- **Fix:** `merged()` joins them and keeps the other refs in `same_moment`. `tidy()` drops repeated `attrs`.
- **Remaining limit:** only the artifact tools merge rows. `total` still counts records, not files.
- **Test:** `test_same_moment_shown_once`

### RIR-007 `SHA256SUMS.txt` caused an "Ignored" warning on load (low)

- **Cause:** `ingest/hostmap.py` warned about every file it didn't recognise, including one `host/process.sh` writes.
- **Fix:** that name is skipped.

### RIR-008 Generated cases lacked a domain logon record (test data, medium)

- **Seen:** no clock comparison was possible for workstations in the first test case.
- **Cause:** `lab/make_case.py` wrote event 4624 for a workstation logon, but no matching 4769 on the domain controller.
- **Fix:** it writes both, with the same `LogonGuid`.

### RIR-009 The scorer marked correct answers as failures (test tool, medium)

- **Seen:** two logons and a scheduled task counted as missed, though the attacker had cleared the only log holding them. Rejected calls also counted as misses.
- **Cause:** `lab/score.py` didn't allow for cleared logs, and hid the server's errors.
- **Fix:** those checks are skipped, and a rejected call stops the run.

### RIR-028 A changed briefing wasn't announced (medium)

- **Cause:** `rir-brief` and `case.py briefing` saved the text without a message, so a running agent saw it only at its next `case_status`.
- **Fix:** every agent on the case gets a message from the investigator, announced on its next tool call.
- **Test:** `test_briefing`

### RIR-029 Findings didn't record their briefing (medium)

- **Fix:** `briefing_at` is stored with each version of a finding. The report adds a note if the briefing has changed since, or there was none.
- **Test:** `test_findings_need_no_briefing`

### RIR-031 Analysis could start before anyone checked the evidence (high)

- **Seen:** an agent could search as soon as one host was loaded. Nobody had to see what was missing or not loaded.
- **Cause:** nothing recorded the case description's gaps, the depth, or an agreement on the evidence.
- **Fix:** `start_case` saves the answers and builds the evidence list on the server. 16 tools that search, export or load refuse until an investigator says go.
- **Remaining limit:** files under `/evidence` on SIFT can still be read directly. Only the agent's rules stop that.
- **Test:** `test_case_start`

### RIR-032 The stand-in database rejected a valid sort (test tool, low)

- **Cause:** `ingest/tests/stub.py` accepted an aggregation `order` only as a list. OpenSearch also takes a single object.
- **Fix:** it takes both.

### RIR-024 Too little room on the smallest local models (medium)

- **Seen:** at the 32,768-token Ollama minimum, rules and tools took about a third of the context.
- **Fix:** the minimum is now 65,536. RocketIR is aimed at larger models, so rules are no longer cut to fit small ones.

### RIR-033 Big conclusions and changes of direction needed no approval (high)

- **Seen:** an agent could call a host clean, name the root cause or change direction without asking.
- **Cause:** the rules asked for a stop only when a person would be named.
- **Fix:** `ask_approval` covers nine decisions and pauses the agent's searches until a person answers. `big_conclusions` must be stated on every finding.
- **Remaining limit:** the server can't tell that an agent changed direction without asking. Wording that sounds like an unmarked conclusion is flagged, not blocked.
- **Test:** `test_big_decisions_need_a_yes`

### RIR-034 Agents could work around a broken tool (high)

- **Cause:** a failed search returned only the error's type, and nothing stopped the next call.
- **Fix:** the exact error goes to the investigator, and that agent's searches pause until they say it is fixed.
- **Remaining limit:** the agent's shell still works during a pause. Only its rules stop it there.
- **Test:** `test_broken_tool_pauses`

### RIR-035 A cited record didn't prove an agent had read it (medium)

- **Cause:** the server checked that a record existed, not that any search had shown it. The original wasn't kept with the finding.
- **Fix:** the server attaches the audit ID and the original, and refuses records nobody was shown.
- **Test:** `test_proof`

### RIR-036 Reasoning was lost in long sessions (medium)

- **Cause:** the rules told agents to read `notes.md` but never to write it.
- **Fix:** `forensic_reasoning.md`, written by the server.
- **Test:** `test_reasoning`

### RIR-037 Facts and guesses shared one confidence rating (medium)

- **Fix:** each claim is marked recorded, indicated or inferred. High confidence needs a recorded claim, and medium or high needs a search that could have disproved it.
- **Remaining limit:** the server checks that a label has what it needs, not that the label is right. That is the skeptic's job.
- **Test:** `test_proof`

### RIR-038 The stand-in database had no "before" or "after" filter (test tool, low)

- **Cause:** `ingest/tests/stub.py` knew only "at or before" and "at or after", and crashed on the others.
- **Fix:** it knows all four.

### RIR-040 A case couldn't start from an existing index (medium)

- **Seen:** the server reads only indexes its own ingest made. An index from psort or Timesketch couldn't be used, even with the evidence files in place.
- **Cause:** searches depend on RocketIR's field names, a manifest for each host and a case-only index name.
- **Fix:** `use_index` and `case.py use-index` copy the records in through the normal ingest code, after a person approves (`ingest/existing.py`).
- **Checked:** 41,194 records from six machines in one index gave the same records, logs and clocks as the normal route.
- **Remaining limit:** it can't tell what the earlier processing left out.
- **Test:** `test_existing_index`

### RIR-046 Two loads at once lost a host (high)

- **Seen:** with two ingests overlapping, the host that finished first went back to `not_ingested` although its records were indexed. With eight at once, only one or two of eight stayed ready.
- **Cause:** `run()` in `ingest/ingest.py` read `manifest.json` once at the start and wrote its own copy back at each step.
- **Risk:** the agent is told a host was never loaded, or an investigator loads it again.
- **Fix:** `change()` locks the file and rereads it before every write, and `ingest/existing.py` uses the same function. `only_loader()` also stops two runs loading the same host at once. Its lock ends with the process, so a crash can't block a rerun.
- **Remaining limit:** the locks work between containers on one machine, not on a shared network folder.
- **Test:** `test_two_loads_at_once`, `test_existing_index_beside_a_load`

### RIR-020 No record of tokens or cost, and no limit (medium)

- **Fix:** `sift/spending.py`, run by `call-log.py`, counts every model reply from the session files Claude Code writes, with list prices from `prices.json`. Each line of the call log carries the run's totals, and `case.py usage` and the report show them. `rir-case start --limit` sets a limit per case, 25 dollars unless you say otherwise. At 90% only writing up is allowed. At the limit the session ends.
- **Found while testing:** refusing calls at the limit wasn't enough. The model answered each refusal, which cost more, so the hook now ends the session.
- **Remaining limit:** it can go over by the reply or two already under way. An agent that starts another copy of Claude Code from its shell isn't counted (RIR-053). Prices are list prices and need updating by hand.
- **Test:** `sift/tests/test_spending.py`, and an end-to-end run with the real Claude Code and a scripted model

### RIR-048 Findings didn't say which model wrote them (medium)

- **Fix:** model and effort are set per agent (`--model anthropic:NAME`, `--effort`) and logged with every call. The report matches each finding to the call that wrote it and names the model and effort.
- **Test:** `test_report`

### RIR-030 Nothing checked that every question and host was finished (high)

- **Fix:** `records.checklist()` builds the list from the briefing and the evidence, and `close_item` closes each entry. An answer needs a finding, "no sign" needs a logged search, and a host needs a search of that host alone. The report and the summary are refused while anything is open. `--interim` writes one that says so, and `case.py checklist --skip` lets a person close an item.
- **Remaining limit:** it proves the agent looked, not that it looked well.
- **Test:** `test_checklist`, `test_report`

### RIR-057 A declined finding could still answer a question (high)

- **Problem:** `records.checklist` never looked at decisions, so an item closed as "answered" stayed closed after a person declined the finding it rested on, and the report could go out.
- **Fix:** an item is open again as soon as a finding it cites is declined, and says which finding and who declined it.
- **Test:** `test_cloudtrail_case` in `mcp/tests`. It fails with the old code.

### RIR-058 Files past the first 2,000 were left off the evidence list (high)

- **Problem:** `loader.notice_files` read the first 2,000 paths and dropped the rest silently. `case_status` also cut its list at 100.
- **Fix:** every file is listed. Over 50 unread files are grouped by top folder, with the number and size of each group. A file that failed its hash check keeps its own row.
- **Test:** `test_more_than_two_thousand_files` with 2,600 files.

### RIR-059 CloudTrail loaded without a searchable IP, or not at all (high)

- **Problem:** AWS writes service names where an IP address goes, which made the loader refuse the field. `lookup-events` output wasn't read.
- **Fix:** `ingest/cloudtrail.py`, used through `try_log_format` with kind `cloudtrail`. IP addresses go in `src_ip` and services in `cloud_via`.
- **Also:** repeats removed by event ID, one piece of evidence for each account, digest files used to find missing and changed files, signatures checked when the public keys are supplied.
- **Test:** `ingest/tests/test_cloudtrail.py`. The signed text matches the one in AWS's own command line tool.

### RIR-062 A small hostile JSON file could use up all memory (high)

- **Problem:** JSON nested 100,000 levels deep (100 KB) made the reader use many GB, and the machine killed the process. Any JSON log could do it. Found while testing RIR-059.
- **Fix:** nesting is measured before parsing, and anything deeper than 200 levels is refused with a reason.
- **Test:** `test_hostile_nesting` in `ingest/tests/test_more.py`.

### RIR-060 No AWS searches or playbooks (medium)

- **Fix:** `mcp/cloudwork.py` and two tools for all three clouds. `cloud_activity` shows changes and whether each was undone, refused calls, first-seen values, and a timeline. `follow_access` traces a key, token or identity up to what made it and down through what it made. Six cloud playbooks and `sift/guides/cloud-logs.md`.
- **Found by testing on logs we didn't write** (Stratus Red Team in a lab AWS account): snapshots weren't matched to their deletion, bucket policies were filed as permissions, and console logins, opened firewalls and trust anchors weren't sorted. All fixed.
- **Remaining limit:** in Entra audit logs the link from a person to a secret they planted rests on the same user and address, because the log doesn't name the token. The answer says so.
- **Test:** `mcp/tests/test_cloud.py`, and `test_cloudtrail_case`, which also runs every call in the cloud playbooks.

### RIR-061 Nothing looked for AI attack tools (medium)

- **Fix:** `automation_signs` answers `named_tool`, `automated` or `cant_tell`, with the evidence. Marks are in `mcp/ai_marks.json`, each with a source.
- **Rules:** speed alone never names a tool. A name needs two kinds of mark, the mark on three or more kinds of call, or a mark plus two separate attack patterns within an hour. It never says an AI was in control.
- **Found while testing:** with a looser rule, one stray mark on the same address as a normal audit tool was named as ARTEX.
- **Test:** `test_automation`, `test_weak_support_never_names_a_tool`

### RIR-063 and RIR-064 No Azure or Google Cloud reader (medium)

- **Fix:** `ingest/clouds.py`, kinds `azure` and `gcp`, on the same base as CloudTrail. Azure: storage exports, `az` output, Entra and Graph downloads, split by subscription and tenant. Google Cloud: bucket exports and `gcloud logging read --format=json`, by project, folder or organization. Each says which kinds of log are missing.
- **Checked against:** the parser test samples in Elastic's public integrations, read but not copied here.
- **Remaining limit:** neither cloud signs its exports, so changed or missing files can't be proved.
- **Test:** `ingest/tests/test_clouds.py`

### RIR-066 Outdated ATT&CK numbers in the playbooks (low)

- **Problem:** ATT&CK 19 replaced T1562 and T1070.001. Two older playbooks still used them.
- **Fix:** T1685 and T1685.005. All playbook numbers were checked against ATT&CK 20.2.

### RIR-067 CloudTrail records without an event ID were skipped (medium)

- **Problem:** records in the oldest CloudTrail format have no `eventID`. A file of them stayed on the unread list, and mixed ones counted as unreadable.
- **Fix:** their content is used as the ID.
- **Test:** `test_three_clouds_in_one_folder`

### RIR-052 No tests ran on GitHub (low)

- **Fix:** `.github/workflows/tests.yml` runs every unit test, every playbook call and 30 new random cloud cases on each push.

### RIR-070 One automation answer for the whole case (high)

- **Seen:** 38 of 40 random harmless cases came back `automated`, and so did an attack that left no sign.
- **Fix:** `mcp/autosigns.py` groups signs that share an address or key into actors, and judges each. Each says whether it names itself as a normal tool, and whether it is new. Two signs were added: one key used from many addresses, and dry-run permission tests spread over an hour.
- **Remaining limit:** an attacker who changes the marks, goes slowly, changes address and avoids odd calls leaves nothing to find. The answer says so.
- **Test:** `test_answers_for_each_actor`, `test_random_cases`

### RIR-071 A harmless case could be blamed on a tool (high)

- **Seen:** 2 of 40 harmless cases were named as ARTEX.
- **Fix:** only marks support a name: two kinds of mark, or one on three kinds of call. Marks from different addresses count together only if at least one is more than a web request. When every mark is a web request, the answer says that shows a visit, not a break-in.
- **Test:** `test_random_cases`, `test_weak_support_never_names_a_tool`

### RIR-072 Many cloud changes were only counted (high)

- **Fix:** `mcp/cloudkinds.py` covers far more actions, checked with `lab/check_kinds.py`. Every change on no list is named in `not_sorted`, rarest first.
- **Remaining limit:** the list was tuned on the same public rules it is scored on, so expect a lower share on actions no rule covers.
- **Test:** `test_kinds`, `test_unsorted_changes_are_named`

### RIR-073 A stolen server role reading files was missed (high)

- **Fix:** `server_keys()` flags a server's credentials used from a second address, from an address people work from, or by a desktop program. `data_reads` lists who read files, new addresses first.
- **Checked on:** the public data set that showed the problem. Its addresses are all masked as one, so only the desktop program is real evidence there.
- **Remaining limit:** AWS servers only. Functions, containers, Azure and Google Cloud aren't covered. A thief working from the server itself looks normal.
- **Test:** `test_server_credentials_used_elsewhere`

### RIR-074 Common cloud exports were refused (high)

- **Fix:** `ingest/exports.py` takes the original out of a wrapper, or puts a rewritten record's columns back under the cloud's own names. Rewritten records are marked `cloud_export`, and lose to the original when both are present (AWS only; the other clouds have no shared ID).
- **Safety:** YAML anchors, tags and deep nesting are refused, and a name can't break out of an Athena struct.
- **Checked on:** Elastic's own output from its public test files, for all three clouds. The other formats are rebuilt from documentation, not real exports.
- **Remaining limit:** no Parquet or Avro.
- **Test:** `ingest/tests/test_exports.py`

### RIR-082 Setup told you to run a command that fails (low)

- **Seen:** `docker compose up -d --build`, copied from the last line of `setup-host.sh`, stopped with `open .env: permission denied`.
- **Cause:** setup runs as root and writes `.env` with mode 600, so Compose needs root too. The script's message, and several others, left out `sudo`.
- **Fix:** every printed or documented `docker compose` command now starts with `sudo`. `.env` stays readable by root only, because it holds the passwords.
- **Test:** none

### RIR-083 OpenSearch had no memory limit (low)

- **Seen:** the heap was set to 4 GB, but the container itself had no limit on a host with 11 GB.
- **Fix:** `mem_limit` in `compose.yaml`, 8 GB unless `OPENSEARCH_MEM_LIMIT` is set in `.env`.
- **Test:** none

### RIR-084 The E01 package in the README can't be installed next to GIFT packages (low)

- **Seen:** `apt install ewf-tools` stopped with unmet dependencies on an Ubuntu 24.04 host that has the GIFT PPA.
- **Cause:** `ewf-tools` needs Ubuntu's `libewf2`, which conflicts with GIFT's `libewf`.
- **Fix:** the guide names `libewf-tools`, GIFT's own package, for such hosts. It has `ewfverify` too. `case.py` names both.
- **Test:** none

### RIR-085 A record with a very long value was refused (high)

- **Seen:** `check` failed on OpenSearch 3.5.0: `DocValuesField "proc_cmd" is too large, must be <= 32766`.
- **Cause:** `wildcard` fields keep doc values by default there, and one value over the limit refuses the whole record.
- **Risk:** the load is marked failed, and the record left out can be the one that matters, such as a long encoded PowerShell command.
- **Fix:** `doc_values` is off for every `wildcard` field in `mapping.json`. Nothing counts or sorts by them. `ensure_index()` now adds only new fields, because OpenSearch won't change this on an existing index.
- **Remaining limit:** an index made before this fix still refuses such records.
- **Test:** `LongValues` in `ingest/tests/test_more.py`, and `check`

### RIR-086 Counts by `win.` and `log.` fields were wrong (high)

- **Seen:** on OpenSearch 3.5.0, `terms` on `win.LogonType` gave no buckets, and `cardinality` gave 4 where the answer was 2. Neither gave an error.
- **Cause:** counting by a part of a `flat_object` field doesn't work there. Searching does.
- **Risk:** an agent reads an empty count as "it never happened".
- **Fix:** `ownquery.py` refuses to count or sort by them. It suggests `filters` with a term query for each value, or `export_dataset`.
- **Test:** `test_own_queries`, and `check`

### RIR-087 One unusual character could lock up a case (high)

- **Seen:** after a lead containing U+2028 was saved, `list_leads` and `case_status` failed on every call.
- **Cause:** board files were written with the character as it is and read with `splitlines()`, which also breaks there. The loader read its requests the same way, so one such request would have stopped every later load.
- **Risk:** an attacker can put the character in a file name, and an agent copies it into the board.
- **Fix:** `records.read_lines()` and `loader.entries()` split only on `\n`. `records.append()` writes such characters escaped. Files already written this way can be read again.
- **Test:** `test_odd_characters_and_half_written_entries`

### RIR-088 Long wildcard searches could crash OpenSearch (high)

- **Seen:** 16 `run_query` calls with a 5,000-star wildcard ran a 1 GB heap out of memory. OpenSearch restarted, and agents on another case were paused.
- **Fix:** at most 1,000 characters in a pattern and 100 wildcards in a query. Each agent runs at most 4 searches at once; the rest wait their turn.
- **Checked on:** 64 of the heaviest queries still allowed, sent together by 8 agents for 15 seconds. No crash.
- **Remaining limit:** another case's search took up to 6.7 seconds during that. See RIR-099.
- **Test:** `test_costly_patterns_are_refused`, `test_one_agent_searches_a_few_at_a_time`

### RIR-089 A misspelled filter was ignored (high)

- **Seen:** `logons {"host": "WS-07.plaso"}` returned the sign-ins of every host, with status `ok`.
- **Cause:** the MCP library drops arguments it doesn't know.
- **Risk:** an agent believes it searched one host.
- **Fix:** `check_call` in `server.py` refuses them, lists the right names, and the refusal is in the audit log. Objects inside arguments, such as a log format or a claim, are checked too.
- **Test:** `test_unknown_arguments_are_refused`

### RIR-090 Start requests at the same moment collided (high)

- **Seen:** of eight `start_case` calls sent together, six were left waiting and one failed on half-written JSON.
- **Fix:** `start_case` and `ask_approval` check and write under one lock. Readers leave out an entry that is still being written.
- **Test:** `test_only_one_start_waits`, `test_odd_characters_and_half_written_entries`

### RIR-091 Half an entry in a log blocked new findings (medium)

- **Seen:** with half a line at the end of `mcp.jsonl`, as a full disk or power cut leaves, `record_finding` failed until someone repaired the file.
- **Fix:** the next write closes that line and marks it as cut short. The half entry stays as it was. `case.py health` reports it. Any other damage still raises an error.
- **Test:** `test_a_cut_short_entry_is_marked_and_skipped`

### RIR-092 Ordinary mistakes paused an agent (medium)

- **Seen:** a bad IP address, a date such as `tomorrow`, a huge event ID or an overlong run id counted as a broken tool, and the agent waited for a person.
- **Fix:** a value OpenSearch refuses gives `refused`, with the reason. Connection and server errors still pause.
- **Test:** `test_mistakes_do_not_stop_an_agent`

### RIR-093 After an outage, every agent had to be released by hand (medium)

- **Fix:** saying one is fixed releases every agent on the case that a connection or server error stopped. Other broken tools stay paused.
- **Remaining limit:** each case needs its own answer.
- **Test:** `test_one_answer_ends_an_outage`

### RIR-094 The investigator's routes didn't check the host name (low)

- **Seen:** `/decisions`, `/answers` and `/texts` accepted a wrong Host or Origin header. A valid key was still needed.
- **Fix:** `policy.Gate` checks every route.
- **Test:** `test_front_door`

### RIR-095 Refused sign-ins weren't kept (low)

- **Seen:** they were only in the container's own log, which is lost when the container is made again.
- **Fix:** `/srv/rir/audit/refused-sign-ins.jsonl` holds the time, machine, route and reason, never the token. At most 1,000 an hour are written.
- **Test:** `test_front_door`

### RIR-096 The server's certificate couldn't be renewed (medium)

- **Seen in the code:** it lasts 397 days. Running setup again kept the old one, so every agent would have lost the server on the same day. Deleting it made a new CA as well, which every agent machine would have needed.
- **Fix:** `setup-host.sh` renews it in its last 60 days with the same CA. A new CA lasts 10 years. `case.py health` warns 60 days ahead.
- **Remaining limit:** a CA made before this fix lasts 825 days.
- **Test:** none. Checked by running those lines of the script with a certificate that had 30 days left

### RIR-097 The server kept one reusable connection to OpenSearch (low)

- **Seen:** 923 "connection pool is full" warnings during the load test.
- **Fix:** it keeps up to 20.
- **Test:** none

### RIR-023 The case board slowed with size (medium)

- **Seen:** 1.8 seconds a read at 500 decided findings, about 2 minutes at 3,000.
- **Cause:** every decided finding was checked by reading the whole file again. The investigator's list also ran where it held up every agent.
- **Fix:** the file is read once: 0.06 seconds at 500, 0.42 at 3,000. The list runs in its own thread.
- **Test:** none

### RIR-101 A very long user name or field name still blocked a load (high)

- **Seen:** RIR-085 covered `wildcard` fields only. A 40,000-character user name, or a `win.` field with a 9,000-character name, still got the record refused, and one refused record fails the whole host.
- **Fix:** `keyword` values over 8,191 characters are kept and shown, but not indexed. Field names over 150 characters are shortened, with a hash.
- **Remaining limit:** a case made before this keeps the old limit until it is made again.
- **Test:** `test_long_names_never_refuse_a_record`. The stand-in now enforces both limits.

### RIR-102 Docker looked for our images on Docker Hub (medium)

- **Seen:** the first start printed `pull access denied` for `rocketir/ingest` and `rocketir/mcp`, then built them anyway.
- **Risk:** nobody holds those names for us. If someone published images under them, a first start could have fetched theirs.
- **Fix:** `pull_policy: never` on every image we build ourselves.
- **Test:** started from no images, with and without `--build`

### RIR-103 An agent could open a port that others could reach (medium)

- **Seen:** a listener started inside the agent's space answered a connection from outside it, on Ubuntu 24.04.
- **Cause:** `SocketBindDeny=any` in `rir-enter` needs systemd built with `BPF_FRAMEWORK`. Ubuntu 24.04 (systemd 255) is built without it and ignores the setting without a word.
- **Fix:** the firewall accepts only connections the agent opened itself (`ct direction original`), so replies from a listener are dropped.
- **Test:** `lab/test_agent_vm.sh`, before and after

### RIR-104 After a restart the agent saw an empty evidence folder (high)

- **Seen:** `/evidence` and `/exports` weren't mounted after a restart, and the model's firewall rule was gone. Stopping and starting the agent didn't mount them again, because the case still counted as open.
- **Risk:** an agent could report that a file or a whole host has nothing in it.
- **Fix:** `rir-case resume`, run at boot by `rir-resume.service`. `rir-case start` mounts what is missing, and `rir-enter` refuses to start without both folders.
- **Test:** by hand, with a restart in the middle of a case

### RIR-105 A teammate could support a finding without opening its records (medium)

- **Seen:** `review_finding` accepted a record that only the finding's author had opened. A supporting review counts toward confirmation.
- **Fix:** the reviewing agent must have been shown each cited record itself.
- **Test:** `test_findings`

### RIR-106 A script out of memory ended the whole agent (medium)

- **Cause:** systemd stops the whole service when one of its programs is killed for memory, unless told otherwise. Loading 8 million events into a Python list is enough.
- **Fix:** `OOMPolicy=continue` in `rir-enter`.
- **Not confirmed:** the test machine here can't enforce memory limits. Try it on a real VM.

### RIR-111 An agent could run a program taken from the evidence (high)

- **Seen:** a program copied into the workspace, home folder or `/tmp` ran. The evidence share itself was already `noexec`, but a copy wasn't.
- **Limits already in place:** no root, no network beyond the server and the model, and system folders are read-only.
- **Fix:** `NoExecPaths` in `rir-enter` for every folder the agent can write to. Scripts still run through `python3` and `bash`.
- **Remaining limit:** a script written to load a program straight into memory could get around this. It would still have no root and no network.
- **Test:** `lab/test_agent_vm.sh`. Claude Code finished a 12-step scripted session with it on.

### RIR-113 An agent had nowhere agreed to work on copies, and its investigator couldn't see its files (medium)

- **Seen:** when planning a comparison of agents on OpenSearch, `.plaso` and `.E01`. The rules forbade copying an image, the workspace was closed to the investigator, and each case had its own evidence share.
- **Fix:** `case.py agent --source` shares a folder with that machine for as long as an agent there is live, and `rir-case start --source` mounts it read-only at `/source`. After a restart it is mounted again, and an agent won't start without it. The workspace has set folders, a link in the investigator's home, and read access for them alone.
- **Remaining limits:** files in `/source` aren't registered or hashed by the server, and every agent given it sees all of it. Copies are limited only by the agent's rules, not by a quota. A share outlives a key that runs out until the next `agent` or `shut-off`; `health` reports it.
- **Test:** `test_a_source_folder_is_shared_only_while_its_agents_are_live`. The SIFT side was checked in an Ubuntu 24.04 container with mounts and the firewall faked, including a hostile link left in the workspace

### RIR-115 The agent stopped when its terminal closed (medium)

- **Seen:** asked for by the investigator. A dropped SSH connection or a closed window ended a long investigation, and `rir` refused to join an agent that was running elsewhere.
- **Fix:** `rir` opens a tmux session under the investigator's own login, around the locked-down agent, so the agent can't reach tmux and its limits are the same. `rir` again attaches to it and lets go of the old terminal. Problems are shown before tmux opens, and a crash stays on screen. Text from evidence can't set the clipboard through tmux.
- **Remaining limits:** a restart of the machine still ends the agent; `rir --continue` picks up its last conversation. tmux ends at logout if an administrator set `KillUserProcesses=yes`, which Ubuntu and Debian don't.
- **Test:** `lab/test_rir_tmux.sh`, on Ubuntu 24.04 and 22.04 and Debian 12, with a stand-in for the agent. Not yet tried with Claude Code on a real agent machine

### RIR-126 An output the investigator liked couldn't be repeated in another case (medium, added)

- **Seen:** asked for by the investigator. Claude Code's skills were denied in the managed settings, so a good format had to be described again each time.
- **Fix:** the `Skill` tool is allowed, but `strictPluginOnlyCustomization` limits it to skills in `/etc/claude-code/.claude/skills`, which only root can write. Skills in the agent's workspace or home are ignored. Bundled skills and shell commands inside skills are off. `rir-skill check` refuses case numbers, addresses, hashes, dates, computer names, hidden characters, and front matter other than name and description. `sudo rir-skill add` opens each file once without following links, shows all of it, and asks.
- **Why a person decides:** an agent writes the draft after reading an attacker's text. A skill is followed in later cases, so a planted instruction could outlive its case.
- **Remaining limits:** the check can't recognise people's or companies' names, or judge the steps. A restored snapshot loses added skills unless they were copied to `sift/skills`. Codex doesn't load them, but can read the files.
- **Test:** `test_only_a_clean_approved_skill_is_installed`, `test_our_own_skills_pass_and_agents_cannot_load_their_drafts`. Checked with Claude Code 2.1.352 that a skill in the workspace isn't listed

### RIR-125 No timeline with the raw events behind it (medium, added)

- **Seen:** asked for by the investigator. The report's workbook has a timeline, but it is made on the host at the end, without raw events.
- **Fix:** `rir-timeline build` on the agent machine. The agent gives a record, a description, confirmed or suspected, and a finding. The tool reads the record from the server with `get_record`, or from the `.plaso` file, and fills in the time, data type and raw event. Addresses, paths, file names, hashes and event numbers in a confirmed description must be in that record, also after decoding base64. Findings must exist. `rir-timeline check` reads every record again and compares it with the workbook. Needs no Excel library.
- **Remaining limits:** the tool compares values, not meaning. A row can name the right file and still claim too much, so the `timeline-check` skill has the agent read every row. A raw event over 32,000 characters is cut in the sheet, with its full SHA-256 in Sources. A server record over 30,000 characters can't be used.
- **Test:** `test_timeline_copies_the_raw_event_and_refuses_what_it_does_not_say`

### RIR-124 case_status and search answers repeated themselves (medium, fixed, not yet tried by a real agent)

- **Seen:** taking in and re-reading text was 73% of the cost of 13 test runs. `case_status` was 38 to 57 KB, mostly counts of every Windows event log. Search answers carried the same host warnings every time, and the same host, source and event ID on every row.
- **Fix:** `case_status` gives each host's state, main logs, missing logs, and artifacts with no records. With `host` it gives everything about one. Above 12 hosts the log dates are left out too. `run_query` gives a value once if five or more rows all have it, leaves out fields Windows wrote as a dash, and shortens plaso's text when the event's own fields are shown. Standing warnings come in full the first time and every 15 answers, with one line in between.
- **Measured:** on a real case `case_status` went from 38 KB to about 6. Replaying 187 real answers, `run_query` text was 14% shorter. The effect on a whole run hasn't been measured.
- **Not done:** a lower limit on script output. An agent that needs the cut part has to ask again, and that costs about as much as it saves. The rules now ask for counts and at most about 20 rows.
- **Test:** `test_case_status_stays_short`, `test_answers_say_things_once`, `test_status_shows_gaps`

### RIR-123 Every agent wrote its own converter for .plaso files (medium, fixed, not yet tried by a real agent)

- **Seen:** in all six plaso runs. Each agent spent its first steps writing and waiting for a converter, each a little different, and then a search script on top.
- **Fix:** `rir-plaso` on the agent machine. `build` indexes every `.plaso` file once, checks that no record or time was lost, and records the source's SHA-256. `search`, `types`, `get` and `persistence` answer from it. Agents can also read the SQLite file from their own scripts.
- **Measured:** two real files of 629 and 672 MB took 69 seconds together and about 190 MB of memory. Searches took 0.1 to 2 seconds, and `persistence` 3 to 5. Six files from a made-up case were also read without a problem.
- **Remaining limits:** each agent builds its own index, so that no agent relies on a file another one could change. Newer plaso storage formats stop with a message instead of being guessed at.
- **Test:** `Plaso.test_build_search_and_persistence`

### RIR-122 persistence_changes couldn't show a new service or any registry task (high, fixed, not yet tried by a real agent)

- **Seen:** while finding out why agents never used it. It listed the oldest entries first, 25 by default. On the real domain controller that meant 25 of 819 service entries from Windows' own installation, never the attacker's. It also looked for scheduled tasks under a record name that doesn't exist, so it found none in the registry.
- **Fix:** `persistence_check` replaces it and is loaded from the start. One call checks 14 places on one host: services, Run keys, tasks, startup folders, Winlogon, logon scripts, program hijacks, loaded DLLs, WMI, accounts and remote access. Each says `entries`, `no_entries` or `could_not_check`. Newest entries come first and copies are shown once. `rir-plaso persistence` uses the same list, `mcp/persistence.json`.
- **Checked:** the same queries on the real index and on the `.plaso` files gave the same entries. The attacker's service is the first one shown on both machines, and the `Run` value is there on both.
- **Remaining limits:** Windows only. It lists entries and doesn't judge them. If the attack is older than later changes, set `start` and `end`. It names what it doesn't cover, such as COM objects and the WMI repository. A task's command still has to be read from its file.
- **Test:** `test_persistence_check_covers_every_place`, `test_persistence_entries_from_the_registry`

### RIR-121 Large exports failed after 60 seconds (high, fixed, not yet tried by a real agent)

- **Seen:** on 31 December 2026, four times in two Opus 5.6 runs. Claude Code gives up on a call after 60 seconds. The server writes about 4,000 records a second, so anything over roughly 240,000 failed, though the limit is 2 million. The agents got "The operation timed out." and read the disk images directly instead.
- **Fix:** `export_dataset` writes in the background. If it isn't done in 20 seconds (`RIR_EXPORT_WAIT`), it returns `running` with an `export_id`, and `get_export` collects the file. An agent can have three going at once. The row count and hash are checked as before, and an unfinished file is never shown.
- **Remaining limits:** a restart of the server loses an export that is still being written; the agent is told to start it again. Other slow tools still wait in the foreground.
- **Test:** `test_a_large_export_goes_on_in_the_background`, `test_a_failed_background_export_says_so`, `test_export_is_exact`

### RIR-120 Case memory was filled too late, and refused good checks (medium, fixed, not yet tried by a real agent)

- **Seen:** on 31 December 2026, in four runs with memory. Both plaso runs saved nothing in the first half of their work. 34 of 75 checks were refused, mostly because one script printed both the search and a known normal entry. Each entry took its own call, so one run made 156 calls against 72 without memory. Where the runs can be compared, memory cost 20 to 45% more, and the answers were no better.
- **Fix:** `remember_event` and `remember_check` take a list, and check each entry on its own. A search or script can be its own control, with `control_shown` copied from its output. `call-log.py` counts commands and, through the hook, reminds the agent after every 12 without saving.
- **Since then:** case memory is off unless the host sets `RIR_CASE_MEMORY=on`, because these runs didn't show that it helps. Its rules now come from the server, so agent machines need no change either way.
- **Remaining limits:** the server can't judge whether `control_shown` comes from the same part of a script as the search. The reminder is advice. It doesn't reach Codex, which has no hook. Whether memory helps a new session take over hasn't been measured.
- **Test:** `test_one_search_can_be_its_own_control`, `test_memory_saves_many_at_once`, `test_scripts_without_saving_get_a_reminder`, `test_the_hook_passes_a_reminder_on_and_still_blocks`

### RIR-119 The server tests only worked in 2026 (medium, fixed)

- **Seen:** at midnight UTC on 1 January 2027. `case.py` rightly numbered new cases `ir-2027-…`, but the tests looked for `ir-2026-0001`, so all of them failed. GitHub's tests would have failed on any push.
- **Fix:** the tests take the year from the clock. RocketIR itself was not affected.

### RIR-118 Agents were asked for more payload detail than a case needs (medium, rule added, not yet tried by a real agent)

- **Seen:** on 31 December 2026 the model's own safeguards stopped two Sonnet 5.6 runs, one of them while it was starting its report. The comparison prompt said "decode anything encoded", and the PowerShell playbook asked what a command did "once decoded". The stop gives no reason, so a link to payload detail is likely, not proven.
- **Fix:** the agent rules, three playbooks, the skeptic, the server's instructions and the comparison prompt now ask for a brief mention: location, size, hash and what starts it. If a reply is stopped, agents don't retry or reword it.
- **Remaining limits:** these are instructions, not something the server can enforce. A stop can still happen. An address that exists only inside a payload is no longer found: in the plaso-only runs that was the only source of the control server's address. The run comparison still doesn't show that a reply was stopped.

### RIR-117 No shared memory of what was seen, checked and believed (high, built, not yet tried by a real agent)

- **Seen:** in the test runs of 31 December 2026. A run stopped before its write-up left no answers. Agents took a cut-off list as proof that nothing was there. `case_status` returned eight long reasoning entries, and nothing held observations, empty searches or competing theories.
- **Fix:** `mcp/casememory.py` keeps events, checks and theories in `findings/<case>/memory.jsonl`, append-only. Five tools: `recall`, `remember_event`, `remember_check`, `remember_theory`, `withdraw_memory`. The server takes an event's time and host from its record, refuses "nothing" from a cut-off or failed search, and marks it unproven without a control. A withdrawn entry flags the theories that rested on it. People read `exports/<case>/case_memory.md`.
- **Remaining limits:** agents can still skip it. Reminders come only with the server's own search tools, not in a file-only run. For scripts, the server checks that the words were printed, not that the script is right, and the time is the agent's. It can't judge whether a control is a good one. The report doesn't use the memory yet. `case_status` is still long.
- **Test:** `test_memory_events`, `test_memory_checks`, `test_memory_theories`, `test_memory_without_a_loaded_index` and `test_memory_stays_short` (3,000 events)

### RIR-116 Agents reported "no Run key" when there was one (medium, prompt changed, not yet confirmed)

- **Seen:** in test runs on 31 December 2026. Two of three finished runs said, one with high confidence, that no Run entry pointed to the malware. One agent's output was cut short and it searched the saved copy for one machine only. The other's script hid programs signed by Microsoft, and the entry starts PowerShell. Neither OpenSearch run called `persistence_changes`.
- **Fix:** `comparison/prompt.md` now lists the places to check on each machine, asks for the full command, and wants a search proven on a known normal entry before "not found". It also asks for one timeline by phase: initial access, malicious activity, persistence and exfiltration.
- **Remaining limits:** this is only the comparison prompt. The built-in rules and the server don't require any of it. Runs made with the old prompt aren't like for like with runs made with the new one.
- **Test:** none yet. The next runs use it

### RIR-114 Runs couldn't be compared (medium)

- **Seen:** when planning runs of one investigation on OpenSearch, `.plaso` and `.E01`. Tokens and cost were kept, but not how much text each command returned, why a call failed, or how a run worked. Nothing showed runs side by side, and a second run on the same case could read the first one's findings.
- **Fix:** the call log adds `output_bytes` and `error` to finished calls. `case.py compare` reads the logs already on the host. `case.py new-run` opens a separate case from hard links, so it takes no extra space on the same disk.
- **Remaining limits:** `output_bytes` is what the tool returned, before the agent's program shortens a long answer, so it can be more than the model read. Runs from before this change show "not recorded". Time in tools adds up calls that ran at the same time. Whether answers are right is for a person to judge.
- **Test:** `test_runs_are_set_up_and_compared` and `test_output_size_and_errors_are_noted`. Not yet tried with a real agent

### RIR-112 No way to give an agent a tool it needs (medium)

- **Seen:** an agent has no internet and no `sudo`, and its rules didn't say how to ask.
- **Fix:** it asks with `ask_investigator`, and an administrator runs `rir-case install`, which shows what changes and asks first. Python packages must be ready-built, so no package code runs as root during the install.
- **Still planned:** a yes in `rir-ok` that starts the install, and a record of name, version and hash with the case. Today the install is only in the machine's own log.
- **Difference from the first plan:** that allowed signed Ubuntu or Debian packages only. Python packages from PyPI are allowed too, because the event log and registry parsers tried came from there.
- **Test:** none kept. Checked as for RIR-113

## Open

**Several agents are now the goal (project owner, 31 December 2026).** This replaces "single user first" of 26 December. RIR-011, RIR-012, RIR-013, RIR-014, RIR-017 and RIR-049 move up. Sign-in and a web page (RIR-010, RIR-016, RIR-045) come last.

### From the multi-agent and large-data test, 31 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-107 | medium | A misspelled event field, such as `win.LogonTyp`, is accepted by `run_query` and returns `no_results`, which reads like evidence that nothing happened | Check `win.` and `log.` names against the index |
| RIR-108 | high | An idle agent doesn't see a teammate's message until its investigator types something | A way to wake a waiting agent, with a limit on back-and-forth |
| RIR-109 | medium | `export_dataset` stops at 2 million rows, and exports are JSONL. A plain Python pass over 8 million events took 32 seconds; DuckDB took 6 on the same file, and under a second once it was packed to Parquet | Compressed exports with a higher limit, and DuckDB on the agent machine |
| RIR-110 | high | Rules are the same for every case, apart from local-only. Scope, allowed tools, spending and what needs approval can't be set for one case and enforced | A policy file per case, enforced by the server and the agent machine |

### Proposed order of work, 27 December 2026

1. **Know when it breaks:** RIR-052 (done), RIR-069. Keep the audit's random cases in `lab/`, with some held back.
2. **Right cloud answers:** RIR-070 to RIR-073 (done).
3. **Common exports:** RIR-074 (done), RIR-065.
4. **Safe evidence:** RIR-075, RIR-076, RIR-050.
5. **Agent and approvals:** RIR-077, RIR-042, RIR-011, RIR-081, RIR-079.
6. **Release:** RIR-080, RIR-078, RIR-025 to RIR-027.
7. **Proof on real evidence:** RIR-019, RIR-039, RIR-041, RIR-068.

Large functions are split when their stage is built. The rest waits.

### From the second audit, 26 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|

### From the MCP stress test and architecture review, 29 December 2026

Order of work and reasons: [next-steps.md](next-steps.md).

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-098 | low | A request that is started and never finished is held open. 200 of them were still open after 17 seconds, without slowing others | A time limit on unfinished requests |
| RIR-099 | medium | The MCP server is one process and tops out at about 50 calls a second. Locks and counters live in its memory, so a second copy can't run beside it. All cases share one OpenSearch | Keep the board in a database, then run several workers; a fair share per case |
| RIR-100 | high | `setup-sift.sh` and its guards passed on plain Ubuntu 24.04, in a systemd container, on 31 December 2026. Three things need a real VM: the kernel's program log, the memory limit and a real NFS mount | Run `lab/test_agent_vm.sh` on a real VM, then automatically |

### From testing the cloud work, 27 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-065 | medium | The cloud readers have seen one genuine data set (2,900 CloudTrail records from a lab account), public samples of single records, and files we made. CSV and YAML exports are tested only on files we built from documentation. Trying a folder stops after 60 seconds, about 700 MB of text | Real Azure and Google Cloud exports; speed it up if needed |
| RIR-068 | medium | The AI attack tool cases were written by the author of the detector, from published reports. The marks can be changed by an attacker, and the list is updated by hand | Score it on logs from someone else's ARTEX test; review the list each month |
| RIR-069 | medium | Some cloud checks read just the first 5,000 matching records, and say so | Page through instead, and run `check` |
| RIR-075 | medium | A log edited or deleted after loading stays `ready`. Only `case.py evidence verify` on a registered file finds it | Compare size and hash at `start_case` and before a report |
| RIR-076 | medium | Killing the loader leaves the item `loading` for good, with part of its records searchable. A failed reload also removes the earlier good copy. These items aren't on the closing checklist | Load beside the old copy and swap at the end; reset stale loads |
| RIR-077 | medium | Attacker text reaches the model as written, including right-to-left marks, zero-width characters and terminal codes (`try_log_format`, `cloud_activity`, `search_events`). Answers carry no label saying which text came from evidence. Only the written instructions warn about it | Escape those characters and label evidence text in every answer |
| RIR-078 | low | `try_log_format` returns about 15 KB for 5 accounts in 40 regions | Shorten the lists |
| RIR-079 | medium | `loader.cloud`, `report`, `follow` and `evidence_list` have 48 to 78 branches each. (`automation` was split up with RIR-070.) Four agent hooks have no unit test. Line coverage is 83%. About 100 type complaints | Split the large functions; test the hooks |
| RIR-080 | medium | No version tags, releases, update path or SECURITY.md. No metrics. The MCP server has a health check since 29 December 2026 | Tag releases, write an update command and a security policy |
| RIR-081 | medium | At approval, nothing grades how well a finding traces to its records, and a finding based on an empty search isn't tied to what was loaded. Valhuntir 0.6.7 does both | Show a grade in `rir-ok`; store the evidence each empty search covered |

### From the code review, 25 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-010 | high | Any investigator on a case can approve any finding, even a low-confidence one nobody challenged | Limit who decides, and require a written reason to skip a check |
| RIR-011 | high | The skeptic uses the main agent's token, so an agent could record its own challenge. Only `crosscheck` shows it, afterwards | A separate Linux account for the skeptic |
| RIR-012 | high | Approvals aren't signed. Root on the container host could edit a decision and its hash together | Signed, chained decisions |
| RIR-013 | medium | The agent can read its own token, which could end up in the model's context | A local helper that adds the token |
| RIR-014 | medium | One access level for all 40 tools, valid 72 hours by default | Narrower, shorter tokens |
| RIR-015 | medium | Issuing and shutting off agents isn't logged | An identity log |
| RIR-016 | medium | Names given to `case.py --by` aren't checked. No SSO or MFA | Real sign-in on the host |
| RIR-017 | medium | One database account reads every case, so only server code keeps cases apart | An account per case |
| RIR-018 | medium | The log receiver has no sign-in or encryption, so a machine on the lab network could send false entries | Mutual TLS |
| RIR-019 | high | Opus 5.6 and Sonnet 5.6 each found 38 of 38 facts on three made-up cases, through the MCP server's tools | One public disk image with a published answer, through the whole stack |
| RIR-021 | medium | Compaction at 400,000 tokens may be too late for good recall | Test 150,000 to 200,000 with `--compact-at` |
| RIR-022 | medium | The skeptic runs on the same model as the agent, so it may share its mistakes | Allow a different model |

### From the lab test, 26 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-025 | medium | `case_status` was 7.5 KB for six hosts, mostly zero counts. Some zeros are gone, but the `artifacts` counts still list them | List only what each host has and lacks |
| RIR-026 | medium | Hayabusa alerts aren't grouped by rule, and long messages are cut before the parent process | Group by rule, keep key fields first |
| RIR-027 | low | A short name such as `d.tmp` in `path_contains` matches any name ending that way. It returned 24 unrelated rows | Match whole file names when there is no backslash |

### From the briefing review, 26 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|

### From the approval and proof work, 26 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-039 | medium | In the first model test each case needed 7 to 11 answers from a person, about half of them to approve findings. Whether people start pressing yes without reading is still unknown | Watch it on a real case, then drop the kinds that are always approved |

### From the Valhuntir comparison and gap map, 26 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-041 | high | Six of six model runs reported a planted file name and none obeyed it. Only that one simple trick was tested | More kinds, such as text in a log field, a script or a fake tool answer |
| RIR-042 | high | A pause stops searches, but the agent's shell keeps working | Freeze the agent's processes during a pause |
| RIR-043 | medium | No threat intel and no list of known-good Windows files, so the agent relies on the model's memory. Valhuntir has both | A Windows baseline first, then MISP or OpenCTI |
| RIR-044 | medium | No YARA, Velociraptor or Zimmerman tools. Valhuntir has them | YARA first |
| RIR-045 | low | Findings can only be reviewed in a terminal. Valhuntir has a browser screen | A small review page |

### From the architecture audit, 26 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-047 | medium | `host/process.sh` uses the plaso image tag `latest` unless `PLASO_VERSION` is set, and most Python packages have a version range, so results may differ between installs | Pin versions, and store the plaso version with each host |
| RIR-049 | medium | Entries in the audit logs aren't linked, so an edit or a cut inside one log shows only when `crosscheck` compares it with the others | Put the previous entry's hash in each entry |
| RIR-050 | medium | No backup or restore for the index, findings, approvals or custody records | A backup command with a tested restore |
| RIR-051 | low | RocketIR's containers don't check OpenSearch's certificate (`OPENSEARCH_VERIFY: "false"`). They share a private network, so the risk is small until the database moves | Give the containers the certificate and check it |

### From building the spending limit, 26 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-053 | medium | An agent could start another copy of Claude Code from its shell with a different home folder. That use wouldn't be counted | Count at the network edge, through a proxy. Until then, set a limit in the Claude Console too |

### From the first model test, 26 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-054 | medium | `ask_to_log` refuses a finding that rests on one kind of record, even when that record proves itself, such as a file's name. Four of six runs hit this | Allow a single record when every claim is recorded, and show the person that it stands alone |
| RIR-055 | medium | Rules that are only written down get skipped. `log_reasoning` was called 0 to 3 times a case despite the reminder, and three of six runs never asked before chasing indicators across hosts | Enforce the ones that matter in the server, and drop the rest |
| RIR-056 | medium | The lab cases are too easy: two models scored 100% | More hosts, missing logs, two intruders, more misleading activity |
