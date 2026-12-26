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

## Open

### From the code review, 25 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-010 | high | Any investigator on a case can approve any finding, even a low-confidence one nobody challenged | Limit who decides, and require a written reason to skip a check |
| RIR-011 | high | The skeptic uses the main agent's token, so an agent could record its own challenge. Only `crosscheck` shows it, afterwards | A separate Linux account for the skeptic |
| RIR-012 | high | Approvals aren't signed. Root on the container host could edit a decision and its hash together | Signed, chained decisions |
| RIR-013 | medium | The agent can read its own token, which could end up in the model's context | A local helper that adds the token |
| RIR-014 | medium | One access level for all 35 tools, valid 72 hours by default | Narrower, shorter tokens |
| RIR-015 | medium | Issuing and shutting off agents isn't logged | An identity log |
| RIR-016 | medium | Names given to `case.py --by` aren't checked. No SSO or MFA | Real sign-in on the host |
| RIR-017 | medium | One database account reads every case, so only server code keeps cases apart | An account per case |
| RIR-018 | medium | The log receiver has no sign-in or encryption, so a machine on the lab network could send false entries | Mutual TLS |
| RIR-019 | high | Nothing measures how well a real model investigates. The lab only scores the tools | Run models on the lab cases |
| RIR-020 | medium | Tokens, cost and time per case aren't recorded, and there is no spending limit | Record usage, add a cap |
| RIR-021 | medium | Compaction at 400,000 tokens may be too late for good recall | Test 150,000 to 200,000 with `--compact-at` |
| RIR-022 | medium | The skeptic runs on the same model as the agent, so it may share its mistakes | Allow a different model |
| RIR-023 | medium | The case board slows with size: 1.8 seconds a read at 500 decided findings, about 2 minutes at 3,000 | Index the board |

### From the lab test, 26 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-025 | medium | `case_status` was 7.5 KB for six hosts, mostly zero counts. Some zeros are gone, but the `artifacts` counts still list them | List only what each host has and lacks |
| RIR-026 | medium | Hayabusa alerts aren't grouped by rule, and long messages are cut before the parent process | Group by rule, keep key fields first |
| RIR-027 | low | A short name such as `d.tmp` in `path_contains` matches any name ending that way. It returned 24 unrelated rows | Match whole file names when there is no backslash |

### From the briefing review, 26 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-030 | high | The questions in the briefing are plain text. The agent's rules now tell it to close each one, but nothing checks that it did, or that every host was examined | Track questions and hosts as items, and list open ones in the report |

### From the approval and proof work, 26 December 2026

| Issue | Severity | Problem | Planned fix |
|---|---|---|---|
| RIR-039 | medium | Nobody knows how often a real model will stop to ask. Too many stops slow a case and teach people to press yes without reading | Count stops and answers per case in the model test, then drop the kinds that are always approved |

Parts never tested are listed under "Not tested yet" in the [README](README.md).
