# RocketIR MCP server: test report, 29 December 2026

Tested at commit `4e04aa1`, on a separate copy of the stack on the same machine, with made-up evidence (6 hosts, 42,081 events, one planted intrusion). The live stack was not touched by the tests.

## Update, later the same day: fixed

Problems 1 to 9 and 11 are fixed in the code and were tested again on the same separate stack. **The live server still runs the old code until you rebuild it.** The rest of this report describes the server before the fixes.

| Check | Before | After |
|---|---|---|
| Lead with an unusual character (1) | Case unreadable | Works |
| 5,000-star wildcards (2) | OpenSearch crashed | Refused. 64 of the heaviest allowed searches at once caused no crash, though another case waited up to 6.7 seconds |
| Misspelled filter (3) | All records, status `ok` | Refused, with the right names |
| Eight start requests at once (4) | Six accepted | One accepted, seven refused |
| Half a line in the audit log (5) | New findings blocked | Finding saved, damage marked and reported |
| Mistakes in input (6) | Agent paused | `refused`, with the reason |
| Outage (7) | One answer per agent | One answer per case |
| Wrong Host or Origin (8) | Accepted on three routes | Refused everywhere |
| Refused sign-ins (9) | Not in the audit folder | Logged, without the key |
| Pool warnings under load (11) | 923 | 13 |

All 43 security checks and all 65 workflow checks now pass, and load results are about the same. The unit tests pass: 64 for the server, 73 for loading (1 skipped) and 6 for the agent machine.

Still open: problem 10 (RIR-098) and problem 12. The issue numbers are RIR-087 to RIR-100 in [issues.md](issues.md), and the plan is in [next-steps.md](next-steps.md).

## Verdict

**The server is sound for one supervised case, but it is not "working perfectly" yet.** Sign-in, separation between cases and the audit log all held. Four problems should be fixed before you rely on it: one can lock up a case, one can crash the search engine for every case, one gives wrong answers silently, and one lets start requests collide.

**Not tested: real Claude agents.** The test sign-in to your Claude plan was never completed, so every call here came from scripts. How a model behaves with these tools, including when evidence contains instructions, is still open.

| Result | Checks |
|---|---|
| Passed | 155 |
| Failed | 19 (they come from the problems below) |
| For information | 4 |
| Scripted total | 178 |

The recovery, damaged-file, log and receiver tests were run by hand and are not in those counts.

## Problems, most serious first

Written before the fixes. See the update at the top.

### High

**1. One unusual character can lock up a whole case.**
Board files are written with Unicode as it is, but read with `splitlines()`, which also breaks lines at U+2028. After one lead with that character was saved, `list_leads` and `case_status` failed on every call. The text can come from evidence: an attacker can put the character in a file name, and an agent copies it.
*Fix:* split only on `\n` in `lines()` (`mcp/records.py:12`) and `log_lines()` (`mcp/policy.py:160`).

**2. Long wildcard queries can crash OpenSearch.**
`run_query` accepts a wildcard of any length. One with 5,000 stars took 18 to 19 seconds. Sixteen at once ran OpenSearch out of memory and it restarted. An agent on another case waited up to 21.6 seconds, got an error and was paused. The test copy had 1 GB of heap and the live one has 4 GB, so the live one should take more to crash; I did not try it there.
*Fix:* limit wildcard and regular expression length (500 stars took 0.4 seconds, 2,000 took 3.1), and limit searches at once per agent.

**3. A misspelled filter is ignored, and everything comes back.**
`logons {"host": "WS-07.plaso"}` returned all 534 sign-ins, exactly as with no filter, with status `ok` and no warning. The same happened with `username`, `event_id` and `cmd` on other tools. An agent would believe it had searched one host.
*Fix:* refuse arguments a tool doesn't know, and name the right ones.

**4. Start requests at the same moment collide.**
Only one start should wait for approval. Of eight sent together, six were accepted. One failed on invalid JSON, most likely from reading a file while another call was writing it, and that error also pauses the agent.
*Fix:* check and write under the same lock in `start_case`, and take the lock when reading board files.

### Medium

**5. Half a line in the audit log blocks new findings.**
A full disk or power cut can leave one. `record_finding` then failed and the agent was paused, until someone repairs the file. Searches still work.
*Fix:* skip and report a broken last line, and start the next entry on a new line.

**6. Ordinary typing mistakes stop an agent until a person answers.**
A bad IP address, a date such as `tomorrow`, a huge event ID, very long search text or an overlong run ID are treated as a broken tool. `run_query` handles a bad date properly, as a `bad_query`.
*Fix:* check these values first and return `bad_query`.

**7. After a search engine outage, each agent has to be released by hand.**
With OpenSearch frozen for 34 seconds, both test agents waited 30 seconds, were paused, and stayed paused after it came back. Stopping is deliberate and safe, but with a team it means one answer per agent.
*Fix:* let one answer release everyone stopped by the same outage.

### Low

| # | Problem | Fix |
|---|---|---|
| 8 | `/decisions`, `/answers` and `/texts` accept a wrong Host or Origin header; `/mcp` refuses them. A valid key is still needed | Apply the same check |
| 9 | Refused sign-ins are only in the container's own log, not in the case audit log, and are lost when the container is recreated | Write them to a file in `/audit` |
| 10 | 200 half-sent requests were still open after 17 seconds. Other agents were not slowed | Close unfinished requests after a time limit |
| 11 | The server keeps one reusable connection to OpenSearch and logged 923 "pool is full" warnings | Raise the pool size |
| 12 | Input errors show internal details and links to pydantic.dev | Shorten them |

## Checklist

| Area | Result | What was checked |
|---|---|---|
| Protocol | Pass, except problem 3 | Start-up, versions, tool list, 40 tools described and marked read or write, malformed messages, wrong methods |
| Encryption | Pass | TLS 1.2 and 1.3 accepted, 1.1 and plain HTTP refused |
| Sign-in | Pass | Missing, made-up, expired, shut-off, cut-short, wrong-machine and wrong-kind tokens all refused. A forged address header didn't help |
| Roles | Pass | Agents can't use the investigator's routes, and investigators can't save runs |
| Case separation | Pass | Records, hosts, queries, messages and decisions of another case were all out of reach |
| All 40 tools | Pass | Each used at least once. There were no cloud logs, so the cloud tools only got as far as "not collected" |
| Unknown log format | Pass | A 20,000-line firewall log was described, loaded and counted correctly |
| Evidence rules | Pass | Made-up records, unsupported indicators, reviewing your own finding, skipping the challenge and changing a logged finding all refused |
| Human approval | Pass | Searching stops while waiting and resumes on the answer. A wrong version and a second decision are refused |
| Path tricks and query injection | Pass | Nothing outside the evidence folder could be read, and scripts and other indexes were refused |
| Forged entries | Pass | An agent couldn't fake an investigator's entry or message |
| Secrets | Pass | None of the stack's passwords appeared in the answers checked |
| Size limits | Pass | 20 and 30 MB requests refused; 30 messages an hour and 10 open questions held under a burst |
| Bad input | **Fail** | Problem 6 |
| Load | **Fail** | Normal load passed; problem 2 under hostile load |
| Simultaneous writes | **Fail** | 400 decisions kept whole and one owner per lead, but problem 4 |
| Damaged files | **Fail** | Problems 1 and 5 |
| Finding the attack | Pass | 16 of 16 attack steps found by the scripted searches, and 70 of 70 playbook calls worked |
| Report job | Pass | Refuses an unfinished case and writes one marked interim |

## Load

Mixed searches with no pause between them, so each "agent" here is far busier than a real one. There were no errors at any level.

| Agents at once | Calls a second | Typical wait | Slow calls (95th percentile) | Longest |
|---|---|---|---|---|
| 1 | 29 | 0.03 s | 0.05 s | 0.19 s |
| 10 | 52 | 0.18 s | 0.24 s | 0.80 s |
| 25 | 55 | 0.45 s | 0.52 s | 0.58 s |
| 50 | 51 | 0.94 s | 1.23 s | 1.27 s |
| 100 | 44 | 2.12 s | 2.76 s | 2.97 s |

It tops out at about 50 calls a second; past 10 agents, more of them only wait longer.

- Six exports of the whole case at once (49,228 rows each) took 31 seconds and were identical.
- With 600 findings on the board, `case_status` took 0.01 s and the investigator's list 0.21 s.
- Recording a finding still worked with 100,000 extra audit lines; that test took 3.2 seconds in all.

## Recovery

| Event | Result |
|---|---|
| Server restarted under load | Back in about 4.6 seconds; no audit entries lost |
| OpenSearch frozen for 34 seconds | Calls end after 30 seconds with a clear error, then agents pause (problem 7) |
| OpenSearch crashed | Restarted by itself |
| Audit log can't be written | Every call is refused, as designed |

## Logging

| Check | Result |
|---|---|
| Every call has a start and an end entry | 3,323 of 3,323 on the main test case |
| Saved answers match their recorded hash | All match |
| Lines unreadable or out of order | 0 |
| Refused tool calls are logged | Yes. Refused sign-ins are not (problem 9) |
| The investigator's logged decision | Kept with name, time, version and hash |
| Log receiver, 20 senders at once | 40,000 of 40,000 lines, all whole |
| Comparing the two logs (`case.py crosscheck`) | Found both calls I left out on purpose |

The receiver cuts lines longer than 65,536 bytes. It also accepts lines from any machine that can reach it, which the project already documents.

## Not tested

- Real Claude agents, as explained at the top.
- The agent machine: its firewall, hooks and log shipping. The agent-side log was simulated.
- Cloud evidence, and evidence of real size. The largest case had about 49,000 records.
- Hours of continuous running.

## Suggested order

1. Problems 1, 3 and 4: small changes that protect the correctness of a case.
2. Problem 2: limit wildcards.
3. Problems 5 and 6.
4. The real-agent run, then the rest.
