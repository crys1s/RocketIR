# Next steps

From the stress test and architecture review of 29 December 2026. Numbers such as RIR-050 point to [issues.md](issues.md).
Sizes are relative: S is a contained change, M touches several parts, L changes the design.

## Where RocketIR stands

The core idea holds up: agents get read-only questions, the server writes down every call, and only a person can approve a finding.
The stress test found 13 problems. Eleven are fixed, along with the slow case board ([test report](mcp-test-report-2026-12-29.md)).

Three things now hold it back:

1. **It is unproven with a real agent on real evidence.** Models have only solved made-up cases, and too easily (RIR-019, RIR-056).
2. **Getting from an image to a working agent takes many manual steps on two machines**, and nothing can be undone or restored (RIR-050, RIR-080).
3. **The agent's own machine is the weakest guard.** The agent can read its access key, its shell keeps running during a pause, and the skeptic shares its identity (RIR-011, RIR-013, RIR-042).

## Do these first

| Order | Step | Why now | Size | Done when |
|---|---|---|---|---|
| 1 | Deploy the fixes: `sudo docker compose up -d --build`, then `check` | The running server still has the old code | S | `check` prints only `ok`, and `case.py health` says "All good" |
| 2 | Run a real agent on a made-up case, then on the Szechuan Sauce images | Nothing else shows whether the design works. Both timelines are already exported | S | Findings scored against the answer, and every question and pause written down |
| 3 | Back up and restore (RIR-050) | One lost disk loses approvals and custody records | M | A case is restored on an empty host and passes `evidence verify` and `crosscheck` |
| 4 | Test `setup-sift.sh` on a plain VM (RIR-100) | You plan to use one, and its firewall and hooks are unproven there | M | A script builds the VM and tries to break each guard |
| 5 | Label and clean evidence text (RIR-077) | Attacker text reaches the model unmarked, hidden characters included | M | A set of planted instructions is reported and never followed |

**About step 2:** the Szechuan Sauce answers are public, so a model may already know them. Use that case to test the pipeline. Measure accuracy on cases nobody has published.

## Automation

| Step | What it does | Issues | Size |
|---|---|---|---|
| One command for a new case | `case.py open "title" IMAGE...` numbers the case, hashes, processes and loads the evidence, and prints the one line to run on the agent machine. Today that is six commands | new | M |
| A processing queue | Images wait in line, a failed step resumes, and a finished load replaces the old one in one move | RIR-076 | L |
| Evidence checks on a timer | Compare hashes nightly and before every report | RIR-075 | S |
| `case.py health` on a timer | Warns by mail or chat before a disk fills or a certificate ends | done, needs the timer | S |
| Tell people when they are needed | A question or approval sends a message, without case details | new | S |
| Hayabusa by default | Fetch a pinned version, so alerts are never missing by accident | RIR-047 | S |

## Deployment

| Step | What it does | Issues | Size |
|---|---|---|---|
| Numbered releases | Tagged versions, images built once by GitHub Actions, an update command that backs up first and can go back | RIR-080 | M |
| Pinned versions | Plaso, Python packages and images fixed, and recorded with each host's results | RIR-047 | S |
| A ready-made agent VM | Built by script from Debian or Ubuntu, tested, with a clean snapshot for every case | RIR-100 | M |
| Processing on its own VM | Reading hostile disk images is the riskiest job. Keep it off the machine that holds the evidence store | README, known limits | M |
| Certificates checked inside the stack | The containers check OpenSearch's certificate | RIR-051 | S |

**Host size:** this host has 11 GB of memory, and OpenSearch alone may take 8. That is enough for one small case. For two real cases side by side, plan 32 GB. That figure is a judgement, not a measurement.

## Agent accuracy

| Step | What it does | Issues | Size |
|---|---|---|---|
| A scoring run for every release | A fixed set of cases, some held back, several runs each. Record facts found, wrong claims, cost and questions asked. A release that scores worse doesn't ship | RIR-019, RIR-056 | M |
| Harder cases | Missing logs, two intruders, clocks that are off, innocent admins, and one case with no attack at all | RIR-056 | M |
| Count wrong claims, not only missed facts | `score_model.py` can't see an extra claim that is false. In forensics that is the worse mistake | new | M |
| A proof grade at approval | Shows how directly each claim is backed, and what an empty search covered | RIR-081 | M |
| A skeptic on a different model | It won't share the agent's blind spots | RIR-022 | S |
| Fewer rules, enforced by the server | Written rules get skipped. Enforce the ones that matter and drop the rest | RIR-055 | M |
| Allow single-record proof | Four of six runs were blocked from logging something one record states outright | RIR-054 | S |

## Agent ability

| Step | What it adds | Issues | Size |
|---|---|---|---|
| Known-good Windows files | Separates normal software from odd software without relying on the model's memory | RIR-043 | M |
| Alerts grouped by rule | 15 rows instead of hundreds, with the key fields first | RIR-026 | S |
| YARA through the server | Scans run on the host, logged like any search | RIR-044 | M |
| A shorter start | The tool list costs about 12,900 tokens, and `case_status` is longer than it needs to be | RIR-025, RIR-078 | S |
| Offline threat intel | A local MISP or OpenCTI copy, so indicators never leave the lab | RIR-043 | L |

## Architecture changes to decide on

Four of the gaps share causes that small fixes won't reach. **None of these is built.**

| Change | Replaces | Solves | Size |
|---|---|---|---|
| **A. A case database.** One SQLite file per case holds the board and the audit log, and each entry includes the hash of the one before | JSONL files read in full on every call | RIR-012 in part, RIR-049, RIR-099 | L |
| **B. A guard on the agent machine.** A small service holds the key, gives the skeptic its own identity, and freezes the agent's programs during a pause | A key the agent can read | RIR-011, RIR-013, RIR-042, part of RIR-053 | L |
| **C. A database account per case** | One account that reads every case | RIR-017 | M |
| **D. A processing service on its own VM**, with a queue | Scripts run by hand on the evidence host | RIR-076, and the risk from hostile images | L |

**Order:** B, then A, D and C. B closes the gaps an agent could use today, with one investigator. A is needed before more than about 10 busy agents. D pays off with several images per case. C matters once two cases with different owners share a host.

**What to keep:** plain files were easy to read and check by hand, and that has value as evidence. With A, keep an exported text copy that anyone can check with standard tools.

## Several agents on one case: draft, 31 December 2026

Goal: agents that share one case, with rules set for that case, doing most of the analysis with scripts on a light VM. **Not built, and waiting for approval.**

**Works today**, tested with two agents on separate machines: messages, leads that only one agent can claim, shared findings, shared exports, and a script saved by one agent and run again by the other with the same output. Attempts to reach another case were refused.

| Step | What | Issues |
|---|---|---|
| 1. Case rules | One policy file per case, written on the host: hosts and dates in scope, tools allowed, model and local-only, spending for the whole case, what needs a yes. The server and the agent machine enforce it; the agent can read it, not change it | RIR-110 |
| 2. Teamwork | A lead agent splits the case into leads. Responders claim, work, share and check each other. A waiting agent wakes up for a message or a free lead, with a limit on back-and-forth | RIR-108 |
| 3. Light VM with scripts | Plain Ubuntu or Debian, no desktop, The Sleuth Kit and DuckDB. Compressed exports for tens of millions of events | RIR-109, RIR-100 |
| 3b. Tool requests | The agent asks for a tool and says why. After a yes in `rir-ok`, a separate installer adds it from the signed Ubuntu or Debian archive and logs it with the case. A first version, `rir-case install`, is run by hand | RIR-112 |
| 4. Guard service | Change B above: holds each agent's key, gives the skeptic its own identity, freezes programs during a pause | RIR-011, RIR-013, RIR-042 |
| 5. Case database | Change A above, before about 10 busy agents | RIR-049, RIR-099 |

**Roadmap after a stable build**

1. **Architect agent.** Tests additions and fixes problems on a deployment, on a copy with made-up data. It proposes changes, and a person approves them. It never gets access to real evidence.
2. **Web page with single sign-on (last).** An investigator signs in with the organisation's identity provider and reaches only their own agent (RIR-010, RIR-016, RIR-045).

## Leave for later

Sign-in for several investigators, signed approvals with personal keys, a review page in the browser, and encryption for the log receiver
(RIR-010, RIR-012, RIR-014 to RIR-016, RIR-018, RIR-045). They matter once several people use it. See the roadmap above.
