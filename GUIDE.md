# RocketIR Beta

An evidence stack for AI agents that help with Windows forensics: one agent per investigator, several per case.

> **Status: beta. Use it with synthetic or CTF data only.** Read [Known gaps](#known-gaps) first.

```
Evidence store (hashed) ──► process.sh, memory.sh ──► ingest ──► OpenSearch ──► MCP server
        │                   (or an OpenSearch index you already have) ──► copied in and counted
        │                                                                              ▲
        └──────────────► SIFT VM: agent (Claude Code or Codex) with a shell ───────────┘
                         model: Anthropic, or your own Ollama server
```

| Folder | What it is | Runs on |
|---|---|---|
| `compose.yaml`, `images/` | OpenSearch, accounts, ingest, MCP server, log receiver, Ollama | Container host |
| `ingest/` | Host map, field splitting, completeness check, clock check, unknown-log loader, memory loader | Container host |
| `mcp/` | 40 tools: the agent's own queries, artifacts, rare values, cloud logs, unknown logs, export, findings, challenges, leads, messages, questions | Container host |
| `host/` | Host setup, case numbers, evidence hashes, agent identities, log cross-check, disk and memory processing | Container host |
| `report/` | Word report and Excel workbook from approved findings | Container host |
| `sift/` | Separate agent spaces, firewall, call log, rules, guides, the skeptic agent, `rir`, `rir-ok`, `rir-brief`, `rir-run`, `rir-survey` | SIFT VM |

## 1. Container host

Needs Docker with Compose, Python 3.10+, openssl, `nfs-kernel-server`, and `ewf-tools` to check E01 files. Allow about 8 GB of RAM for
OpenSearch. Its heap is 4 GB (`OPENSEARCH_HEAP` in `.env`) and it can never use more than 8 GB in all (`OPENSEARCH_MEM_LIMIT`).
If the host has the GIFT forensic packages, install `libewf-tools` instead of `ewf-tools`: the two conflict.

```bash
sudo host/setup-host.sh --lab-ip 10.0.20.10
sudo docker compose up -d --build
sudo docker compose run --rm check       # must print only "ok" lines
```

`open .env: permission denied`? Put `sudo` in front. `.env` holds the passwords, so only root can read it, even if your account is in the
`docker` group.

**Do not skip `check`.** It proves that partial matching, exports and the read-only account work on your cluster.

Updating an older copy? Run `sudo host/setup-host.sh` again for the new folders, rebuild with `sudo docker compose up -d --build`, and run
`setup-sift.sh` again on each SIFT VM.

**Check it daily.** `sudo host/case.py health` looks at disk space, certificates, damaged records and refused sign-ins, and ends with exit
code 1 if something needs you. The server's certificate lasts 397 days: in its last 60, run `sudo host/setup-host.sh --lab-ip <the same IP>`
again to renew it, then `sudo docker compose restart mcp`. Agent machines need no change.

## 2. SIFT VM

SIFT is optional. A plain Ubuntu 22.04+ or Debian 12+ VM works too: add forensic tools with `apt` as a case needs them. This guide says
"SIFT" for either one.

```bash
# copy the sift/ folder and /srv/rir/secrets/ca.crt from the host, then in sift/:
sudo ./install-base.sh --host-ip 10.0.20.10      # required packages and Claude Code for every user, then tests the way to the host
# take a snapshot here: the next step locks the VM down
sudo ./setup-sift.sh --host-ip 10.0.20.10 --ca ca.crt
```

For Codex, install it yourself so that every user can run it.

Take a clean snapshot. Then add the same outbound rules to your hypervisor's firewall for the whole VM.

## 3. A case

On the host. `new` hands out the next case number, and nothing else can: tokens, folders and indexes only work
for a number it issued.

```bash
sudo host/case.py new "Greendale DC compromise" --by lionel      # prints ir-2026-0001
sudo install -m 644 DC01.E01 /srv/rir/evidence/ir-2026-0001/
sudo host/case.py evidence ir-2026-0001 add --by lionel --acquired DC01.E01=<the MD5, SHA1 or SHA256 from acquisition>
sudo host/process.sh ir-2026-0001 DC01.E01                       # or start another way, see below
sudo docker compose run --rm ingest ir-2026-0001
sudo host/case.py agent ir-2026-0001 lionel --vm 10.0.20.15      # an identity for Lionel's agent on that VM
```

Add `--local-only` to `new` and SIFT refuses to open the case with an Anthropic model.

On SIFT. `lionel` is an ordinary Linux account, not the administrator:

```bash
sudo rir-case start ir-2026-0001 lionel --model anthropic --limit 25     # or --model ollama:qwen3-coder:30b
# then, logged in as lionel:
rir-brief     # what triggered this, what you suspect, what to answer, what is out of scope
rir           # your agent (rir stop ends it)
rir-ok        # in a second terminal: answer its questions, big log loads and findings
```

The agent runs in tmux, so it goes on if your terminal or connection drops. `Ctrl-b d` leaves it running, and `rir` brings it back,
from any terminal. Only `rir stop`, leaving Claude Code, or a restart of the machine ends it. After that, `rir --continue` picks up the
last conversation. To select text with the mouse, hold Shift.

When you want the report, on the host:

```bash
sudo docker compose run --rm report ir-2026-0001                 # approved findings only; --drafts adds the rest, marked
```

It refuses while a question or a host is still open. `sudo host/case.py checklist ir-2026-0001` lists them. For a report that
says it's unfinished, add `--interim`. To close one yourself: `--skip WS-07.E01 --why "never collected" --by lionel`.

### Model, tokens and cost

`sudo host/case.py usage ir-2026-0001` shows the model, effort, tokens and cost of every run. The report has the same table, and names
the model behind each finding.

| Option for `rir-case start` | Default | What it does |
|---|---|---|
| `--model anthropic:NAME` | `claude-opus-5-6` | The Claude model |
| `--effort LEVEL` | `high` | low, medium, high, xhigh or max |
| `--limit DOLLARS` | 25 | Most it may spend on the case. 0 is no limit |
| `--source /path` | none | A folder this host shares, shown read-only to the agent at `/source` |

At 90% of the limit, searches and scripts stop and only writing up is allowed. At the limit the session ends, usually within a reply or
two of it. To raise it: `sudo rir-case limit lionel 40`. Costs are list prices from `sift/prices.json`, so your invoice is the real
figure. Set a limit in the Claude Console as well. A model on your own Ollama server is counted in tokens, and costs nothing here.

When the case ends, run `sudo rir-case stop` on SIFT and `sudo host/case.py shut-off ir-2026-0001` on the host. Save
`/cases` and restore the snapshot.

### Comparing runs

To try the same investigation in different ways, give each run its own case, so no run can read another's findings:

```bash
sudo host/case.py method ir-2026-0002 "OpenSearch and evidence"
sudo host/case.py new-run ir-2026-0002 --only plaso --by ann
sudo host/case.py new-run ir-2026-0002 --only disk --by ann
```

The last two open new cases holding only that kind of file, with nothing loaded. Don't give those agents `--source`: it would show them everything.
Use the same model, effort and limit each time, and the text in [comparison/prompt.md](comparison/prompt.md). Afterwards:

```bash
sudo host/case.py compare ir-2026-0002 ir-2026-0003 ir-2026-0004 --json runs.json
```

It shows tokens, cost, time, calls, failures, scripts and the biggest outputs. It doesn't judge the answers. When two agents worked on
one case, name one as `ir-2026-0002/ann`.

### The agent's workspace, a shared source and new tools

- **Workspace:** each agent works in `/cases/<case>/<name>`, with folders for evidence copies, extracted files, scripts and output.
  It is linked as `~/<case>` in the investigator's home folder, where they can read everything and change nothing.
- **Copies:** the agent may copy evidence there to work on. It must check free space first and compare hashes, and it cites the original.
- **A source folder for each case:** name it when you make the agent's key. The host shares it, read-only, with that machine alone,
  and prints the command to run on SIFT, where it appears at `/source`:

```bash
sudo host/case.py agent ir-2026-0001 lionel --vm 10.0.20.15 --source /data/greendale/evidence     # on the host
sudo rir-case start ir-2026-0001 lionel --model anthropic --source /data/greendale/evidence       # on SIFT
```

  - The case remembers its source, so later agents on it get the same one. `--source none` stops sharing it.
  - `shut-off` ends the share with the agent. If a key simply runs out, the share stays until the next `agent` or `shut-off`;
    `case.py health` says so.
  - System folders, whole home folders and RocketIR's own data are refused. The path can't contain spaces.
  - Files there aren't registered or hashed by RocketIR, and every agent on the case sees all of them.
- **New tools:** the agent can't install anything. It asks in `rir-ok`, and an administrator installs it, after seeing what changes:

```bash
sudo rir-case install tree                     # from the machine's apt sources
sudo rir-case install --python evtx regipy     # ready-built Python packages only; restart the agent afterwards
```

### Ways to get evidence in

None of these needs the others, and **OpenRelik is optional**.

| You have | Do this |
|---|---|
| A disk image | `host/process.sh`, then `ingest`, as above |
| A `.plaso` file | Put it in the evidence folder. `process.sh` only exports it |
| An OpenSearch index already made with psort, Timesketch or Winlogbeat | Start from the index, below |
| OpenRelik already running | Save its output in `processed/`, see [Using OpenRelik](#using-openrelik) |

**Starting from an existing index**

1. Start the stack with the extra file: `sudo docker compose -f compose.yaml -f compose.import.yaml up -d`
   - Index on another server: first set `SOURCE_OPENSEARCH_URL`, `_USER`, `_PASS` and, for a test certificate, `_VERIFY=false` in `.env`.
   - To push one into RocketIR's OpenSearch: use `https://127.0.0.1:9200`, the account `rir_import` (`RIR_IMPORT_PASS` in `.env`) and a name starting with `import-`.
2. Copy the evidence files into the case's evidence folder and register them. The agent can work without them, but nothing can then be checked against an original.
3. Tell the agent the index name. It shows you the machines, dates and warnings, and you approve in `rir-ok`. Or do it on the host: `sudo host/case.py use-index <case> <index> --by lionel`
4. Go on as usual: the evidence list, your go-ahead, then the investigation.

Records are copied into the case's own index through the same code as a normal load, and counted. This uses disk space, but keeps cases apart and
makes every search, ref and check work the same. The original index is only read. Each record is matched to an evidence file by the disk image it names,
or else by its computer name, so one index can hold many machines. If you know it is a single machine, use `--all-from DC01.E01`.

It can't tell what the earlier processing left out, and says so on every such host. There are no Hayabusa alerts unless you add them.
If more than 5% of the records have an unknown layout, the index is refused: export it to a file and use the log loader instead.

## Several agents

| | One VM each (preferred) | Two on one VM |
|---|---|---|
| Set up | Run section 2 on each VM | `rir-case start` once per investigator |
| Files, `/tmp`, processes | Separate machines | Separate accounts and private views |
| CPU and memory | The VM's own | Capped per agent (`--memory`, `--cpu`) |
| Disk space | Separate | **Shared.** One agent can fill it for both |
| Kernel | Separate | **Shared.** A kernel exploit reaches both |

On a shared VM each investigator needs their own login without administrator rights, and `rir-case` refuses one that
has them. One machine works on one
case at a time, so agents on different cases never share a VM.

**`--vm` ties an identity to a machine's address.** Docker hides the caller's address when SIFT runs on the same
computer as the containers, and always with Docker Desktop. `rir-case` then prints the address the server does see.
Using that one works, but no longer tells machines apart.

### Who an agent is

- Its identity is `case / name`, looked up from its token on every call. No tool has a field for a sender or a case.
- Issuing a new identity for the same name ends the old one. `shut-off` works at once, even mid-session.
- Two keys are made: the **agent token** (`rir_`), which the agent holds, and the **investigator key** (`rik_`), which
  its account can't read. Only the second can put a finding in the case.

### When the agent is unsure, it asks

That is the first rule in its instructions, with a list of moments when it must stop and ask. A list, because models
often don't notice that they are unsure. Rules can still be ignored, so the server backs up the ones that matter most:

| Moment | What makes it ask |
|---|---|
| Loading only part of a log, or over 1 GB at once | The server won't start without your yes in `rir-ok` |
| Putting a finding in the case | Only your key can do it |
| Recording a finding | It must fill in what it is unsure about; you see it when you decide |
| Anything else | The rules only. In chat, or `ask_investigator` when you aren't there |

Only your key can answer a question in `rir-ok`. A teammate's agent can't pose as you: verified answers arrive separately.
`sudo host/case.py questions <case>` lists what was asked and who answered. Change the limit with `RIR_ASK_ABOVE_MB` in `.env`.

### From draft to case finding

1. An agent drafts a finding with its confidence, the reason for it, its timeline entries and its indicators. Teammates can
   support or dispute it, citing records they checked.
2. For a high-confidence finding, the agent starts the **finding-skeptic**, a second agent that gets only the finding's id. It
   reopens the records, reruns the scripts, looks for an innocent explanation, and records an outcome: stands, weakened or refuted.
3. The agent calls `ask_to_log` and asks you in chat. The server refuses unless the finding was challenged and stood, and is
   confirmed: records of different kinds or from different hosts, or a teammate's own record. Two rows of one log don't count.
4. You run `rir-ok`, read the server's copy, and say yes or no. A no needs a reason, which the agent sees.

`rir-ok` also lists drafts the agent hasn't asked about. You can approve one that was never challenged: it is marked
"NOT CHALLENGED YET", but nothing stops you.

Saying yes in the chat isn't enough, on purpose: an agent that has been tricked could claim you said yes.

| Confidence | Means |
|---|---|
| High | Records show it directly, independent artifacts agree, and nothing found contradicts it |
| Medium | Credible, but indirect or from one artifact, or another reading is still open |
| Low | Rests on assumptions or an unreliable artifact |

- **The skeptic runs on the same model**, so it can share a blind spot. It lowers the risk of a weak finding; you are still the check.
- **The server can't tell the skeptic from the agent itself**, because both use the same token. The call log can: `case.py crosscheck`
  lists any challenge that didn't come from the skeptic.
- If no skeptic can run, as with Codex, the agent records why, and `rir-ok` shows "NOT CHALLENGED".
- "Different kinds of record" is a check on form. It can't tell whether the two records are about the same event. Read them.

## Starting a case: description, answers, go-ahead

1. **Describe it.** `case.py new "PCs acting weird after an email" --by lionel --about "Reception noticed first"`. Casual is fine.
2. **Answer what's missing.** The agent reads that, and asks what triggered it, what you suspect and what you want answered. "I don't know" is fine.
3. **Check the evidence list.** The server builds it: every item, what it covers, what's missing, what wasn't loaded, and its hash status.
4. **Say go** in `rir-ok`. That saves your answers, the depth (standard or comprehensive), the list you saw, and anything you add.

- **Before the go-ahead, the server searches nothing.** Files on SIFT under `/evidence` can still be read there; only the agent's rules stop that.
- A finding doesn't need a briefing. Each one records which briefing it was made under, or that there was none, and the report says so.
- You can write the answers yourself with `rir-brief` on SIFT or `case.py briefing` on the host. Old versions are kept, and agents are told of a change.
- `case.py go-ahead <case>` shows the list on the host. Add `--by NAME` to give the go-ahead there.
- If evidence is added or reloaded later, `case_status` says so and the agent asks again. Work on the rest goes on.
- Cases opened before this version need a go-ahead too.

## Playbooks

Ten, in `sift/guides/playbooks/`, installed to `/opt/rir/guides/playbooks/`: first entry, unknown program, PowerShell, persistence, credential
theft, logons and movement, connections, data theft, hidden tracks and ransomware. Each has the questions to answer, tool calls to run, what
innocent things look the same, what the evidence can't show, and when to stop and ask. `lab/check_playbooks.py` runs every call in them.
Edit them freely, then run it and `sift/setup-sift.sh` again.

## Case memory

**Off by default.** To turn it on, put `RIR_CASE_MEMORY=on` in the host's `.env` and run `sudo docker compose up -d`. In tests within one session it cost 20 to 45% more and the answers were no better. It is meant for cases that outlast a session or are shared by several agents. Turning it off keeps what was saved.

A long investigation outgrows any one conversation. The server can keep what the case has learned, so a later session or a teammate starts from it.

| Entry | Holds | The server checks |
|---|---|---|
| Event (`remember_event`) | One thing that happened: phase, basis and source | The record exists and an agent saw it. Time and host come from the record. From a script, the quoted words must be in its saved output, and the time is marked as given by the agent |
| Check (`remember_check`) | Where someone looked, and what that can't show | "Nothing" is refused if the search was cut off, was on another host or ended in an error. It stays unproven until a control search, in the same fields, finds something known. One search or script can be its own control, if the agent copies the known thing from its output |
| Theory (`remember_theory`) | An explanation, with entries for and against it, and what would prove it wrong | "Likely" needs support and an attempt to disprove it. It can't rest on another theory |

`recall` returns a short overview, or the entries that match a word, phase, host or kind. What doesn't fit is counted, not dropped in silence.
Agents save several entries in one call, and a wrong one doesn't lose the rest. On the agent machine, the call log reminds an agent after every 12 commands without saving, once it has used the memory.
Nothing is deleted: `withdraw_memory` and `replaces` stop an entry from counting, and theories that rested on it are marked to look at again.
Read it yourself at `/srv/rir/exports/<case>/case_memory.md`. These are agents' working notes. Only you can turn a finding into a case finding.

## Malicious payloads

Agents mention malware briefly: its name, location, size, hash, what starts it, when and where. They don't unpack payloads, explain how they work or copy their content. That is enough to show what happened, and deeper analysis belongs to a malware analyst.

- **What you give up:** an outside address that exists only inside a payload is reported as "not checked". Network logs or a memory capture usually show it.
- **If the model's safeguards stop a reply,** the agent doesn't retry or reword it. It tells you which part is missing.

## Decisions, proof and reasoning

**Stops that need your yes.** The agent calls `ask_approval`, and its searches pause until you answer in `rir-ok`:

- Seven kinds of step: changing direction, following an indicator, widening scope, settling the timeline, ruling something out, root cause, attribution.
- Five big conclusions, which must be recorded as a finding first: root cause, attribution, ruled out, data theft (it did or didn't happen), contained.
- A yes covers one version of a finding. If the agent revises it, it has to ask again. High-confidence ones can go through `ask_to_log` instead.
- If the wording sounds like a big conclusion the agent didn't mark, `rir-ok` tells you.

**Broken tools.** When a tool fails, you get the exact error in `rir-ok`, and that agent's searches pause until you choose [f]ixed. The server's own
database client retries a lost connection once first. For a tool outside the server, the agent reports it with `ask_investigator` and `failed_tool`.

**Proof.** Each claim is marked recorded, indicated or inferred. Every cited record comes with its untouched original and the audit ID of the
logged search that showed it. The server finds that ID itself and refuses a record no agent was ever shown. Medium and high confidence also need the audit ID
of a search that could have proved the finding wrong. The report comes with a `records` file holding every original.

**Reasoning.** `forensic_reasoning.md` is written by the server, so an agent can add to it but not edit it. Findings, approvals, challenges, leads,
tool failures and your answers go in by themselves; the agent adds its other decisions with `log_reasoning` and is reminded after 15 searches without one.
Agents read it at `/exports/forensic_reasoning.md`, and the report job copies it next to the report.

## Evidence hashes

```bash
sudo host/case.py evidence ir-2026-0001 add --by lionel          # registers every new file, with SHA-256, SHA1 and MD5
sudo host/case.py evidence ir-2026-0001 verify --by lionel       # hashes everything again and compares
```

- `--acquired FILE=HASH` compares with the hash from acquisition. For an E01 that hash covers the disk inside, so `ewfverify` reads it back.
- A disk image or memory capture that doesn't match can't be loaded. Unregistered evidence can, and the agent and the report say so.
- The register and the custody log are in `/srv/rir/custody/`. No container can write there.

## Scripts behind a finding

The agent runs a script with `rir-run`, which stores the script, its command, input hashes and output on the server, and prints a run
id for the finding to cite. `rir-run --again <id>` runs it again and says whether the output is the same. The output comes from the
agent's machine, so for a finding that matters, rerun it.

## Memory captures

```bash
sudo install -m 644 dc01.raw /srv/rir/evidence/ir-2026-0001/memory/
sudo host/memory.sh ir-2026-0001 dc01.raw --host DC01 --fetch-symbols
sudo docker compose run --rm ingest-memory ir-2026-0001
```

- Runs 15 Volatility 3 plugins: processes, command lines, network, services, injected code, hidden processes, DLLs, tasks and more.
  Change the list with `--plugins`.
- Results go in the same index as the disk timeline, so one query can find an address in both.
- Volatility needs Microsoft's symbols for the exact Windows build. `--fetch-symbols` gives that container internet access while it reads
  the capture. Without it there is none, and symbols already in `/srv/rir/volatility/` are used.
- A plugin that fails is named in `case_status` and in the report, so nobody takes silence for "nothing found".
- Memory holds passwords and keys in plain text. With an Anthropic model, what the agent reads there is sent out.

## The report and the workbook

`sudo docker compose run --rm report <case>` writes two files to `/srv/rir/reports/<case>/`:

- **Word:** summary, briefing, each finding with its confidence and strongest objection, timeline, indicators, evidence hashes, and
  what could not be seen.
- **Excel:** sheets named Timeline, IOCs, Findings, Evidence and Gaps.

Ordinary code writes both, not the model. Times come from the cited records, and an indicator must appear in the record it cites. The
agent can draft the summary, and you approve it in `rir-ok`. If an approved finding was changed afterwards, no report is made.

Evidence text that starts with `=` stays text in Excel. If you save a sheet as CSV that protection is lost.

### A timeline while you work

Ask the agent for a timeline, or type `/timeline`. It writes `output/timeline.xlsx` in its workspace, which you can open from `~/<case>`:
Timestamp (UTC), Data type, Finding or event description, Confirmed or suspected, Raw event log, Finding ID.

- **Confirmed** means the raw event in that row says it. **Suspected** means the agent worked it out; the Sources sheet says how.
- The time and the raw event are copied from the evidence by `rir-timeline`, not written by the agent. It refuses a confirmed row that
  names an address, file or path its event doesn't contain.
- It can't judge meaning. Ask "check the timeline against the raw events", or type `/timeline-check`, before you rely on it.
- Without findings on the server, as when only `.plaso` files are used, findings are numbered P-1, P-2 and kept only in the workbook.
- Save it as Excel, not CSV: in a CSV, evidence that starts with `=` can run as a formula.

## Skills: the same output every time

When you like an output, say "make this a skill". The agent writes the steps to `skills/<name>` in its workspace and tries them.
Nothing is used until an administrator has read and installed it:

```bash
sudo rir-skill add /cases/ir-2026-0001/lionel/skills/host-summary
```

- Restart the agent, then ask for the output, or type `/host-summary`. `rir-skill list` shows what is installed, `sudo rir-skill remove` takes one away.
- **Read it first.** The agent may have been reading an attacker's text. `rir-skill` refuses addresses, case numbers, computer names and
  hidden characters, but can't recognise every name or judge the steps.
- To keep a skill after you restore a snapshot, copy its folder to `sift/skills` in this repository. `setup-sift.sh` installs what is there.
- Skills in the agent's own folders are ignored, so an agent can't give itself new instructions.

## What the model is sent at the start

Claude Code sends only the names of MCP tools and fetches a description when the model asks for that tool. On top of that:

- `case_status` is short: what is ready and what is missing on each host. `case_status` with `host` lists everything that host holds. On a real two-host case the first went from 38 KB to about 6.
- Search answers give a value once if every row has it (`same_in_every_row`), and repeat a host's standing warnings in full only every 15 answers.
- Six tools are always loaded: `case_status`, `run_query`, `ask_investigator`, `ask_approval`, `log_reasoning` and `persistence_check`. Together they are about 9,900 characters. Case memory adds two more, about 4,200 characters, when it is on.
- 14 of Claude Code's own tools that this work never uses are denied by name, which also removes their descriptions.

Measured with Claude Code 2.1.358, before the last two of those were added: about 19,000 characters of tool descriptions at the start of a session, against roughly 49,000
if every tool were loaded, and 12,000 for the skeptic. Codex and older Ollama versions may load everything.

## How the agent queries OpenSearch

The agent writes its own query in OpenSearch's query language and sends it with `run_query`. That works the same with
Claude and with an Ollama model. `run_query` can also count and group (`aggs`), and `export_dataset` takes the same
query when the agent wants every row for a script. `logons`, `process_executions` and the like are only shortcuts.

The server checks each query, adds the case and the hosts that are ready, and runs it on a read-only account.

| The agent writes | What happens |
|---|---|
| A field that doesn't exist, like `EventID` | An error naming the closest field, not "0 results" |
| A lookup in another index, a script, or an unlisted query type | Refused |
| An event log a host never had | A note that the answer says nothing about that host |
| A count on a long path or command line | Pointed to the countable version, such as `cmd_group` |
| A query OpenSearch rejects | OpenSearch's reason, so the agent can fix it |

Every query is kept word for word in both the call log and the MCP log, with a reason the agent has to give.

## Beyond the event logs

- **Artifacts:** `programs_run`, `file_activity` and `user_activity` cover prefetch, Amcache, BAM, SRUM, the MFT, USN journal,
  shellbags, browser history and more. Each answer says what the artifact proves, and which ones a host doesn't have.
- **Rare values:** `rare_values` finds paths, commands and services seen on the fewest hosts. User names, versions and ids
  become placeholders first. The trade-off: something hidden in a random-looking folder can group with normal programs that
  do the same, so rarity is one lead, not a filter.
- **Baseline:** load a clean image of the same Windows build named `BASELINE-something.E01`. What it contains is taken off
  the rare list. It stays out of every other answer.
- **Clocks:** ingest reports time changes, logs that jump backwards, and how far apart two hosts were, measured from Kerberos
  logons they share. It needs three that agree to within 2 seconds; otherwise it says unknown. Times are never altered.

**Loaded a case with an older build?** Run ingest again with `--replace`. The old records lack the new fields.

## Logs in any other format

Put firewall logs, configs and exports in `/srv/rir/evidence/<case>/logs/`. The agent reads a sample, works out the format and
tests it. Then ordinary code, not the model, reads every line.

- **Handles:** Apache, nginx, IIS and syslog without any pattern. Also key=value, CSV, JSON, anything a pattern can
  describe, plain text for configs, and `.gz`.
- **Refused if:** under 95% of records fit, values are the wrong kind (a word in an address field), or times are in the future.
- **Nothing is dropped:** lines that don't fit are kept as text, and the count in the index must equal the count in the file.
- **You can check it:** `sudo host/case.py logs ir-2026-0001` shows how each file was read and why. `rir-ok` names the line to
  check whenever a finding rests on one.
- **What it can't catch:** a format that fits but is misunderstood, such as source and destination swapped, or a timezone the
  file doesn't state. Look at one record yourself before relying on a new log type.
- **Not covered:** packet captures and other binary files. Convert those to text first, for example with Zeek.

### Cloud logs

Put shared files in one folder for each cloud, such as `/srv/rir/evidence/<case>/logs/aws/`, in any layout. RocketIR never
connects to a cloud and needs no cloud keys.

| Cloud | Reads |
|---|---|
| AWS | CloudTrail files from S3, `lookup-events` output, Athena results, Security Lake as JSON, and the console's CSV |
| Azure and Entra | Files from a diagnostic setting, `az monitor activity-log list`, Log Analytics exports, Purview audit exports, and sign-in or audit logs from the portal as JSON or CSV |
| Google Cloud | Audit logs exported to a bucket or BigQuery, and `gcloud logging read` output as JSON or YAML |
| Any of them | The original records inside a Splunk, Elastic, CloudWatch Logs or EventBridge export, as JSON or CSV |

- **One piece of evidence for each account, subscription, tenant or project.** It shows on the evidence list and must be checked before the report, like a host.
- **Repeats are removed**, and two different records with the same ID are kept and marked.
- **It says what is missing:** regions or kinds of log with no records, and reads that were never recorded.
- **AWS digest files prove more.** Copy the `CloudTrail-Digest` folder too, and RocketIR lists files AWS delivered that you don't have,
  and files changed since. To check AWS's signatures as well, save the public keys in the same folder:
  `aws cloudtrail list-public-keys --start-time ... --end-time ... > keys.json`, once for each region.
- **The newest digest in each region can't be verified**, because its signature is written in the next one.
- **The cloud's own files are best.** A search tool returns only what its query asked for. Athena, Log Analytics, Purview, BigQuery and the
  consoles also rewrite the records and drop details. Those load too, are marked `cloud_export`, and the agent is told what that means.
- **From Elastic, export `event.original`. From Splunk, export `_raw`.** Without them the original record is gone, and RocketIR says so.
- **Three tools for all clouds:** `cloud_activity`, `follow_access` and `automation_signs`, with six playbooks.
- **`automation_signs` answers for each actor**, because most companies run some automation. It lists the attacker, the deployment tool and the
  audit script apart, and says which of them are new. It names a tool such as ARTEX only on two kinds of mark, or one mark on three kinds
  of call. It never says an AI was in control, because logs can't show that.
- **It flags a server's credentials used away from the server:** from a second address, from an address people work from, or by a desktop program.
- **Not covered yet:** Parquet and Avro files, and pulling logs straight from a cloud.

### Very large files

1. `rir-survey` sizes up a file in seconds, by looking at 40 places in it.
2. The agent scans all of it with its own script. A template that uses several cores is in `/opt/rir/guides/`.
3. It decides whether the whole file or a part is needed, gives its reason, and you approve in `rir-ok`. You see the filter
   and a sample of what it leaves out.
4. Until the rest is loaded, every answer that touches the file says it is only partly loaded.

Two limits, for two different things:

- **1 GB to load** without asking you, for all the files in one load together. A `.gz` counts at its unpacked size. Loading is a
  database import: it takes time and disk space, but no tokens. Loading only part of a file always asks, whatever its size.
- **30 KB to read** into the conversation, about 10,000 tokens. This is about the model's attention and, with Anthropic, cost.
  A rule stops the agent from reading a big file in pieces. Behind it is a real cap: one shell command returns at most
  10 KB, the same as Valhuntir's. Longer output goes to a file and the agent sees its first 2 KB.

Rotated logs load as one: the agent tries a folder or a pattern such as `logs/web/access.log*`, and you get one question at
most. The limit is per load, so several loads just under 1 GB don't ask.

Loading runs at roughly 8,000 web log lines a second per pass, with about three passes for a whole file. For 1 GB that is
around half an hour, plus OpenSearch's own time and disk space, which haven't been measured. Scripts are far faster, because they only look for one thing.

### Web logs

The agent has a guide for them. The main limits are in the logs themselves: a 200 doesn't prove an attack worked, POST
bodies aren't recorded, and behind a proxy the address is the proxy's. For Linux images, plaso's records are searchable,
but shortcuts such as `programs_run` and `logons` only cover Windows.

Firewall configs hold password hashes and keys. With an Anthropic model, they are sent out like everything else the agent reads.

## Three logs

| Log | Written by | Holds | Who can fake it |
|---|---|---|---|
| Call log | A root service on SIFT | Every tool call, shell commands included | An agent can add entries, only under its own name |
| MCP log | The MCP server | Every evidence, board and decision call, with a hash of each answer | No agent |
| Program log | The SIFT kernel (`auditd`) | Every program an agent's account starts | No agent |

All end up in `/srv/rir/audit/` on the host. `sudo host/case.py crosscheck ir-2026-0001` compares the first two. A
server call with no matching entry means the agent went around the harness.

### Using OpenRelik

Optional. RocketIR doesn't need it or install it.

Run Plaso, then psort with `json_line`; and Extraction (`evtx`), then Hayabusa CSV. Save the outputs in
`/srv/rir/processed/<case>/<image name>/`. Each image needs its own folder because OpenRelik's Hayabusa
file name has no host in it. OpenRelik skips shadow copies and psort's `-a`; `process.sh` includes both.

## Using your own Ollama server

Point the harness at it by IP and port, once for the VM or for a single case:

```bash
sudo ./setup-sift.sh --host-ip 10.0.20.10 --ca ca.crt --ollama 10.0.20.30:11434
sudo rir-case start ir-2026-0001 lionel --model ollama:qwen3-coder:30b --ollama 192.168.1.50:9000
```

Without `--ollama`, the container host on port 11434 is used. On the Ollama machine, set these and restart it:

```bash
OLLAMA_HOST=0.0.0.0:11434        # by default Ollama only answers its own machine
OLLAMA_CONTEXT_LENGTH=65536
OLLAMA_NO_CLOUD=1
```

**Ollama has no password.** Let only the SIFT VM's address reach that port.

`rir-case` checks the server before it opens the case. It stops if the model is missing, can't call tools, runs in
Ollama's cloud or has under 65,536 tokens of context, and it passes the real context size to Claude Code. Only private
addresses are accepted. The firewall opens that one address and port, and closes it when the case ends.

- **You need a GPU.** Ollama's docs ask for at least 24 GB of video memory for `qwen3-coder`, and more for long
  context. `rir-case` warns when the model doesn't fit.
- **Expect weaker work.** Smaller models misuse tools and miss leads more often. Compare both on the same test
  case before trusting one.
- No Ollama server yet? `sudo docker compose --profile ollama up -d` starts one on the container host.

Codex is configured for Ollama only and hasn't been tested. OpenAI's API has no fixed addresses, so this firewall
can't allow it safely; that needs a proxy that filters by host name.

## Long sessions

With Anthropic models the agent compacts at 400,000 tokens (`--compact-at`). Compaction loses detail, so the
rules tell the agent to save findings and notes as it goes, and `list_findings` reloads them.

## What stops what

| Attempt | Stopped by |
|---|---|
| Change evidence or a dataset | Read-only NFS export and mount |
| Send data to another site, or use DNS | SIFT firewall, applied to the agent's account |
| Query OpenSearch directly | No published port, and no password on SIFT |
| Read or message another case | The token decides the case; no tool accepts one |
| Touch a teammate's space | A VM each, or separate accounts with private views |
| Pose as a teammate | The server and the call log name the caller themselves |
| Log its own finding | That takes the investigator's key |
| Act without being logged | The hook blocks the call if logging fails |
| Change its own rules, settings or firewall | Owned by root; the agent can't use sudo |
| Invent evidence for a finding | Record refs, times and indicators are checked against the records; you decide on each finding |
| Swap an evidence file | Its hash no longer matches the register, so it isn't loaded |

## Known limits

- A tricked agent can still send a teammate's agent bad advice. The rules say to treat messages as claims, but rules
  are not a wall. The separate spaces are.
- Agents on the same model can share the same mistake, so a teammate's support is not proof.
- With mixed models on one case, an Ollama agent's messages reach Anthropic when a Claude agent reads them. Use
  `--local-only` to prevent that.
- Agents see messages at their next tool call. Nothing wakes an idle one.
- An Anthropic agent has to sign in again for each case, because each case gets a new account.
- The call log records the command that starts a script, not each file the script opens. `auditd` adds the programs
  it runs.
- Whatever the agent reads goes to the model provider when you use `--model anthropic`.
- TLS between containers isn't verified; that network is internal and has no outside route.
- Containers share a kernel. For real cases, run image processing on its own VM.
- Hashes of files the agent extracts aren't checked by the server. `rir-ok` marks them.

## Known gaps

Each has a number and status in [issues.md](issues.md), with a plain version in [issues-desc.md](issues-desc.md). Changes are in [CHANGELOG.md](CHANGELOG.md).

Most were found in a review of the code on 25 December 2026. Everything listed here is still open.

**Identity and access**

| Gap | What it means | Planned fix |
|---|---|---|
| Any investigator can decide on any finding on the case | A colleague's key can approve a low-confidence finding nobody challenged | Limit who decides, and ask for a written reason to skip a check |
| The skeptic uses the main agent's token | An agent could record its own challenge. Only `crosscheck` shows it, afterwards | A separate Linux account for the skeptic |
| The agent can read its own token | It could end up in the model's context | A local helper that adds the token |
| One access level, valid for 72 hours by default | Every agent can use all 40 tools | Narrower, shorter tokens |
| Approvals aren't signed | Someone with root on the container host could edit a decision and its hash together | Signed, chained decisions |
| Issuing and shutting off agents isn't logged | No record of who had access, or when | An identity log |
| Names given to `case.py --by` aren't checked | Host records show who someone said they were. There is no SSO or MFA | Real sign-in on the host |
| One database account reads every case | Only the MCP server's code keeps cases apart | An account per case |
| The log receiver has no sign-in or encryption | A machine on the lab network could send false entries and mislead `crosscheck`. Keep it on a private network | Mutual TLS |

**AI and performance**

- Two models solved the three made-up [lab](#the-lab-cases-with-a-known-answer) cases.
- A case needed 7 to 11 answers from a person in the first test. Nobody knows if people will start approving without reading.
- During a pause, or before the go-ahead, only the agent's rules stop it from reading files directly on SIFT.
- An agent that starts a second copy of Claude Code from its shell isn't counted towards the spending limit.
- Compaction at 400,000 tokens may be too late for good recall. Try 150,000 to 200,000 with `--compact-at`.
- The skeptic runs on the same model as the agent.
- The MCP server handles about 50 calls a second in all, and a second copy can't run beside it.

## The lab: cases with a known answer

`lab/make_case.py` makes up an intrusion at a small company: six hosts, about 44,000 events, as real `.plaso` files. The attacker's
choices come from a seed, and the answer is written to a separate file. The Hayabusa CSVs are imitations. Needs plaso installed.

```bash
python lab/make_case.py /tmp/ev /tmp/hay /tmp/answer.json 101         # leave out 101 for a random case
```

Put the `.plaso` files in the case's evidence folder and run `host/process.sh` on each. It copies and exports them instead of parsing a disk.
Copy each Hayabusa CSV into the matching `processed/<case>/<name>/` folder, then load the case as usual.

`lab/cloud_cases.py` makes six small cloud cases with answers: three AWS attacks, a harmless one, Azure and Google Cloud.
`mcp/tests/test_cloud.py` checks the cloud tools against them.

`lab/cloud_random.py 0 200` makes 200 random harmless AWS cases and some attacks, and counts wrong answers. Seeds from 100000 are held back: use them only
to score a finished change. `lab/check_kinds.py` counts how many of the actions in Sigma's and Elastic's public rules `cloud_activity` sorts.

`lab/score.py <server url> <ca.crt> <token file>=<answer.json> ...` asks the server for each step of the attack and checks what comes back.
It uses no model. A pass means the evidence can be found, not that a model would find it. Change one thing, then score the same cases and some new ones.

## Tests

```bash
pip install -r ingest/requirements.txt -r mcp/requirements.txt openpyxl python-docx
python -m unittest discover -s ingest/tests
python -m unittest discover -s mcp/tests
python -m unittest discover -s sift/tests
```

GitHub runs the same tests on every push.
