<div align="center">

<img src="https://upload.wikimedia.org/wikipedia/commons/d/dd/C2E2_2015_-_Rocket_Raccoon_%2816683662034%29.jpg" width="300" alt="Rocket Raccoon"/>

# RocketIR v1

**An agentic AI-powered DFIR investigation platform for log2timeline data in OpenSearch.**

*"Ain't no thing like me, 'cept me." — Rocket Raccoon*

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![OpenSearch](https://img.shields.io/badge/OpenSearch-compatible-orange.svg)](https://opensearch.org/)
[![Anthropic](https://img.shields.io/badge/AI-Claude%20Sonnet-blueviolet.svg)](https://www.anthropic.com/)
[![OpenAI](https://img.shields.io/badge/AI-GPT--4o-green.svg)](https://openai.com/)

</div>

---

## What is RocketIR?

RocketIR is a **plan-and-execute DFIR agent** that investigates Windows endpoint compromises against log2timeline / plaso data indexed in OpenSearch. Like Rocket himself, it's small, fast, surprisingly dangerous, and knows exactly which tools to grab for the job.

You describe the incident. RocketIR builds the plan, fires the detections, chases down lateral movement, and hands you a structured report — all while keeping you in the loop as much or as little as you want.

---

## How it works

The agent drives a structured, phased investigation:

```
scoping  ──►  triage  ──►  pivot  ──►  reporting  ──►  closed
```

| Phase | What happens |
|-------|-------------|
| **Scoping** | Establish the time window and initial hosts of interest |
| **Triage** | Fire all 13 detection modules in parallel against the scope |
| **Pivot** | Chase users across hosts, auto-expand scope on lateral movement |
| **Reporting** | Export CSV findings + chronological Markdown timeline |

---

## Detection coverage (13 modules)

| Module | What it hunts |
|--------|--------------|
| `log_clearing` | Event 1102/1100/4719 — audit log tampering |
| `user_account_changes` | 4720/4728/4732/4756 — account creates, group adds |
| `ad_attacks` | Kerberoast, AS-REP roast, DCSync |
| `remote_management_tools` | AnyDesk, TeamViewer, ScreenConnect, RustDesk, etc. |
| `file_transfer_tools` | rclone, MEGA, WinSCP, FileZilla, BITS |
| `suspicious_powershell` | `-enc`, IEX, AMSI bypass, Mimikatz syntax |
| `suspicious_logins` | All 4624 logon types — RDP, explicit creds, PtH |
| `amcache_shimcache` | Execution from AppData / Temp / Recycle.Bin |
| `suspicious_installs` | 7045/4697 service installs, MSI events |
| `credential_dumping` | LSASS access, comsvcs MiniDump, ProcDump |
| `lateral_movement` | PsExec, wmiexec, PSRemoting, pass-the-hash |
| `persistence` | Scheduled tasks, Run keys, Winlogon, IFEO |
| `brute_force` | 4625/4771/4776 spikes, password spray patterns |

---

## Hayabusa integration

Already ran [Hayabusa](https://github.com/Yamato-Security/hayabusa) on your `.evtx` files? Drop the output directory in and RocketIR will import all Sigma rule hits as structured findings — treating them as ground-truth, high-confidence signals to pivot from.

```bash
python dfir_agent.py --hayabusa /path/to/hayabusa/output/
```

Supports CSV, JSON, and JSONL output formats. Auto-deduplicates on re-import.

---

## Two flavours

| Variant | Model | Location |
|---------|-------|----------|
| `Anthropic/` | Claude Sonnet (parallel tool use) | `Anthropic/dfir_agent.py` |
| `OpenAI/` | GPT-4o (function calling) | `OpenAI/dfir_agent.py` |

Same case state, same 13 detections, same tool surface — just different AI backends.

---

## Quickstart

```bash
pip install -r requirements.txt

export ANTHROPIC_API_KEY="sk-ant-..."   # or OPENAI_API_KEY for the OpenAI variant
export OPENSEARCH_HOST="localhost"
export OPENSEARCH_PORT="9200"
export OPENSEARCH_INDEX="*"

python dfir_agent.py
```

> No OpenSearch? No problem — RocketIR runs in **demo mode**, walking through the full methodology and generating correct DSL queries even without a live cluster.

---

## Interaction modes

You control how autonomously the agent runs:

| Mode | Behaviour |
|------|-----------|
| `finding` | Pause and ask after every significant finding |
| `phase` | Pause only at phase boundaries *(recommended)* |
| `major` | Pause only at major decisions (scope changes, case close) |
| `manual` | Full autopilot — RocketIR runs until done |

---

## Case persistence

Every case is saved to `cases/CASE-YYYYMMDD-HHMMSS-xxxxxx.json`. Resume any investigation at startup. Export at any time to:

- `findings.csv` — structured findings table for SOC ticket import
- `timeline.md` — chronological analyst-readable narrative
- `case.json` — full machine-readable case dump

---

<div align="center">
<sub>Built for incident responders who don't have time to babysit queries.</sub>
</div>
