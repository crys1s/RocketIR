<div align="center">

<img src="rocketir_banner.png" alt="RocketIR"/>

# RocketIR v1

**An agentic AI-powered DFIR investigation platform for log2timeline data in OpenSearch.**

*"Ain't no thing like me, 'cept me." — Rocket Raccoon*

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![OpenSearch](https://img.shields.io/badge/OpenSearch-compatible-orange.svg)](https://opensearch.org/)
[![LiteLLM](https://img.shields.io/badge/LiteLLM-multi--provider-blue.svg)](https://github.com/BerriAI/litellm)
[![Langfuse](https://img.shields.io/badge/Langfuse-observability-orange.svg)](https://langfuse.com/)
[![Anthropic](https://img.shields.io/badge/AI-Claude%20Sonnet-blueviolet.svg)](https://www.anthropic.com/)
[![OpenAI](https://img.shields.io/badge/AI-GPT--4o-green.svg)](https://openai.com/)

</div>

---

> **RocketIR v2 is in [`v2/`](v2/README.md).** It's a rebuild with an MCP server, one agent per investigator, a shared case
> board, investigation playbooks, and Word and Excel reports. It's a test build that hasn't run on real cases or with a real model.
> See its [changelog](v2/CHANGELOG.md) and [open issues in plain words](v2/issues-desc.md). The rest of this page describes v1.

---

## What is RocketIR?

RocketIR is a **plan-and-execute DFIR agent** that investigates Windows endpoint compromises against log2timeline / plaso data indexed in OpenSearch. Like Rocket himself, it's small, fast, surprisingly dangerous, and knows exactly which tools to grab for the job.

You describe the incident. RocketIR builds the plan, fires 19 detection modules in parallel, chases down lateral movement, and hands you a structured report — all while keeping you in the loop as much or as little as you want.

Powered by **[LiteLLM](https://github.com/BerriAI/litellm)** — swap between Claude, GPT-4o, Gemini, Azure, or any other provider with a single environment variable. Optional **[Langfuse](https://langfuse.com/)** integration gives you full trace visibility (every LLM call + every tool span) and lets you compare how different models perform across the same investigation.

---

## How it works

```
scoping  -->  triage  -->  pivot  -->  reporting  -->  closed
```

| Phase | What happens |
|-------|-------------|
| **Scoping** | `discover_hosts` aggregates the OpenSearch index for ground-truth host names, then time window + scope are set against the canonical list |
| **Triage** | Fire all 19 detection modules in parallel against the scope |
| **Pivot** | Chase users across hosts, auto-expand scope on lateral movement |
| **Reporting** | Export CSV findings + chronological Markdown timeline |

> **Host discovery is non-negotiable.** Plaso splits host identity across `host_name` and `hostname.keyword` — agents that guess hostnames from user input miss data. `discover_hosts` queries both fields, merges results, and is now investigation principle #0: any new case starts there.

Each phase ends with the agent proposing next steps. You approve, redirect, or let it continue autonomously — depending on your chosen [interaction mode](#interaction-modes).

---

## Quickstart

```bash
pip install -r requirements.txt

# Provider + key (defaults to Claude Sonnet)
export ROCKETIR_MODEL="anthropic/claude-sonnet-4-6"
export ANTHROPIC_API_KEY="sk-ant-..."

# OpenSearch connection
export OPENSEARCH_HOST="localhost"
export OPENSEARCH_PORT="9201"
export OPENSEARCH_INDEX="pilot*"

python dfir_agent.py
```

**Pass model as a flag** or **resume a case** or **import Hayabusa at launch**:
```bash
python dfir_agent.py --model gpt-4o
python dfir_agent.py --case CASE-20260415-142301-abc123
python dfir_agent.py --hayabusa /cases/incident-001/hayabusa/
```

> No OpenSearch? RocketIR runs in **demo mode** — it walks through the full methodology and generates correct DSL queries even without a live cluster.

---

## LiteLLM — any model, one codebase

RocketIR uses [LiteLLM](https://github.com/BerriAI/litellm) as a provider-agnostic LLM layer. Tool schemas are in OpenAI format; LiteLLM handles per-provider translation automatically.

| Provider | Model string | API key env var |
|----------|-------------|-----------------|
| Anthropic | `anthropic/claude-sonnet-4-6` *(default)* | `ANTHROPIC_API_KEY` |
| OpenAI | `gpt-4o` | `OPENAI_API_KEY` |
| Azure OpenAI | `azure/gpt-4o` | `AZURE_API_KEY` |
| Google Gemini | `gemini/gemini-1.5-pro` | `GEMINI_API_KEY` |
| Local (Ollama) | `ollama/llama3` | *(none required)* |

Switch via `ROCKETIR_MODEL`, `--model`, or mid-session:

```
[triage] rocketir> model gpt-4o
  Model switched to: gpt-4o
  (takes effect on the next agent turn)
```

### Prompt caching for token efficiency

The system prompt is split into a **static block** (~1,500 tokens — plaso field guide, query construction rules, investigation principles) and a small **dynamic block** (~200 tokens — current phase, case state, interaction mode). The static block is sent with `cache_control: ephemeral`, so:

- **Anthropic** charges ~10% of normal token cost on cache hits — a 25-iteration agent turn costs ~3.4× a single prompt instead of 25×
- **OpenAI** automatically prefix-caches stable prefixes >1024 tokens — same effect, no marker needed
- **Gemini / Ollama** ignore the marker harmlessly

A triage sweep that previously cost ~40k input tokens now costs ~6k. **~7× cheaper iterations**, no configuration required.

---

## Langfuse — observability and model comparison

[Langfuse](https://langfuse.com/) is optional. When enabled, every agent turn produces a hierarchical trace:

```
agent_turn/triage  [trace]  — tags: [model, phase, mode, iter]
  ├── LLM: dfir_agent/triage  [generation]   — full prompt + tool call response
  ├── tool:run_triage_sweep   [span]         — inputs + 19 module results
  ├── LLM: dfir_agent/triage  [generation]   — model interprets findings
  ├── tool:record_finding     [span]         — inputs + finding_id
  └── tool:advance_phase      [span]         — inputs + ok
```

**Setup:**
```bash
export LANGFUSE_PUBLIC_KEY="pk-lf-..."
export LANGFUSE_SECRET_KEY="sk-lf-..."
# Self-hosted only:
export LANGFUSE_HOST="https://your-langfuse.internal"
```

The banner confirms the status at startup; tracing activates with no code changes.

### Comparing models

Each trace is tagged with the model string, phase, interaction mode, and iteration count. To compare two models on the same case:

1. Run with `ROCKETIR_MODEL=anthropic/claude-sonnet-4-6`, then again with `ROCKETIR_MODEL=gpt-4o`
2. In Langfuse → **Traces**, filter by tag and compare side-by-side:
   - **Latency** per turn and per iteration
   - **Token usage** (input, output, cached)
   - **Cost** (Langfuse has built-in pricing for major providers)
   - **Tool call depth** — how many iterations each model needed to complete a phase
3. Use **Sessions** view (each `case_id` is its own session) to see the full investigation arc per model
4. Drill into **Generations** filtered by `generation_name` (e.g. `dfir_agent/triage`) for phase-specific behavior

### Troubleshooting agent failures

The `tool:` spans capture the exact arguments each tool was called with and the structured response that came back. If a model is making bad queries or ignoring detection results, it's visible at the span level. **Export traces as JSONL** to build a fine-tuning dataset showing exactly how good runs unfolded — system prompt, every LLM decision, every tool call with its arguments, every tool result.

---

## Reliability & guardrails

| Guardrail | What it does | Where |
|-----------|-------------|-------|
| Transparent retries | LiteLLM retries transient 5xx + rate limits 3× before bubbling up. Auth errors still fail fast. | `num_retries=3` in `litellm.completion(...)` |
| Tool argument validation | Missing required args (e.g. `search_opensearch` without `query`, `load_tactic` without `user_consent_note`) return structured errors with recovery hints — never a Python `TypeError` to the model | `dispatch()` `_required` table |
| Search-size cap | `search_opensearch` `size` is clamped to 200 server-side; an oversized request gets a `note` field telling the model what was reduced | `_SEARCH_SIZE_CAP` in `agent_tools.py` |
| Tool-result slimming | OpenSearch hits drop `xml_string` / `strings` and truncate `message` to 500 chars before reaching the LLM (~3–5× smaller results) | `_slim_hit()` |
| History compaction | Once turn history grows past 16 messages, the older portion is replaced with a context-note placeholder (case state remains in the system prompt) | `_compact_history()` |
| Consent gating | `load_tactic` rejects calls without a non-empty `user_consent_note`; the case log records every SKILL detour | `tool_load_tactic()` |

## Testing

Stdlib `unittest`, no extra dependencies. Run from the repo root:

```bash
python -m unittest discover -s tests -v
```

Covers tool-result slimming, history compaction, dispatch arg validation, tactic file slicing, search size cap, severity ordering in case summaries, and the tools-array cache marker.

---

## Detection coverage (19 modules)

All run in parallel during triage. Each returns structured Finding objects with severity, confidence, and evidence fragments — never raw log dumps.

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
| `shadow_copy_deletion` | vssadmin/wmic/wbadmin shadow delete, BCDEdit recovery disable |
| `lolbin_execution` | certutil, mshta, regsvr32, wscript, cscript, rundll32, odbcconf, BITSAdmin |
| `wmi_persistence` | Sysmon 19/20/21 — WMI event filter, consumer, subscription binding |
| `process_injection` | Sysmon 8 (CreateRemoteThread) and 25 (process tampering / hollowing) |
| `c2_network_beacons` | Sysmon 3 — outbound connections from scripting/LOLBin processes |
| `dns_suspicious` | Sysmon 22 — DGA-pattern domains, suspicious TLDs, queries from LOLBin processes |

---

## SKILL library — optional MITRE ATT&CK detour

A curated, MITRE ATT&CK-indexed library of OpenSearch detections lives in `tactics/`. It's an **opt-in** deeper hunt — never the default path. The agent runs canned detections first; if a phase boundary or finding warrants a deeper dive, it asks via `request_human_input` whether to load a tactic. Only with explicit user consent does `load_tactic` return anything.

**Two-step loading keeps token usage bounded:**

1. First call (no `section`) — returns the **table of contents** for the chosen tactic: preamble + heading list, ~1–2k tokens.
2. Second call with `section="18"` or `section="LNK"` — returns just that **one detection's body** (~200–800 tokens). The agent copies the DSL, substitutes placeholders, and runs it via `search_opensearch`.

Tactic keys: `foundational`, `initial-access`, `execution`, `persistence`, `privilege-escalation`, `defense-evasion`, `credential-access`, `discovery`, `lateral-movement`, `collection`, `command-and-control`, `exfiltration`, `impact`, `edr-telemetry`.

Consent is recorded in the case log for auditability. Three independent guardrails enforce it: tool-level rejection of empty consent notes, dispatcher-level required-args validation, and the system-prompt workflow rule.

---

## Hayabusa integration

Already ran [Hayabusa](https://github.com/Yamato-Security/hayabusa) on your `.evtx` files? Drop the output directory in and RocketIR imports all Sigma rule hits as structured findings — treating them as ground-truth, high-confidence signals to pivot from.

```bash
python dfir_agent.py --hayabusa /path/to/hayabusa/output/
```

Mid-session: `hayabusa <dir>` to import, `hayabusa scan <dir>` to preview. Supports CSV, JSON, and JSONL. Auto-deduplicates on re-import. Findings are prefixed `[Hayabusa]` in the title.

---

## Interaction modes

| Mode | Behaviour |
|------|-----------|
| `finding` | Pause and ask after every significant finding |
| `phase` | Pause only at phase boundaries *(recommended)* |
| `major` | Pause only at major decisions (scope expansion, case close) |
| `manual` | Full autopilot — runs until done |

---

## REPL commands

| Command | Effect |
|---------|--------|
| `help` | Show command list |
| `status` | Print case summary |
| `findings [severity]` | List findings, optionally filtered |
| `hosts` | List hosts in scope |
| `phase <name>` | Manually advance phase |
| `mode <name>` | Change interaction mode mid-case |
| `model <model_string>` | Switch LLM provider/model mid-session |
| `hayabusa <dir>` | Import Hayabusa scan results |
| `hayabusa scan <dir>` | Preview Hayabusa files without importing |
| `export` | Export findings to CSV + Markdown timeline |
| `save` | Force-save case state |
| `exit` / `quit` | Save and exit |

Anything else is sent to the agent as a natural-language instruction.

---

## Case persistence

Every case is auto-saved to `cases/CASE-YYYYMMDD-HHMMSS-xxxxxx.json` after every agent turn. Resume any investigation at startup or via `--case <id>`. Export at any time to:

- `findings.csv` — structured findings table for SOC ticket import
- `timeline.md` — chronological analyst-readable narrative
- `case.json` — full machine-readable case dump

---

## Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `ROCKETIR_MODEL` | `anthropic/claude-sonnet-4-6` | LiteLLM model string |
| `ANTHROPIC_API_KEY` | — | Required for Anthropic models |
| `OPENAI_API_KEY` | — | Required for OpenAI models |
| `AZURE_API_KEY` | — | Required for Azure OpenAI models |
| `GEMINI_API_KEY` | — | Required for Google Gemini models |
| `OPENSEARCH_HOST` | `localhost` | OpenSearch hostname |
| `OPENSEARCH_PORT` | `9201` | OpenSearch port |
| `OPENSEARCH_INDEX` | `pilot*` | Index pattern to query |
| `OPENSEARCH_USER` | `admin` | OpenSearch username |
| `OPENSEARCH_PASS` | `StrongPassword123!` | OpenSearch password |
| `LANGFUSE_PUBLIC_KEY` | — | Enables Langfuse tracing when set |
| `LANGFUSE_SECRET_KEY` | — | Enables Langfuse tracing when set |
| `LANGFUSE_HOST` | Langfuse Cloud | Override for self-hosted Langfuse |

---

<div align="center">
<sub>Built for incident responders who don't have time to babysit queries.</sub>
</div>
