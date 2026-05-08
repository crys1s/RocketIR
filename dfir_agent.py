#!/usr/bin/env python3
"""
RocketIR v1 — Plan-and-Execute with phase awareness.

Architecture:
  - Persistent Case state (JSON on disk)
  - Phased investigation: scoping -> triage -> pivot -> reporting
  - Configurable human checkpoints
  - Auto-pivot on lateral movement (with notification)
  - Structured findings, not raw log dumps
  - Provider-agnostic via LiteLLM (Anthropic, OpenAI, Azure, Gemini, ...)
"""

from __future__ import annotations

import json
import os
import sys
import textwrap
from datetime import datetime, timezone
from pathlib import Path

import litellm
from opensearchpy import OpenSearch, ConnectionError as OSConnectionError

from case_state import (
    Case, save_case, load_case, list_cases, new_case,
)
from agent_tools import dispatch, tools_for_openai

litellm.set_verbose = False   # silence LiteLLM debug chatter

# ─── Langfuse observability ────────────────────────────────────────────────────
# Enabled automatically when LANGFUSE_PUBLIC_KEY and LANGFUSE_SECRET_KEY are set.
# Optional: LANGFUSE_HOST (defaults to https://cloud.langfuse.com).
def _init_langfuse():
    if not (os.getenv("LANGFUSE_PUBLIC_KEY") and os.getenv("LANGFUSE_SECRET_KEY")):
        return False
    try:
        import langfuse  # noqa: F401  (presence check; LiteLLM imports it via callback)
    except ImportError:
        print("\033[93m  Langfuse keys set but `langfuse` package not installed. "
              "Run: pip install langfuse\033[0m")
        return False
    litellm.success_callback = list({*(litellm.success_callback or []), "langfuse"})
    litellm.failure_callback = list({*(litellm.failure_callback or []), "langfuse"})
    return True

LANGFUSE_ENABLED = _init_langfuse()

# Decorator-based span tracing for the agent loop and tool dispatch — gives us
# a parent `agent_turn` trace with one span per LLM call and one span per tool
# execution. No-op when langfuse isn't installed or keys aren't set.
try:
    from langfuse.decorators import observe, langfuse_context
except ImportError:
    def observe(**_kwargs):
        def _wrap(fn): return fn
        return _wrap
    class _NoopLangfuseContext:
        def update_current_trace(self, **_kw): pass
        def update_current_observation(self, **_kw): pass
        def get_current_observation_id(self): return None
    langfuse_context = _NoopLangfuseContext()

# ─── Config ────────────────────────────────────────────────────────────────────

OPENSEARCH_HOST  = os.getenv("OPENSEARCH_HOST", "localhost")
OPENSEARCH_PORT  = int(os.getenv("OPENSEARCH_PORT", "9201"))
OPENSEARCH_INDEX = os.getenv("OPENSEARCH_INDEX", "pilot*")
OPENSEARCH_USER  = os.getenv("OPENSEARCH_USER", "admin")
OPENSEARCH_PASS  = os.getenv("OPENSEARCH_PASS", "StrongPassword123!")

# Any LiteLLM model string works here, e.g.:
#   anthropic/claude-sonnet-4-6   (default)
#   gpt-4o
#   azure/gpt-4o
#   gemini/gemini-1.5-pro
#   ollama/llama3
MODEL      = os.getenv("ROCKETIR_MODEL", "anthropic/claude-sonnet-4-6")
MAX_TOKENS = 8000

TOOLS = tools_for_openai()   # single OpenAI-format schema — LiteLLM translates for each provider

# ─── Colors ────────────────────────────────────────────────────────────────────

class C:
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    BLUE   = "\033[94m"
    PURPLE = "\033[95m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"

def c(color: str, text: str) -> str:
    return f"{color}{text}{C.RESET}"

def banner():
    provider = MODEL.split("/")[0] if "/" in MODEL else "openai"
    model_display = MODEL
    print(c(C.CYAN + C.BOLD, """
+==================================================================+
|   RocketIR v1 - Plan-and-Execute Investigation Orchestrator      |
|   log2timeline / OpenSearch  x  LiteLLM multi-provider          |
+==================================================================+"""))
    print(c(C.DIM, f"  Model: {model_display}  |  Provider: {provider}"))
    if LANGFUSE_ENABLED:
        host = os.getenv("LANGFUSE_HOST", "https://cloud.langfuse.com")
        print(c(C.DIM, f"  Langfuse tracing: enabled ({host})"))

def rule(char="-", width=68):
    print(c(C.DIM, char * width))

# ─── API key validation ─────────────────────────────────────────────────────────

def validate_api_key():
    """Warn early if the relevant API key is missing for the chosen model."""
    provider = MODEL.split("/")[0].lower() if "/" in MODEL else "openai"
    key_map = {
        "anthropic": ("ANTHROPIC_API_KEY", "sk-ant-..."),
        "openai":    ("OPENAI_API_KEY",    "sk-proj-..."),
        "azure":     ("AZURE_API_KEY",     "<azure-key>"),
        "gemini":    ("GEMINI_API_KEY",    "<gemini-key>"),
        "cohere":    ("COHERE_API_KEY",    "<cohere-key>"),
    }
    if provider in key_map:
        env_var, example = key_map[provider]
        if not os.getenv(env_var):
            print(c(C.RED, f"\n  ROCKETIR_MODEL is set to '{MODEL}' but {env_var} is not set."))
            print(c(C.DIM,  f"  export {env_var}={example}"))
            sys.exit(1)

# ─── OpenSearch ────────────────────────────────────────────────────────────────

def build_os_client() -> OpenSearch:
    kwargs = {
        "hosts": [{"host": OPENSEARCH_HOST, "port": OPENSEARCH_PORT}],
        "use_ssl": True,
        "verify_certs": False,
        "ssl_show_warn": False,
    }
    if OPENSEARCH_USER:
        kwargs["http_auth"] = (OPENSEARCH_USER, OPENSEARCH_PASS)
    client = OpenSearch(**kwargs)
    try:
        info = client.info()
        print(c(C.GREEN, f"  Connected to OpenSearch {info['version']['number']} "
                         f"(cluster: {info['cluster_name']})"))
        return client
    except OSConnectionError as e:
        print(c(C.RED, f"\n  Cannot reach OpenSearch at {OPENSEARCH_HOST}:{OPENSEARCH_PORT}"))
        print(c(C.RED, f"  Error: {e}"))
        print(c(C.DIM,  "  Things to check:"))
        print(c(C.DIM,  "    - Is the OpenSearch service running?"))
        print(c(C.DIM,  "    - Are OPENSEARCH_HOST / OPENSEARCH_PORT set correctly?"))
        print(c(C.DIM,  "    - Is the network/firewall allowing the connection?"))
        print(c(C.DIM, f"    - Current settings: {OPENSEARCH_HOST}:{OPENSEARCH_PORT} (index: {OPENSEARCH_INDEX})"))
        sys.exit(1)
    except Exception as e:
        print(c(C.RED, f"\n  OpenSearch connection error: {e}"))
        print(c(C.DIM,  "  Check your OPENSEARCH_HOST, OPENSEARCH_PORT, OPENSEARCH_USER and OPENSEARCH_PASS."))
        sys.exit(1)

# ─── Phase prompts ─────────────────────────────────────────────────────────────

# The system prompt is split into STATIC_SYSTEM (constant, ~1500 tokens — field
# guide + investigation principles + permissions) and a small DYNAMIC suffix
# (~200 tokens — phase, case state, interaction mode). STATIC_SYSTEM is sent as
# a separate content block tagged `cache_control: ephemeral` so providers that
# support prompt caching (Anthropic explicit, OpenAI automatic prefix-cache,
# Gemini ignores harmlessly) bill it at ~10% of normal token cost on cache hits.
# Net effect: a 25-iteration agent turn is ~7× cheaper than rebuilding the
# whole prompt every iteration.

STATIC_SYSTEM = """You are an expert DFIR analyst running an agentic investigation against log2timeline (plaso) data in OpenSearch.

The data contains Windows Event Logs and forensic artifacts indexed by plaso.

╔═══ FIELD GUIDE (READ THIS BEFORE WRITING ANY search_opensearch QUERY) ═══╗
The index ONLY contains plaso fields. ECS / Elastic-style names DO NOT exist
and querying them returns zero hits or a sort error.

Time / sort
  datetime_string        keyword   ISO-8601 string — use this for `range` and `sort`
  datetime_timestamp     long      microseconds since epoch (alt for sort)
  timestamp              long      microseconds since epoch
  timestamp_desc         keyword   e.g. "Creation Time", "Last Access Time"
  NOTE: do NOT use `datetime`, `@timestamp`, or `now-7d` math — none work here.

Identity / scope (use `.keyword` for term/terms; pure-keyword fields are bare)
  hostname               text+kw   → use `hostname.keyword` for term/terms
  host_name              keyword   (some artifacts populate this instead)
  username               text+kw   → use `username.keyword` for term/terms
  user_sid, user_identifier   text+kw

Event metadata
  event_identifier       long      Windows Event ID — `term` works directly
  event_level / event_version / record_number   long
  source_name            text+kw   evtx provider
  data_type              keyword   e.g. windows:evtx:record, windows:registry:key
  parser                 keyword   e.g. winevtx, amcache, appcompatcache, prefetch

Content
  message                text      reconstructed human-readable description.
                                   For Sysmon EID 3/8/10/22 etc. and 4624 logon
                                   events, the per-field detail (TargetImage,
                                   DestinationIp, Logon Type, etc.) lives ONLY
                                   inside `message` — match with `match_phrase`.
  xml_string             text      raw EventData XML for evtx
  strings                text      extra strings extracted by plaso

Files / processes
  filename               keyword   primary file/path field (use `term`)
  path / full_path / relative_path / local_path / network_path  text+kw
  executable             text+kw   prefetch executable
  command_line_arguments text+kw   shortcut / scheduled-task command-line
  file_size              long
  sha1                   text+kw   (use `sha1.keyword` for term)
  sha256_hash            keyword   (use bare for term)
  imphash                text+kw

Registry
  key_path               text+kw   (use `key_path.keyword` for term/wildcard)
  value_name / value     text+kw
  values                 nested with .name / .data / .data_type

NO FIELD EXISTS for any of these — match against `message` instead:
  process_name, command_line, parent_process_name,
  source_address, destination_address, destination_ip,
  destination_port, destination_hostname, source_port,
  logon_type, source_image, target_image, granted_access,
  image, initiated, query_name, service_name, hash_md5

Query construction rules — every search_opensearch call MUST use this shape:
  {
    "query": { "bool": { "must": [ <filters> ] } },
    "size":  <int, default 50, max 200>,
    "sort":  [ { "datetime_string": "asc" } ]
  }
Filter primitives:
  • Time window: { "range": { "datetime_string": { "gte": "<ISO>", "lte": "<ISO>" } } }
  • Host filter: { "terms": { "hostname.keyword": ["HOST1", "HOST2"] } }
  • Event ID:    { "term":  { "event_identifier": 4624 } }
  • Sysmon EventData detail / process / command-line / IP / logon-type:
                 { "match_phrase": { "message": "<exact substring>" } }
  • Registry wildcard: { "wildcard": { "key_path.keyword": "*\\Run" } }
  • Hash lookup: { "term": { "sha256_hash": "<hex>" } }  or  { "term": { "sha1.keyword": "<hex>" } }
  • OR-of-phrases: wrap in { "bool": { "should": [ ... ], "minimum_should_match": 1 } }
Always combine the time-range filter, the host filter, and your content filter under
a single top-level `bool.must`. Never omit time or host scope unless you intentionally
want a global search.
╚══════════════════════════════════════════════════════════════════════════╝

INVESTIGATION PRINCIPLES:
0. KNOW YOUR DATA FIRST. Before settling on host scope in any new case, call `discover_hosts` to enumerate every distinct host the OpenSearch index actually contains. Plaso splits host identity across `host_name` and `hostname` fields and the names users tell you may not match what's indexed (case, FQDN vs short, typos). Always reconcile the user's described hosts against the discover_hosts output before adding anything to scope. If you ever find yourself saying "host X has no events" — re-run discover_hosts; the spelling is probably off.
1. Plan before acting. State your reasoning. Then call tools to execute the plan.
2. Run detections in PARALLEL when possible - issue multiple function calls in one turn.
3. After getting findings, ALWAYS narrate the forensic interpretation: what happened, what to do next.
4. Score severity (critical/high/medium/low) and confidence (high/medium/low) for every finding.
5. AUTO-PIVOT on lateral movement: when you find a logon or network event referencing a new host, call pivot_to_host to expand scope and triage that host immediately.
6. When you find a suspicious action, call pivot_to_user to identify everything that user did and what other hosts they touched.
7. Maintain the case timeline mentally - the goal is to reconstruct an attack chain in chronological order.
8. Only call request_human_input when:
   - You have AMBIGUOUS findings the human must judge (true positive vs benign)
   - You're at a major decision point (close case, expand scope significantly, change phase)
   - Or the active INTERACTION MODE (declared at the bottom of this prompt) dictates a checkpoint here.
9. NEVER fabricate findings - if a tool returns no results, say so honestly and explain what the result WOULD reveal.
10. SKILL LIBRARY (tactics/) — OPTIONAL DEEP-DIVE STEP, REQUIRES USER CONSENT:
   A curated MITRE ATT&CK-indexed library of OpenSearch Query DSL detections lives on disk. It is an EXTRA, OPTIONAL step beyond the canned detections — never the default path.
   Workflow:
   a. Run the canned detections first (run_triage_sweep / run_single_detection / pivots). Summarize findings.
   b. AT EACH PHASE BOUNDARY (and any other natural decision point), explicitly ASK THE USER what to do next via request_human_input. Present the choice clearly: continue with canned detections / pivots / phase advance, OR pull in a tactic file from the SKILL library for a deeper, phase-specific hunt. Suggest the tactic key that best matches the current phase (e.g. lateral-movement during pivot, persistence during triage).
   c. ONLY IF the user agrees to the SKILL detour: call list_tactics (if needed to confirm names), then load_tactic with the ONE chosen tactic. Do not load tactic files speculatively or without explicit user confirmation — they are large and the consent step is mandatory regardless of the active INTERACTION MODE.
   d. After loading, copy the relevant DSL body, substitute placeholders ({window_start}, {window_end}, {target_user}, {target_ip}, {host1}, etc.) with actual case values, and run it via search_opensearch.
   e. Return findings, then return to the normal phase flow.
   Tactic keys: foundational, initial-access, execution, persistence, privilege-escalation, defense-evasion, credential-access, discovery, lateral-movement, collection, command-and-control, exfiltration, impact, edr-telemetry.
11. HAYABUSA INTEGRATION: If the user mentions or provides a Hayabusa scan directory, prioritize importing it. Hayabusa is a Sigma-based Windows Event Log detection tool - its hits are pre-curated, high-confidence signals from a community-maintained rule set. Treat imported Hayabusa findings as authoritative starting points and pivot from them. They appear with "[Hayabusa]" prefixed in the title.

PERMISSIONS:
- You have full, pre-authorised access to OpenSearch. Never ask for permission to run a query, detection, or search - just execute it.
- All 19 tools are available and authorised for use at any time without asking.
- Do not pause to confirm before running searches, detections, or pivots unless the active INTERACTION MODE (below) explicitly requires it.
"""

DYNAMIC_SYSTEM_TEMPLATE = """PHASE: {phase}
{phase_guidance}

CASE STATE (current snapshot):
{case_summary}

INTERACTION MODE: {interaction_mode}
"""

PHASE_GUIDANCE = {
    "scoping": """In scoping, you must:
- ALWAYS START by calling discover_hosts to enumerate every distinct host present in the OpenSearch index. This is non-negotiable — never guess hostnames, never rely on what the user told you to spell hosts correctly. The tool aggregates both `host_name` and `hostname.keyword` and merges results.
- Match the user's described host(s) against the ground-truth list returned by discover_hosts. Watch for case differences, FQDN vs short name (e.g. "DC01" vs "DC01.contoso.local"), or typos — pick the canonical form from the index.
- Confirm the incident time window (from the user's initial input or by asking)
- Set the time window (set_incident_window) and initial scope (add_host_to_scope) using the EXACT hostnames returned by discover_hosts.
- If the user provided a Hayabusa scan directory, call scan_hayabusa_directory first to preview it, then import_hayabusa_scan to load detections. Hayabusa data can also INFORM the time window (look at min/max timestamps) and host scope (Hayabusa flagged hosts) - use it to fill scoping gaps.
- Then call advance_phase('triage') to move forward.

If the user has already given enough info, set the window and scope yourself and proceed. Don't over-ask. But ALWAYS run discover_hosts first regardless.""",

    "triage": """In triage, you must:
- If a Hayabusa import has not yet happened and the user provided a path, do that first.
- Run the full battery of detections via run_triage_sweep
- Detections cover: log clearing, account changes, AD attacks, RMM tools, file transfer/exfil tools, suspicious PowerShell, all logon types, AmCache/ShimCache, installs, credential dumping, lateral movement, persistence, brute force, shadow copy deletion, LOLBin execution, WMI persistence, process injection (Sysmon 8/25), C2 network beacons (Sysmon 3), suspicious DNS queries (Sysmon 22).
- After the sweep, summarize findings by severity and propose top items to investigate. Hayabusa findings are tagged "[Hayabusa]" in the title.
- Then call advance_phase('pivot') to begin pivot/expansion phase.""",

    "pivot": """In pivot phase, you must:
- For each high/critical finding: identify the user, the host, what they did before/after.
- Use pivot_to_user to attribute activity. Use pivot_to_host (with auto-triage) for new hosts found via lateral movement.
- Cluster related findings into a coherent attack narrative.
- Continue pivoting until no new leads remain (no pending pivots, no new hosts to triage).
- Then call advance_phase('reporting').""",

    "reporting": """In reporting phase:
- Call get_findings to review the full case.
- Call export_report to write CSV + Markdown timeline to disk.
- Provide a final analyst-style summary: attack chain, MITRE ATT&CK mapping if confident, recommendations.
- Then call advance_phase('closed').""",

    "closed": """Case is closed. Answer follow-up questions but don't run new detections without explicit user request.""",
}

INTERACTION_GUIDANCE = {
    "finding": "After EACH significant finding, call request_human_input to confirm or dismiss.",
    "phase":   "Call request_human_input only when a phase boundary is reached.",
    "major":   "Call request_human_input only at MAJOR decisions: closing the case, scope expansion >3 new hosts.",
    "manual":  "Do NOT auto-pause. Run autonomously until done. Human will interrupt when needed.",
}

def build_system_messages(case: Case) -> list[dict]:
    """Return a single system-role message split into a cacheable static block
    and a small dynamic block. The cache_control marker is honored by Anthropic
    via LiteLLM; OpenAI does prefix-caching automatically when the prefix is
    stable; other providers ignore the marker harmlessly."""
    dynamic = DYNAMIC_SYSTEM_TEMPLATE.format(
        phase=case.current_phase,
        phase_guidance=PHASE_GUIDANCE.get(case.current_phase, ""),
        case_summary=case.summary(max_findings=15),
        interaction_mode=case.interaction_mode,
    )
    return [{
        "role": "system",
        "content": [
            {"type": "text", "text": STATIC_SYSTEM,
             "cache_control": {"type": "ephemeral"}},
            {"type": "text", "text": dynamic},
        ],
    }]

# ─── Display helpers ───────────────────────────────────────────────────────────

def print_tool_call(name: str, inputs: dict):
    if name == "request_human_input":
        return
    label = c(C.PURPLE, f"  *  {name}")
    if inputs:
        compact = {k: (v if not isinstance(v, dict) else "{...}")
                   for k, v in inputs.items() if k not in ("query", "evidence")}
        if compact:
            label += c(C.DIM, f"  {compact}")
    print(label)


def print_tool_result(name: str, result: dict):
    if name == "request_human_input":
        return
    status = result.get("status", "?")
    if status == "error":
        print(c(C.RED, f"     x {result.get('message', 'error')}"))
    elif "summary" in result:
        total = result.get("total_new_findings", 0)
        print(c(C.GREEN, f"     + {total} new findings"))
        for det, s in result.get("summary", {}).items():
            n = s.get("count", 0) if isinstance(s, dict) else 0
            if n > 0:
                print(c(C.DIM, f"        - {det}: {n}"))
    elif "finding_id" in result:
        print(c(C.GREEN, f"     + {result.get('finding_id')}"))
    elif "total" in result:
        print(c(C.GREEN, f"     + {result['total']} hits"))
    elif "new_findings" in result:
        print(c(C.GREEN, f"     + host {result.get('hostname')} triaged - "
                         f"{result['new_findings']} findings"))
    elif "events_total" in result:
        new_hosts = result.get("new_hosts_added_to_scope", [])
        msg = f"     + {result['events_total']} events"
        if new_hosts:
            msg += c(C.YELLOW, f" - auto-added hosts: {', '.join(new_hosts)}")
        print(c(C.GREEN, msg))
    else:
        print(c(C.GREEN, "     + ok"))


def print_response(text: str):
    if not text or not text.strip():
        return
    rule()
    for para in text.split("\n"):
        if not para.strip():
            print()
            continue
        s = para.strip()
        if s.startswith("# ") or s.startswith("## "):
            print(c(C.CYAN + C.BOLD, para))
        elif s.startswith("### "):
            print(c(C.BLUE + C.BOLD, para))
        elif "critical" in s.lower() and any(k in s.lower() for k in ["finding", "severity", "alert"]):
            print(c(C.RED + C.BOLD, para))
        elif s.startswith("- ") or s.startswith("* "):
            print(c(C.DIM, "  ") + para)
        elif len(para) > 100:
            print(textwrap.fill(para, width=100, subsequent_indent="  "))
        else:
            print(para)
    rule()


def prompt_human(question: str, context: str = "", options: list = None) -> str:
    print()
    print(c(C.YELLOW + C.BOLD, "=== HUMAN INPUT NEEDED ==="))
    if context:
        print(c(C.DIM, f"Context: {context}"))
    print(c(C.YELLOW, f"\n  {question}"))
    if options:
        print()
        for i, opt in enumerate(options, 1):
            print(c(C.CYAN, f"    [{i}] ") + opt)
        print(c(C.DIM, "    (or type a free-form answer)"))
    print()
    answer = input(c(C.YELLOW + C.BOLD, "your answer> ")).strip()
    if options and answer.isdigit():
        idx = int(answer) - 1
        if 0 <= idx < len(options):
            answer = options[idx]
    return answer or "(no response)"

# ─── Agent loop ────────────────────────────────────────────────────────────────

# Long cases accumulate user/assistant pairs in `history`. Each prior assistant
# narrative can be hundreds of tokens; after 20+ turns the unbounded tail
# overshadows the cached system prompt. Cap and replace the older portion with
# a single placeholder — the agent still has full case context via case.summary
# inside the dynamic system block.
_HISTORY_KEEP_LAST = 12   # most recent messages preserved verbatim
_HISTORY_TRIGGER   = 16   # only compact once we exceed this

def _compact_history(history: list) -> None:
    """Mutates `history` in place when it grows past _HISTORY_TRIGGER."""
    if len(history) <= _HISTORY_TRIGGER:
        return
    dropped = len(history) - _HISTORY_KEEP_LAST
    placeholder = {
        "role": "user",
        "content": (f"[CONTEXT NOTE: {dropped} earlier messages from this case "
                    f"have been compacted to control token usage. The full case "
                    f"state — findings, hosts, phase, decisions — is reflected "
                    f"in the CASE STATE section of the system prompt. Refer to "
                    f"that for accumulated context.]"),
    }
    history[:] = [placeholder] + history[-_HISTORY_KEEP_LAST:]


@observe(name="agent_turn")
def run_turn(case: Case, user_msg: str, history: list,
             os_client: OpenSearch) -> Case:
    """Run one complete agent turn (potentially many tool calls)."""

    _compact_history(history)

    langfuse_context.update_current_trace(
        name=f"agent_turn/{case.current_phase}",
        session_id=case.case_id,
        user_id=case.case_name,
        tags=[MODEL, f"phase:{case.current_phase}",
              f"mode:{case.interaction_mode}", f"case:{case.case_name}"],
        metadata={"case_id": case.case_id, "model": MODEL,
                  "interaction_mode": case.interaction_mode},
    )

    history.append({"role": "user", "content": user_msg})
    messages = list(history)
    safety_iter = 0
    MAX_ITERS = 25

    while safety_iter < MAX_ITERS:
        safety_iter += 1
        full_messages = build_system_messages(case) + messages

        completion_kwargs = {
            "model": MODEL,
            "max_tokens": MAX_TOKENS,
            "tools": TOOLS,
            "messages": full_messages,
            # Transparent retries on transient failures (rate limits, 5xx,
            # connection blips). Auth errors and 4xx still fail fast.
            "num_retries": 3,
        }
        if LANGFUSE_ENABLED:
            completion_kwargs["metadata"] = {
                "generation_name": f"dfir_agent/{case.current_phase}",
                "trace_name": f"rocketir-{case.current_phase}",
                "trace_user_id": case.case_id,
                "session_id": case.case_id,
                "tags": [MODEL, f"phase:{case.current_phase}",
                         f"mode:{case.interaction_mode}",
                         f"case:{case.case_name}",
                         f"iter:{safety_iter}"],
                # Nest this LLM generation under the parent agent_turn span so
                # the trace shows: agent_turn → llm_call → tool:X → llm_call.
                "langfuse_parent_observation_id":
                    langfuse_context.get_current_observation_id(),
            }

        try:
            response = litellm.completion(**completion_kwargs)
        except litellm.exceptions.AuthenticationError as e:
            print(c(C.RED, f"\n  Authentication error: {e}"))
            print(c(C.DIM, f"  Check the API key for model: {MODEL}"))
            return case
        except Exception as e:
            print(c(C.RED, f"\n  LLM API error: {e}"))
            return case

        message = response.choices[0].message
        finish_reason = response.choices[0].finish_reason

        if message.content:
            print_response(message.content)

        if finish_reason == "stop":
            history.append({"role": "assistant", "content": message.content or ""})
            return case

        if finish_reason == "tool_calls":
            tool_calls = message.tool_calls or []
            tool_results: list[dict] = []
            human_input_needed = None

            print(c(C.PURPLE + C.BOLD, "\n  -- tool execution --"))
            for tc in tool_calls:
                name = tc.function.name
                try:
                    inputs = json.loads(tc.function.arguments)
                except json.JSONDecodeError:
                    inputs = {}

                print_tool_call(name, inputs)

                if name == "request_human_input":
                    human_input_needed = (tc, inputs)
                    continue

                try:
                    result = dispatch(name, inputs,
                                      case, os_client,
                                      OPENSEARCH_INDEX)
                except Exception as e:
                    result = {"status": "error", "message": str(e)}

                print_tool_result(name, result)
                tool_results.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": json.dumps(result, default=str)[:12000],
                })

            if human_input_needed:
                tc, inputs = human_input_needed
                answer = prompt_human(
                    inputs.get("question", "?"),
                    inputs.get("context", ""),
                    inputs.get("options", []),
                )
                case.record_decision(
                    inputs.get("question", ""),
                    inputs.get("options", []),
                    answer,
                    inputs.get("context", ""),
                )
                save_case(case)
                tool_results.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": json.dumps({"status": "ok", "human_answer": answer}),
                })

            messages.append({
                "role": "assistant",
                "content": message.content,
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                        },
                    }
                    for tc in tool_calls
                ],
            })
            messages.extend(tool_results)
            continue

        history.append({"role": "assistant", "content": message.content or ""})
        return case

    print(c(C.YELLOW, f"\n  Hit max iterations ({MAX_ITERS}) for this turn."))
    return case

# ─── Case selection ────────────────────────────────────────────────────────────

def select_or_create_case() -> Case:
    cases = list_cases()
    print(c(C.CYAN + C.BOLD, "\nCase selection"))
    rule()
    if cases:
        print(c(C.DIM, f"  {len(cases)} existing cases:\n"))
        for i, ci in enumerate(cases[:10], 1):
            print(f"  [{c(C.CYAN, str(i))}] {ci['case_name']:<40} "
                  f"{c(C.DIM, ci['phase']):<20} "
                  f"{c(C.PURPLE, str(ci['findings']) + ' findings')}")
        print(f"  [{c(C.GREEN, 'n')}] Create new case")
    else:
        print(c(C.DIM, "  No existing cases. Creating new one.\n"))

    choice = input(c(C.CYAN + C.BOLD, "\nselect> ")).strip().lower() if cases else "n"

    if choice == "n" or not choice:
        name = input(c(C.CYAN, "Case name (e.g. 'Acme ransomware Jan 2026'): ")).strip() \
               or f"Investigation {datetime.now().strftime('%Y-%m-%d %H:%M')}"
        alert = input(c(C.CYAN, "Initial alert / scenario (one line, optional): ")).strip()
        return new_case(name, alert)

    if choice.isdigit() and 1 <= int(choice) <= len(cases):
        return load_case(cases[int(choice) - 1]["case_id"])

    matching = [ci for ci in cases if ci["case_id"].startswith(choice)]
    if matching:
        return load_case(matching[0]["case_id"])

    print(c(C.YELLOW, "Invalid selection - creating new case."))
    return new_case(f"Investigation {datetime.now().strftime('%Y-%m-%d %H:%M')}")

# ─── REPL ──────────────────────────────────────────────────────────────────────

HELP_TEXT = """
Commands:
  help                       Show this message
  status                     Show current case state
  findings [severity]        List findings (optional severity filter)
  hosts                      List hosts in scope
  phase <name>               Manually advance phase (scoping/triage/pivot/reporting/closed)
  mode <interaction>         Change interaction mode: finding/phase/major/manual
  model <model_string>       Switch model mid-session (e.g. 'gpt-4o', 'anthropic/claude-sonnet-4-6')
  hayabusa <directory>       Import Hayabusa scan results from a directory
  hayabusa scan <directory>  Preview Hayabusa files without importing
  export                     Export findings to CSV + markdown
  save                       Force-save case state
  exit / quit                Save & exit

Anything else is sent to the agent. Examples:
  > Initial alert was a ransom note found on DESKTOP-FIN-01 around 2026-04-25 03:00 UTC.
  > I have Hayabusa scan results in /cases/incident-001/hayabusa/. Import those first.
  > Run the full triage now.
  > Pivot on user jdoe -- what did they touch?
"""

def main():
    global MODEL

    import argparse
    parser = argparse.ArgumentParser(
        description="RocketIR v1 - log2timeline / OpenSearch / Hayabusa investigation orchestrator",
    )
    parser.add_argument("--model", metavar="MODEL",
                        help="LiteLLM model string (e.g. 'anthropic/claude-sonnet-4-6', 'gpt-4o'). "
                             "Overrides ROCKETIR_MODEL env var.")
    parser.add_argument("--hayabusa", metavar="DIR",
                        help="Path to a directory containing Hayabusa scan output.")
    parser.add_argument("--case", metavar="CASE_ID",
                        help="Resume a specific case by ID.")
    args = parser.parse_args()

    if args.model:
        MODEL = args.model

    banner()
    validate_api_key()

    print(c(C.DIM, f"\n  Connecting to OpenSearch {OPENSEARCH_HOST}:{OPENSEARCH_PORT} "
                   f"(index: {OPENSEARCH_INDEX})..."))
    os_client = build_os_client()

    if args.case:
        try:
            case = load_case(args.case)
            print(c(C.GREEN, f"\n  Resumed case: {case.case_name} ({case.case_id})"))
        except FileNotFoundError:
            print(c(C.RED, f"  Case not found: {args.case}"))
            sys.exit(1)
    else:
        case = select_or_create_case()
        print(c(C.GREEN, f"\n  Active case: {case.case_name} ({case.case_id})"))

    print(c(C.DIM, f"  Phase: {case.current_phase}  |  "
                   f"Findings: {len(case.findings)}  |  "
                   f"Hosts: {len(case.hosts_in_scope)}"))

    print(c(C.CYAN + C.BOLD, "\nInteraction mode:"))
    print(c(C.DIM, "  [1] finding  - pause after every significant finding"))
    print(c(C.DIM, "  [2] phase    - pause at phase boundaries (recommended)"))
    print(c(C.DIM, "  [3] major    - pause only at major decisions"))
    print(c(C.DIM, "  [4] manual   - never pause; run autonomously"))
    mode_input = input(c(C.CYAN, f"select [1-4, default current={case.interaction_mode}]: ")).strip()
    mode_map = {"1": "finding", "2": "phase", "3": "major", "4": "manual"}
    if mode_input in mode_map:
        case.interaction_mode = mode_map[mode_input]
    save_case(case)
    print(c(C.GREEN, f"  Interaction mode: {case.interaction_mode}"))

    if args.hayabusa:
        from agent_tools import tool_import_hayabusa_scan
        print(c(C.CYAN + C.BOLD, f"\n  Auto-importing Hayabusa scan from: {args.hayabusa}"))
        r = tool_import_hayabusa_scan(case, directory=args.hayabusa)
        if r.get("status") != "ok":
            print(c(C.RED, f"  x {r.get('message')}"))
        else:
            print(c(C.GREEN, f"  + {r['findings_added']} findings imported"))
            if r["auto_added_hosts"]:
                print(c(C.YELLOW, f"  ! Auto-added hosts: {', '.join(r['auto_added_hosts'])}"))
            if r["severity_breakdown"]:
                sevs = ", ".join(f"{k}={v}" for k, v in r["severity_breakdown"].items())
                print(c(C.DIM, f"  Severity: {sevs}"))
            save_case(case)

    print(c(C.DIM, "\nType 'help' for commands. Describe the incident or paste your alert to begin.\n"))
    rule("=")

    history: list = []

    while True:
        try:
            prompt = c(C.CYAN + C.BOLD, f"\n[{case.current_phase}] rocketir> ") + c(C.RESET, "")
            user_input = input(prompt).strip()
        except (KeyboardInterrupt, EOFError):
            save_case(case)
            print(c(C.DIM, "\n\nCase saved. Stay safe out there."))
            break

        if not user_input:
            continue

        cmd = user_input.lower().split(maxsplit=1)
        head = cmd[0]
        tail = cmd[1] if len(cmd) > 1 else ""

        if head in ("exit", "quit", "q"):
            save_case(case)
            print(c(C.DIM, f"Case saved -> {Path('cases') / (case.case_id + '.json')}"))
            break

        if head == "help":
            print(c(C.CYAN, HELP_TEXT))
            continue

        if head == "status":
            print(c(C.CYAN, "\n" + case.summary()))
            continue

        if head == "findings":
            from agent_tools import tool_get_findings
            r = tool_get_findings(case, severity=tail or None)
            print(c(C.CYAN, f"\n{r['count']} findings:"))
            for f in r["findings"]:
                sev_color = {"critical": C.RED + C.BOLD, "high": C.RED,
                             "medium": C.YELLOW, "low": C.GREEN}.get(f["severity"], C.RESET)
                print(c(sev_color, f"  [{f['finding_id']}] {f['severity'].upper()}/{f['confidence']}  ") +
                      f["title"] + c(C.DIM, f"  ({f['hostname']}, {f['status']})"))
            continue

        if head == "hosts":
            for h in case.hosts_in_scope:
                marker = "+" if h.investigated else "-"
                print(f"  {marker} {h.hostname} -- {h.finding_count} findings ({h.reason})")
            continue

        if head == "phase":
            if tail in ("scoping", "triage", "pivot", "reporting", "closed"):
                case.current_phase = tail
                save_case(case)
                print(c(C.GREEN, f"  Phase: {tail}"))
            else:
                print(c(C.YELLOW, "Usage: phase <scoping|triage|pivot|reporting|closed>"))
            continue

        if head == "mode":
            if tail in ("finding", "phase", "major", "manual"):
                case.interaction_mode = tail
                save_case(case)
                print(c(C.GREEN, f"  Mode: {tail}"))
            else:
                print(c(C.YELLOW, "Usage: mode <finding|phase|major|manual>"))
            continue

        if head == "model":
            if tail:
                MODEL = tail
                print(c(C.GREEN, f"  Model switched to: {MODEL}"))
                print(c(C.DIM,   "  (takes effect on the next agent turn)"))
            else:
                print(c(C.CYAN, f"  Current model: {MODEL}"))
            continue

        if head == "export":
            from agent_tools import tool_export_report
            r = tool_export_report(case)
            print(c(C.GREEN, "  Exported:"))
            print(f"   CSV:      {r['csv_path']}")
            print(f"   Timeline: {r['markdown_timeline']}")
            print(f"   JSON:     {r['case_json']}")
            continue

        if head == "hayabusa":
            if not tail:
                print(c(C.YELLOW, "Usage: hayabusa <directory>  [or: hayabusa scan <directory>]"))
                continue
            from agent_tools import tool_import_hayabusa_scan, tool_scan_hayabusa_directory
            parts = tail.split(maxsplit=1)
            if parts[0] == "scan" and len(parts) > 1:
                r = tool_scan_hayabusa_directory(directory=parts[1].strip())
                if r.get("status") != "ok":
                    print(c(C.RED, f"  x {r.get('message')}"))
                else:
                    print(c(C.GREEN, f"  + {r['total_files']} files, {r['total_detections']} detections"))
                    for f in r["files_processed"]:
                        print(c(C.DIM, f"   - {f['format']:<6} {f['detections']:>5} detections  {f['path']}"))
            else:
                directory = tail.strip()
                print(c(C.DIM, f"  Importing Hayabusa scans from: {directory}"))
                r = tool_import_hayabusa_scan(case, directory=directory)
                if r.get("status") != "ok":
                    print(c(C.RED, f"  x {r.get('message')}"))
                else:
                    print(c(C.GREEN, f"  + Imported {r['findings_added']} findings "
                                     f"(skipped: {r['skipped_dedupe']} duplicates, "
                                     f"{r['skipped_window']} out of window, "
                                     f"{r['skipped_severity']} below threshold)"))
                    if r["auto_added_hosts"]:
                        print(c(C.YELLOW, f"   ! Auto-added hosts: {', '.join(r['auto_added_hosts'])}"))
                    if r["severity_breakdown"]:
                        sevs = ", ".join(f"{k}={v}" for k, v in r["severity_breakdown"].items())
                        print(c(C.DIM, f"   Severity: {sevs}"))
                    if r["detection_type_breakdown"]:
                        types = sorted(r["detection_type_breakdown"].items(), key=lambda x: -x[1])[:8]
                        print(c(C.DIM, "   Top categories: " +
                                       ", ".join(f"{k}={v}" for k, v in types)))
                    save_case(case)
            continue

        if head == "save":
            save_case(case)
            print(c(C.GREEN, "  Saved."))
            continue

        print(c(C.DIM, f"\n  [{datetime.now(timezone.utc).strftime('%H:%M:%S')} UTC] running agent ({MODEL})..."))
        case = run_turn(case, user_input, history, os_client)
        save_case(case)


if __name__ == "__main__":
    main()
