#!/usr/bin/env python3
"""
RocketIR v1 — Plan-and-Execute with phase awareness.

Architecture:
  - Persistent Case state (JSON on disk)
  - Phased investigation: scoping → triage → pivot → reporting
  - Configurable human checkpoints
  - Auto-pivot on lateral movement (with notification)
  - Structured findings, not raw log dumps
"""

from __future__ import annotations

import json
import os
import sys
import textwrap
from datetime import datetime, timezone
from pathlib import Path

import anthropic
from opensearchpy import OpenSearch, ConnectionError as OSConnectionError

from case_state import (
    Case, save_case, load_case, list_cases, new_case,
)
from agent_tools import TOOLS, dispatch


# ─── Config ────────────────────────────────────────────────────────────────────

OPENSEARCH_HOST = os.getenv("OPENSEARCH_HOST", "localhost")
OPENSEARCH_PORT = int(os.getenv("OPENSEARCH_PORT", "9201"))
OPENSEARCH_INDEX = os.getenv("OPENSEARCH_INDEX", "pilot*")
OPENSEARCH_USER = os.getenv("OPENSEARCH_USER", "admin")
OPENSEARCH_PASS = os.getenv("OPENSEARCH_PASS", "")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
MODEL = "claude-sonnet-4-6"
MAX_TOKENS = 8000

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
    print(c(C.CYAN + C.BOLD, """
╔══════════════════════════════════════════════════════════════════╗
║   RocketIR v1 — Plan-and-Execute Investigation Orchestrator      ║
║   log2timeline / OpenSearch  ·  claude-sonnet-4-6 + tool use                   ║
╚══════════════════════════════════════════════════════════════════╝"""))

def rule(char="─", width=68):
    print(c(C.DIM, char * width))

# ─── OpenSearch ────────────────────────────────────────────────────────────────

def build_os_client(retries: int = 3, retry_delay: float = 3.0) -> OpenSearch:
    import time
    kwargs = {
        "hosts": [{"host": OPENSEARCH_HOST, "port": OPENSEARCH_PORT}],
        "use_ssl": True,
        "verify_certs": False,
        "ssl_show_warn": False,
    }
    if OPENSEARCH_USER:
        kwargs["http_auth"] = (OPENSEARCH_USER, OPENSEARCH_PASS)
    client = OpenSearch(**kwargs)

    for attempt in range(1, retries + 1):
        try:
            info = client.info()
            print(c(C.GREEN, f"✓ Connected to OpenSearch {info['version']['number']} "
                             f"(cluster: {info['cluster_name']})"))
            return client
        except Exception as e:
            if attempt < retries:
                print(c(C.YELLOW, f"⚠ Connection attempt {attempt}/{retries} failed: {e}"))
                print(c(C.DIM, f"  Retrying in {retry_delay:.0f}s..."))
                time.sleep(retry_delay)
            else:
                print(c(C.RED, f"\n✗ OpenSearch unreachable after {retries} attempts."))
                print(c(C.RED, f"  Last error: {e}"))
                print(c(C.DIM, f"  Host:  {OPENSEARCH_HOST}:{OPENSEARCH_PORT}"))
                print(c(C.DIM, f"  Index: {OPENSEARCH_INDEX}"))
                print(c(C.DIM,  "  Check OPENSEARCH_HOST / OPENSEARCH_PORT / OPENSEARCH_USER / OPENSEARCH_PASS."))
                sys.exit(1)

# ─── Phase prompts ─────────────────────────────────────────────────────────────

BASE_SYSTEM = """You are an expert DFIR analyst running an agentic investigation against log2timeline data in OpenSearch.

The data contains Windows Event Logs and forensic artifacts. Common fields:
- datetime (ISO 8601), timestamp_desc, source_short (EVT/REG/PREFETCH/AMCACHE/SHIMCACHE/LNK)
- event_identifier (Windows Event ID), message, username, hostname
- process_name, process_path, parent_process_name, command_line
- registry_key, registry_value, file_path
- source_address, destination_address, logon_type
- hash_md5, hash_sha1, hash_sha256

INVESTIGATION PRINCIPLES:
1. Plan before acting. State your reasoning. Then call tools to execute the plan.
2. Run detections in PARALLEL when possible — Claude tool use supports issuing multiple tool calls in one turn.
3. After getting findings, ALWAYS narrate the forensic interpretation: what happened, what to do next.
4. Score severity (critical/high/medium/low) and confidence (high/medium/low) for every finding.
5. AUTO-PIVOT on lateral movement: when you find a logon or network event referencing a new host, call pivot_to_host to expand scope and triage that host immediately.
6. When you find a suspicious action, call pivot_to_user to identify everything that user did and what other hosts they touched.
7. Maintain the case timeline mentally — the goal is to reconstruct an attack chain in chronological order.
8. Only call request_human_input when:
   - You have AMBIGUOUS findings the human must judge (true positive vs benign)
   - You're at a major decision point (close case, expand scope significantly, change phase)
   - Or {interaction_mode} dictates a checkpoint here.
9. NEVER fabricate findings — if a tool returns no results or demo_mode, say so honestly and explain what the result WOULD reveal.
10. HAYABUSA INTEGRATION: If the user mentions or provides a Hayabusa scan directory, prioritize importing it. Hayabusa is a Sigma-based Windows Event Log detection tool — its hits are pre-curated, high-confidence signals from a community-maintained rule set. Treat imported Hayabusa findings as authoritative starting points and pivot from them. They appear with "[Hayabusa]" prefixed in the title.

PHASE: {phase}
{phase_guidance}

CASE STATE (current snapshot):
{case_summary}

INTERACTION MODE: {interaction_mode}
"""

PHASE_GUIDANCE = {
    "scoping": """In scoping, you must:
- Confirm the incident time window (from the user's initial input or by asking)
- Confirm the initial host(s) of interest
- Set the time window (set_incident_window) and initial scope (add_host_to_scope)
- If the user provided a Hayabusa scan directory, call scan_hayabusa_directory first to preview it, then import_hayabusa_scan to load detections. Hayabusa data can also INFORM the time window (look at min/max timestamps) and host scope (Hayabusa flagged hosts) — use it to fill scoping gaps.
- Then call advance_phase('triage') to move forward.

If the user has already given enough info, set the window and scope yourself and proceed. Don't over-ask.""",

    "triage": """In triage, you must:
- If a Hayabusa import has not yet happened and the user provided a path, do that first — Hayabusa Sigma rule hits are HIGH-VALUE prioritized detections that take precedence over raw heuristics.
- Run the full battery of detections via run_triage_sweep
- Detections cover: log clearing, account changes, AD attacks, RMM tools, file transfer/exfil tools, suspicious PowerShell, all logon types, AmCache/ShimCache, installs, credential dumping, lateral movement, persistence, brute force.
- After the sweep, summarize findings by severity and propose top items to investigate. Hayabusa findings are tagged "[Hayabusa]" in the title — give them weight as ground-truth Sigma matches.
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
    "phase":   "Call request_human_input only when a phase boundary is reached (scoping→triage, triage→pivot, etc).",
    "major":   "Call request_human_input only at MAJOR decisions: closing the case, scope expansion >3 new hosts.",
    "manual":  "Do NOT auto-pause. Run autonomously until done. Human will interrupt when needed.",
}

def build_system_prompt(case: Case) -> str:
    return BASE_SYSTEM.format(
        phase=case.current_phase,
        phase_guidance=PHASE_GUIDANCE.get(case.current_phase, ""),
        case_summary=case.summary(max_findings=15),
        interaction_mode=case.interaction_mode,
    )

# ─── Display helpers ───────────────────────────────────────────────────────────

def print_tool_call(name: str, inputs: dict):
    label = c(C.PURPLE, f"  ⚙  {name}")
    if name == "request_human_input":
        return  # Handled separately
    if inputs:
        # Compact display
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
        print(c(C.RED, f"     ✗ {result.get('message', 'error')}"))
    elif status == "demo_mode":
        print(c(C.YELLOW, "     ⚠ demo mode (no live cluster)"))
    elif "summary" in result:
        total = result.get("total_new_findings", 0)
        print(c(C.GREEN, f"     ✓ {total} new findings"))
        for det, s in result.get("summary", {}).items():
            n = s.get("count", 0) if isinstance(s, dict) else 0
            if n > 0:
                print(c(C.DIM, f"        • {det}: {n}"))
    elif "finding_id" in result:
        print(c(C.GREEN, f"     ✓ {result.get('finding_id')}"))
    elif "total" in result:
        print(c(C.GREEN, f"     ✓ {result['total']} hits"))
    elif "new_findings" in result:
        print(c(C.GREEN, f"     ✓ host {result.get('hostname')} triaged — "
                         f"{result['new_findings']} findings"))
    elif "events_total" in result:
        new_hosts = result.get("new_hosts_added_to_scope", [])
        msg = f"     ✓ {result['events_total']} events"
        if new_hosts:
            msg += c(C.YELLOW, f" — auto-added hosts: {', '.join(new_hosts)}")
        print(c(C.GREEN, msg))
    else:
        print(c(C.GREEN, f"     ✓ ok"))


def print_response(text: str):
    if not text.strip():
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
        elif s.startswith("- ") or s.startswith("* ") or s.startswith("• "):
            print(c(C.DIM, "  ") + para)
        elif len(para) > 100:
            print(textwrap.fill(para, width=100, subsequent_indent="  "))
        else:
            print(para)
    rule()


def prompt_human(question: str, context: str = "", options: list = None) -> str:
    print()
    print(c(C.YELLOW + C.BOLD, "═══ HUMAN INPUT NEEDED ═══"))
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

def run_turn(case: Case, user_msg: str, history: list,
             client: OpenSearch, connected: bool,
             anthropic_client: anthropic.Anthropic) -> Case:
    """Run one complete agent turn (potentially many tool calls)."""

    history.append({"role": "user", "content": user_msg})
    messages = list(history)
    safety_iter = 0
    MAX_ITERS = 25  # safety cap on tool-use iterations per turn

    while safety_iter < MAX_ITERS:
        safety_iter += 1
        system_prompt = build_system_prompt(case)

        try:
            response = anthropic_client.messages.create(
                model=MODEL,
                max_tokens=MAX_TOKENS,
                system=system_prompt,
                tools=TOOLS,
                messages=messages,
            )
        except anthropic.APIError as e:
            print(c(C.RED, f"\n✗ Anthropic API error: {e}"))
            return case

        # Print any reasoning text immediately
        for block in response.content:
            if hasattr(block, "text") and block.text:
                print_response(block.text)

        if response.stop_reason == "end_turn":
            history.append({"role": "assistant", "content": response.content})
            return case

        if response.stop_reason == "tool_use":
            tool_results = []
            human_input_needed = None

            print(c(C.PURPLE + C.BOLD, "\n  ── tool execution ──"))
            for block in response.content:
                if block.type != "tool_use":
                    continue
                print_tool_call(block.name, block.input)

                # Special handling: human input
                if block.name == "request_human_input":
                    human_input_needed = (block, block.input)
                    # Continue collecting other tool calls in this turn first
                    continue

                try:
                    result = dispatch(block.name, block.input,
                                      case, client if connected else None, OPENSEARCH_INDEX)
                except Exception as e:
                    result = {"status": "error", "message": str(e)}

                print_tool_result(block.name, result)
                tool_results.append({
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": json.dumps(result, default=str)[:12000],
                })

            # Now handle human input if requested
            if human_input_needed:
                block, inputs = human_input_needed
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
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": json.dumps({"status": "ok", "human_answer": answer}),
                })

            messages.append({"role": "assistant", "content": response.content})
            messages.append({"role": "user", "content": tool_results})
            continue

        # max_tokens or any other stop reason
        history.append({"role": "assistant", "content": response.content})
        return case

    print(c(C.YELLOW, f"\n⚠ Hit max iterations ({MAX_ITERS}) for this turn."))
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
                  f"{c(C.PURPLE, str(ci['findings'])+ ' findings')}")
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

    # Try to match case_id directly
    matching = [c for c in cases if c["case_id"].startswith(choice)]
    if matching:
        return load_case(matching[0]["case_id"])

    print(c(C.YELLOW, "Invalid selection — creating new case."))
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
  hayabusa <directory>       Import Hayabusa scan results from a directory
  hayabusa scan <directory>  Preview Hayabusa files without importing
  export                     Export findings to CSV + markdown
  save                       Force-save case state
  exit / quit                Save & exit

Anything else is sent to the agent. Examples:
  > Initial alert was a ransom note found on DESKTOP-FIN-01 around 2026-04-25 03:00 UTC.
    Investigate the prior 48 hours.
  > I have Hayabusa scan results in /cases/incident-001/hayabusa/. Import those first.
  > Run the full triage now.
  > Pivot on user jdoe — what did they touch?
  > Show me only the critical findings.
  > Export the report.
"""

def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="RocketIR v1 — log2timeline / OpenSearch / Hayabusa investigation orchestrator",
    )
    parser.add_argument("--hayabusa", metavar="DIR",
                        help="Path to a directory containing Hayabusa scan output "
                             "(CSV/JSON/JSONL). Imported automatically after case selection.")
    parser.add_argument("--case", metavar="CASE_ID",
                        help="Resume a specific case by ID (skips the selection menu).")
    args = parser.parse_args()

    banner()

    if not ANTHROPIC_API_KEY:
        print(c(C.RED, "\n✗ ANTHROPIC_API_KEY not set."))
        print(c(C.DIM, "  export ANTHROPIC_API_KEY=sk-ant-..."))
        sys.exit(1)

    anthropic_client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)

    print(c(C.DIM, f"\nConnecting to OpenSearch {OPENSEARCH_HOST}:{OPENSEARCH_PORT} (index: {OPENSEARCH_INDEX})..."))
    client = build_os_client()
    connected = True

    # Pick / create a case
    if args.case:
        try:
            case = load_case(args.case)
            print(c(C.GREEN, f"\n✓ Resumed case: {case.case_name} ({case.case_id})"))
        except FileNotFoundError:
            print(c(C.RED, f"✗ Case not found: {args.case}"))
            sys.exit(1)
    else:
        case = select_or_create_case()
        print(c(C.GREEN, f"\n✓ Active case: {case.case_name} ({case.case_id})"))

    print(c(C.DIM, f"  Phase: {case.current_phase}  ·  "
                   f"Findings: {len(case.findings)}  ·  "
                   f"Hosts: {len(case.hosts_in_scope)}"))

    # Configure interaction mode
    print(c(C.CYAN + C.BOLD, "\nInteraction mode (how aggressively the agent pauses for you):"))
    print(c(C.DIM, "  [1] finding — pause after every significant finding"))
    print(c(C.DIM, "  [2] phase   — pause at phase boundaries (recommended)"))
    print(c(C.DIM, "  [3] major   — pause only at major decisions"))
    print(c(C.DIM, "  [4] manual  — never pause; run autonomously"))
    mode_input = input(c(C.CYAN, f"select [1-4, default current={case.interaction_mode}]: ")).strip()
    mode_map = {"1": "finding", "2": "phase", "3": "major", "4": "manual"}
    if mode_input in mode_map:
        case.interaction_mode = mode_map[mode_input]
    save_case(case)
    print(c(C.GREEN, f"✓ Interaction mode: {case.interaction_mode}"))

    # Auto-import Hayabusa if requested via CLI
    if args.hayabusa:
        from agent_tools import tool_import_hayabusa_scan
        print(c(C.CYAN + C.BOLD, f"\n→ Auto-importing Hayabusa scan from: {args.hayabusa}"))
        r = tool_import_hayabusa_scan(case, directory=args.hayabusa)
        if r.get("status") != "ok":
            print(c(C.RED, f"  ✗ {r.get('message')}"))
        else:
            print(c(C.GREEN, f"  ✓ {r['findings_added']} findings imported"))
            if r["auto_added_hosts"]:
                print(c(C.YELLOW, f"  ⚡ Auto-added hosts: {', '.join(r['auto_added_hosts'])}"))
            if r["severity_breakdown"]:
                sevs = ", ".join(f"{k}={v}" for k, v in r["severity_breakdown"].items())
                print(c(C.DIM, f"  Severity: {sevs}"))
            save_case(case)

    print(c(C.DIM, "\nType 'help' for commands. Describe the incident or paste your alert to begin.\n"))
    rule("═")

    history: list = []

    while True:
        try:
            prompt = c(C.CYAN + C.BOLD, f"\n[{case.current_phase}] dfir> ") + c(C.RESET, "")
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
            print(c(C.DIM, f"Case saved → {Path('cases') / (case.case_id + '.json')}"))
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
                marker = "✓" if h.investigated else "•"
                print(f"  {marker} {h.hostname} — {h.finding_count} findings ({h.reason})")
            continue

        if head == "phase":
            if tail in ("scoping", "triage", "pivot", "reporting", "closed"):
                case.current_phase = tail
                save_case(case)
                print(c(C.GREEN, f"✓ Phase: {tail}"))
            else:
                print(c(C.YELLOW, "Usage: phase <scoping|triage|pivot|reporting|closed>"))
            continue

        if head == "mode":
            if tail in ("finding", "phase", "major", "manual"):
                case.interaction_mode = tail
                save_case(case)
                print(c(C.GREEN, f"✓ Mode: {tail}"))
            else:
                print(c(C.YELLOW, "Usage: mode <finding|phase|major|manual>"))
            continue

        if head == "export":
            from agent_tools import tool_export_report
            r = tool_export_report(case)
            print(c(C.GREEN, f"✓ Exported:"))
            print(f"   CSV: {r['csv_path']}")
            print(f"   Timeline: {r['markdown_timeline']}")
            print(f"   JSON:     {r['case_json']}")
            continue

        if head == "hayabusa":
            if not tail:
                print(c(C.YELLOW, "Usage: hayabusa <directory>  [or:  hayabusa scan <directory>]"))
                continue
            from agent_tools import tool_import_hayabusa_scan, tool_scan_hayabusa_directory
            parts = tail.split(maxsplit=1)
            if parts[0] == "scan" and len(parts) > 1:
                r = tool_scan_hayabusa_directory(directory=parts[1].strip())
                if r.get("status") != "ok":
                    print(c(C.RED, f"✗ {r.get('message')}"))
                else:
                    print(c(C.GREEN, f"✓ {r['total_files']} files, {r['total_detections']} detections"))
                    for f in r["files_processed"]:
                        print(c(C.DIM, f"   • {f['format']:<6} {f['detections']:>5} detections  {f['path']}"))
            else:
                directory = tail.strip()
                print(c(C.DIM, f"  Importing Hayabusa scans from: {directory}"))
                r = tool_import_hayabusa_scan(case, directory=directory)
                if r.get("status") != "ok":
                    print(c(C.RED, f"✗ {r.get('message')}"))
                else:
                    print(c(C.GREEN, f"✓ Imported {r['findings_added']} findings "
                                     f"(skipped: {r['skipped_dedupe']} duplicates, "
                                     f"{r['skipped_window']} out of window, "
                                     f"{r['skipped_severity']} below threshold)"))
                    if r["auto_added_hosts"]:
                        print(c(C.YELLOW, f"   ⚡ Auto-added hosts: {', '.join(r['auto_added_hosts'])}"))
                    if r["severity_breakdown"]:
                        sevs = ", ".join(f"{k}={v}" for k, v in r["severity_breakdown"].items())
                        print(c(C.DIM, f"   Severity: {sevs}"))
                    if r["detection_type_breakdown"]:
                        types = sorted(r["detection_type_breakdown"].items(),
                                       key=lambda x: -x[1])[:8]
                        print(c(C.DIM, f"   Top categories: " +
                                       ", ".join(f"{k}={v}" for k, v in types)))
                    save_case(case)
            continue

        if head == "save":
            save_case(case)
            print(c(C.GREEN, "✓ Saved."))
            continue

        # Otherwise: send to agent
        print(c(C.DIM, f"\n  [{datetime.now(timezone.utc).strftime('%H:%M:%S')} UTC] running agent..."))
        case = run_turn(case, user_input, history, client, connected, anthropic_client)
        save_case(case)


if __name__ == "__main__":
    main()
