"""
Case state — the persistent investigation context.
Every tool reads from and writes to this. Survives across sessions.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Finding:
    finding_id: str
    timestamp: str           # When the event happened (from log data)
    discovered_at: str       # When the agent found it
    hostname: str
    username: str | None
    event_id: int | None
    detection_type: str      # e.g. "log_clearing", "suspicious_powershell"
    severity: str            # critical | high | medium | low | info
    confidence: str          # high | medium | low
    title: str
    description: str
    evidence: dict[str, Any] # raw event fragments / fields
    status: str = "unconfirmed"   # unconfirmed | confirmed | dismissed | benign
    human_notes: str = ""
    related_findings: list[str] = field(default_factory=list)


@dataclass
class HostScope:
    hostname: str
    added_at: str
    reason: str
    investigated: bool = False
    investigated_at: str | None = None
    finding_count: int = 0


@dataclass
class Pivot:
    pivot_id: str
    created_at: str
    pivot_type: str          # new_host | user_attribution | ioc_search | timerange_expand
    target: str              # hostname / username / IOC value
    reason: str              # why we're pivoting
    source_finding_id: str | None
    status: str = "pending"  # pending | running | done | skipped


@dataclass
class HumanDecision:
    timestamp: str
    question: str
    options: list[str]
    answer: str
    context: str = ""


@dataclass
class Case:
    case_id: str
    case_name: str
    created_at: str
    updated_at: str
    incident_window_start: str | None = None
    incident_window_end: str | None = None
    initial_alert: str = ""
    current_phase: str = "scoping"   # scoping | triage | pivot | reporting | closed
    interaction_mode: str = "phase"  # finding | phase | major | manual

    hosts_in_scope: list[HostScope] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    pivots: list[Pivot] = field(default_factory=list)
    human_decisions: list[HumanDecision] = field(default_factory=list)
    investigation_log: list[str] = field(default_factory=list)  # narrative breadcrumbs

    # ───── Mutators ─────

    def touch(self) -> None:
        self.updated_at = utc_now()

    def log(self, msg: str) -> None:
        self.investigation_log.append(f"[{utc_now()}] {msg}")
        self.touch()

    def add_host(self, hostname: str, reason: str) -> HostScope:
        existing = next((h for h in self.hosts_in_scope if h.hostname.lower() == hostname.lower()), None)
        if existing:
            return existing
        host = HostScope(hostname=hostname, added_at=utc_now(), reason=reason)
        self.hosts_in_scope.append(host)
        self.log(f"Host added to scope: {hostname} (reason: {reason})")
        return host

    def mark_host_investigated(self, hostname: str) -> None:
        for h in self.hosts_in_scope:
            if h.hostname.lower() == hostname.lower():
                h.investigated = True
                h.investigated_at = utc_now()
                self.touch()
                return

    def add_finding(self, **kwargs) -> Finding:
        kwargs.setdefault("finding_id", f"F-{uuid.uuid4().hex[:8]}")
        kwargs.setdefault("discovered_at", utc_now())
        finding = Finding(**kwargs)
        self.findings.append(finding)
        # Update host finding count
        for h in self.hosts_in_scope:
            if h.hostname.lower() == finding.hostname.lower():
                h.finding_count += 1
                break
        self.log(f"Finding recorded: [{finding.severity.upper()}] {finding.title} on {finding.hostname}")
        return finding

    def update_finding(self, finding_id: str, **changes) -> Finding | None:
        for f in self.findings:
            if f.finding_id == finding_id:
                for k, v in changes.items():
                    if hasattr(f, k):
                        setattr(f, k, v)
                self.touch()
                return f
        return None

    def add_pivot(self, pivot_type: str, target: str, reason: str,
                  source_finding_id: str | None = None) -> Pivot:
        pivot = Pivot(
            pivot_id=f"P-{uuid.uuid4().hex[:8]}",
            created_at=utc_now(),
            pivot_type=pivot_type,
            target=target,
            reason=reason,
            source_finding_id=source_finding_id,
        )
        self.pivots.append(pivot)
        self.log(f"Pivot queued: {pivot_type} → {target} (reason: {reason})")
        return pivot

    def record_decision(self, question: str, options: list[str], answer: str, context: str = "") -> None:
        self.human_decisions.append(HumanDecision(
            timestamp=utc_now(),
            question=question,
            options=options,
            answer=answer,
            context=context,
        ))
        self.touch()

    # ───── Queries ─────

    def get_finding(self, finding_id: str) -> Finding | None:
        return next((f for f in self.findings if f.finding_id == finding_id), None)

    def pending_pivots(self) -> list[Pivot]:
        return [p for p in self.pivots if p.status == "pending"]

    def confirmed_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.status == "confirmed"]

    def unconfirmed_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.status == "unconfirmed"]

    def critical_high_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity in ("critical", "high")]

    # ───── Compact summary for LLM context ─────

    def summary(self, max_findings: int = 20) -> str:
        """Compact case state given to the LLM on every turn."""
        lines = [
            f"CASE: {self.case_name} ({self.case_id})",
            f"Phase: {self.current_phase}",
            f"Window: {self.incident_window_start or '?'} → {self.incident_window_end or '?'}",
        ]
        if self.initial_alert:
            lines.append(f"Initial alert: {self.initial_alert}")

        if self.hosts_in_scope:
            lines.append(f"\nHosts in scope ({len(self.hosts_in_scope)}):")
            for h in self.hosts_in_scope:
                marker = "✓" if h.investigated else "•"
                lines.append(f"  {marker} {h.hostname} — {h.finding_count} findings — {h.reason}")

        if self.findings:
            crit = sum(1 for f in self.findings if f.severity == "critical")
            high = sum(1 for f in self.findings if f.severity == "high")
            med  = sum(1 for f in self.findings if f.severity == "medium")
            low  = sum(1 for f in self.findings if f.severity == "low")
            confirmed = len(self.confirmed_findings())
            lines.append(f"\nFindings: {len(self.findings)} total — "
                         f"{crit} critical, {high} high, {med} medium, {low} low "
                         f"({confirmed} confirmed)")
            # Severity first (critical → info), then most-recent within each
            # severity tier — so when there are more findings than max_findings,
            # the freshest critical/high entries always survive the cap. Two
            # passes leverage Python's stable sort: secondary key first, then
            # primary key.
            _SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            shown = sorted(self.findings, key=lambda f: f.discovered_at, reverse=True)
            shown = sorted(shown, key=lambda f: _SEV_RANK.get(f.severity, 5))
            shown = shown[:max_findings]
            for f in shown:
                lines.append(f"  [{f.finding_id}] {f.severity.upper()}/{f.confidence} — "
                             f"{f.title} ({f.hostname}, {f.timestamp[:19]}) "
                             f"[{f.status}]")

        pending = self.pending_pivots()
        if pending:
            lines.append(f"\nPending pivots ({len(pending)}):")
            for p in pending[:10]:
                lines.append(f"  [{p.pivot_id}] {p.pivot_type} → {p.target}: {p.reason}")

        return "\n".join(lines)


# ───── Persistence ─────

CASES_DIR = Path(__file__).parent / "cases"
CASES_DIR.mkdir(exist_ok=True)


def case_path(case_id: str) -> Path:
    return CASES_DIR / f"{case_id}.json"


def save_case(case: Case) -> Path:
    case.touch()
    path = case_path(case.case_id)
    with open(path, "w") as f:
        json.dump(asdict(case), f, indent=2, default=str)
    return path


def load_case(case_id: str) -> Case:
    path = case_path(case_id)
    with open(path) as f:
        data = json.load(f)

    data["hosts_in_scope"] = [HostScope(**h) for h in data.get("hosts_in_scope", [])]
    data["findings"] = [Finding(**f) for f in data.get("findings", [])]
    data["pivots"] = [Pivot(**p) for p in data.get("pivots", [])]
    data["human_decisions"] = [HumanDecision(**d) for d in data.get("human_decisions", [])]
    return Case(**data)


def list_cases() -> list[dict[str, str]]:
    cases = []
    for path in sorted(CASES_DIR.glob("*.json"), reverse=True):
        try:
            with open(path) as f:
                data = json.load(f)
            cases.append({
                "case_id": data["case_id"],
                "case_name": data["case_name"],
                "created_at": data["created_at"],
                "phase": data.get("current_phase", "?"),
                "findings": len(data.get("findings", [])),
            })
        except Exception:
            continue
    return cases


def new_case(case_name: str, initial_alert: str = "") -> Case:
    case_id = f"CASE-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    now = utc_now()
    case = Case(
        case_id=case_id,
        case_name=case_name,
        created_at=now,
        updated_at=now,
        initial_alert=initial_alert,
    )
    save_case(case)
    return case


def export_findings_csv(case: Case, out_path: Path) -> None:
    """Export findings to CSV for SOC/IR ticketing."""
    import csv
    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["finding_id", "timestamp", "hostname", "username",
                    "event_id", "detection_type", "severity", "confidence",
                    "status", "title", "description"])
        for fi in sorted(case.findings, key=lambda x: x.timestamp):
            w.writerow([fi.finding_id, fi.timestamp, fi.hostname, fi.username or "",
                        fi.event_id or "", fi.detection_type, fi.severity, fi.confidence,
                        fi.status, fi.title, fi.description])


def export_timeline_markdown(case: Case, out_path: Path) -> None:
    """Export chronological timeline as a markdown report."""
    lines = [
        f"# Incident Timeline: {case.case_name}",
        f"\n**Case ID:** `{case.case_id}`",
        f"**Created:** {case.created_at}",
        f"**Window:** {case.incident_window_start} → {case.incident_window_end}",
        f"**Initial alert:** {case.initial_alert or '_none_'}",
        f"\n## Hosts in scope ({len(case.hosts_in_scope)})",
    ]
    for h in case.hosts_in_scope:
        lines.append(f"- `{h.hostname}` — {h.finding_count} findings — {h.reason}")

    lines.append(f"\n## Findings summary")
    lines.append(f"- Total: {len(case.findings)}")
    lines.append(f"- Confirmed: {len(case.confirmed_findings())}")
    for sev in ("critical", "high", "medium", "low", "info"):
        n = sum(1 for f in case.findings if f.severity == sev)
        if n:
            lines.append(f"- {sev.capitalize()}: {n}")

    lines.append(f"\n## Chronological event timeline\n")
    sorted_findings = sorted(case.findings, key=lambda f: f.timestamp)
    for f in sorted_findings:
        lines.append(f"### `{f.timestamp}` — {f.severity.upper()} — {f.title}")
        lines.append(f"- **Host:** `{f.hostname}` | **User:** `{f.username or 'n/a'}` | "
                     f"**Event ID:** {f.event_id or 'n/a'} | **Status:** {f.status}")
        lines.append(f"- **Detection:** {f.detection_type} (confidence: {f.confidence})")
        lines.append(f"- {f.description}")
        if f.human_notes:
            lines.append(f"- _Analyst notes: {f.human_notes}_")
        lines.append("")

    if case.investigation_log:
        lines.append(f"\n## Investigation log\n")
        for entry in case.investigation_log:
            lines.append(f"- {entry}")

    with open(out_path, "w") as f:
        f.write("\n".join(lines))
