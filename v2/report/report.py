"""Write the case's Word report and Excel workbook from approved findings.

    report.py <case> [--drafts] [--interim]
--drafts adds findings nobody has approved, marked as drafts. --interim writes the report while questions or hosts are still open, and says so."""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

import records

ENV = os.environ.get
FONT, DARK, PALE = "Arial", "1F3A4D", "EAF0F4"
NOT_TEXT = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff\ufffe\uffff]")      # control and direction-changing characters
KIND = {"ip": "IP address", "domain": "Domain", "url": "URL", "email": "Email address", "md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "file_name": "File name",
        "file_path": "File path", "registry_key": "Registry key", "service": "Service", "user_agent": "User agent", "account": "Account", "command": "Command", "other": "Other"}
SKEPTIC = {"stands": "Stood up to a challenge", "not_challenged": "Not challenged", "weakened": "Weakened by a challenge", "refuted": "Refuted by a challenge"}


def clean(v) -> str:
    """Evidence text can hold characters that break a file or flip the reading order."""
    return NOT_TEXT.sub("\ufffd", str(v))


def defang(kind: str, v: str) -> str:
    """So nobody opens it by clicking."""
    if kind in ("ip", "domain", "url", "email"):
        v = re.sub(r"^h(tt|xx)p", "hxxp", v, flags=re.I).replace(".", "[.]").replace("@", "[@]").replace("://", "[://]")
        return v.replace(":", "[:]") if kind == "ip" else v
    return re.sub(r"h(tt)(ps?://)", r"hxx\2", v, flags=re.I)              # a command can hold an address too


def when(at: str) -> datetime:
    return datetime.fromisoformat(at.replace("Z", "+00:00")).astimezone(timezone.utc).replace(tzinfo=None)


def stamp(at: str) -> str:
    return f"{when(at):%Y-%m-%d %H:%M:%S}"


def read_json(path: Path, default):
    return json.loads(path.read_text()) if path.exists() else default


class Case:
    def __init__(self, case: str, drafts: bool, interim: bool = False):
        state, custody = Path(ENV("RIR_STATE", "/state")) / case, Path(ENV("RIR_CUSTODY", "/custody")) / case
        self.id, self.about = case, read_json(custody / "case.json", {"title": case})
        every = records.findings(case)
        if changed := [f["id"] for f in every if f["changed_since"]]:
            sys.exit(f"STOPPED: {', '.join(changed)} changed after a person decided on it. Find out how before you report anything.")
        self.findings = [f for f in every if f["state"] == "LOGGED"] + [f for f in every if drafts and f["state"] in ("DRAFT", "ASKED")]
        self.drafts = [f for f in self.findings if f["state"] != "LOGGED"]
        self.agreed = [f for f in every if f["state"] in ("DRAFT", "ASKED") and f["approvals"]]      # conclusions a person approved below high confidence
        self.left_out = sum(f["state"] in ("DRAFT", "ASKED") for f in every) if not drafts else 0
        self.manifest = read_json(state / "manifest.json", {"hosts": {}})
        self.logs = read_json(state / "logs.json", {})
        self.evidence = read_json(custody / "evidence.json", {})
        self.items = records.checklist(case, self.manifest, self.logs)
        self.open = records.still_open(self.items)
        if self.open and not (interim or drafts):
            sys.exit(f"STOPPED: {len(self.open)} item(s) still open:\n  " + "\n  ".join(self.open) + "\nThe agent closes them with close_item, or you can: case.py checklist. For a report that says it's unfinished, add --interim.")
        audit = Path(ENV("RIR_AUDIT", "/audit"))
        said = records.sift_lines(audit, case)
        self.used, self.model = records.runs(said), {f["id"]: records.written_by(audit, case, said, f) for f in every}
        self.briefing, self.summary = records.approved_text(case, "briefing"), records.approved_text(case, "summary")
        self.go_ahead = records.approved_text(case, "go_ahead")
        self.runs = {r: read_json(records.ROOT / case / "runs" / f"{r}.json", {}) for f in self.findings for r in f.get("runs", [])}
        self.made = datetime.now(timezone.utc).isoformat()

    def timeline(self) -> list[dict]:
        out = []
        for f in self.findings:
            cited = {r["ref"]: r for r in f["records"]}
            for m in f.get("timeline", []):
                r = cited[m["ref"]]
                out.append({**m, "host": r.get("host") or m["image"], "account": r.get("user") or "", "kind": r.get("kind", ""), "finding": f, "clock": self.clock(r)})
        return sorted(out, key=lambda m: when(m["at"]))

    def clock(self, r: dict) -> str:
        """Anything that makes this time less certain."""
        if r.get("time_basis") and "unknown" in str(r["time_basis"]).lower():
            return "Timezone unknown, shown as recorded"
        for c in self.manifest.get("clocks", {}).get("measured", []):
            if r["image"] in (c["host"], c["compared_with"]) and abs(c["ahead_seconds"]) >= 5:
                return f"{c['host']}'s clock ran {c['ahead_seconds']} s ahead of {c['compared_with']}"
        return ""

    def iocs(self) -> list[dict]:
        out: dict = {}
        for f in self.findings:
            cited = {r["ref"]: r for r in f["records"]}
            for i in f.get("iocs", []):
                r = cited[i["ref"]]
                e = out.setdefault((i["kind"], i["value"].lower()), {"kind": i["kind"], "value": i["value"], "context": [], "hosts": [], "findings": [], "refs": [], "times": [], "notes": [], "draft": True})
                for k, v in (("context", i["context"]), ("hosts", r.get("host") or r["image"]), ("findings", f["id"]), ("refs", i["ref"]), *(("notes", n) for n in i["notes"])):
                    if v not in e[k]:
                        e[k].append(v)
                if r["at"]:
                    e["times"].append(when(r["at"]))
                e["draft"] = e["draft"] and f["state"] != "LOGGED"
        return sorted(out.values(), key=lambda e: (list(KIND).index(e["kind"]), e["value"].lower()))

    def gaps(self) -> list[tuple[str, str]]:
        """What this work could not see. Taken from the ingest checks, not from the agents."""
        out = []
        for label, h in {**self.manifest["hosts"], **{k: v for k, v in self.logs.items() if v["status"] not in ("not_loaded", "part_of")}}.items():
            if h["status"] not in ("ready", "ready_with_warnings"):
                out.append((label, f"Not searched: {h['status']}"))
            out += [(label, x) for x in [*h.get("problems", []), *h.get("warnings", []), *h.get("limits", [])]]
            if self.evidence and str(h.get("evidence", "")).startswith("not registered"):
                out.append((label, "Hash never registered, so nothing shows this file is unchanged"))
            if p := h.get("partial"):
                out.append((label, f"Only {p['loaded']:,} of {p['of']:,} records were loaded. {p['why']}"))
        unread = [k for k, v in self.logs.items() if v["status"] == "not_loaded"]
        out += [(k, "Nobody read this file") for k in unread[:50]] + ([("", f"and {len(unread) - 50} more unread files")] if len(unread) > 50 else [])
        if not self.evidence:
            out.append(("All evidence", "Hashes were never registered, so nothing shows the files are unchanged"))
        out += [(k, e["status"]) for k, e in self.evidence.items() if not e["ok"]]
        for f in self.findings:
            if not f.get("timeline"):
                out.append((f["id"], "This finding has no timeline entries"))
        return out


# ── Excel ────────────────────────────────────────────────────────────────────

LINE = Border(bottom=Side(style="thin", color="D5DDE3"))


def sheet(book: Workbook, name: str, columns: list[tuple[str, int]], rows: list[list], empty: str) -> None:
    s = book.create_sheet(name)
    s.append([c for c, _ in columns])
    for n, (_, width) in enumerate(columns, 1):
        c = s.cell(1, n)
        c.font, c.fill, c.alignment = Font(name=FONT, size=10, bold=True, color="FFFFFF"), PatternFill("solid", fgColor=DARK), Alignment(vertical="center", wrap_text=True)
        s.column_dimensions[get_column_letter(n)].width = width
    for y, row in enumerate(rows or [[empty]], 2):
        for x, v in enumerate(row, 1):
            c = s.cell(y, x)
            if isinstance(v, datetime):
                c.value, c.number_format = v, "yyyy-mm-dd hh:mm:ss"
            elif isinstance(v, (int, float)):
                c.value = v
            else:
                v = clean(v)
                c.value = v if len(v) <= 32_000 else v[:32_000] + " ...cut"
                c.data_type = "s"                       # evidence that starts with = stays text, never a formula
                c.quotePrefix = v[:1] in "=+-@\t\r" and bool(v)
            c.font, c.border, c.alignment = Font(name=FONT, size=10), LINE, Alignment(horizontal="left", vertical="top", wrap_text=True)
    s.freeze_panes = "A2"
    s.sheet_view.showGridLines = False
    if rows:
        s.auto_filter.ref = f"A1:{get_column_letter(len(columns))}{len(rows) + 1}"
    s.page_setup.orientation, s.page_setup.fitToWidth, s.page_setup.fitToHeight = "landscape", 1, 0
    s.sheet_properties.pageSetUpPr.fitToPage = True
    s.print_title_rows = "1:1"


def kind_name(k: str) -> str:
    """'event 4688' is 'Event 4688', 'memory:netscan' is 'Memory, netscan'."""
    for start, name in (("windows:registry:", "Registry, "), ("memory:", "Memory, "), ("fs:stat", "File system times"), ("windows:", "Windows, ")):
        if k.startswith(start):
            return name + ("" if start == "fs:stat" else k.removeprefix(start).replace(":", " "))
    return k[:1].upper() + k[1:]


def status(f: dict) -> str:
    return "Approved" if f["state"] == "LOGGED" else "DRAFT, not approved"


def workbook(c: Case, path: Path) -> None:
    book = Workbook()
    book.remove(book.active)
    sheet(book, "Timeline", [("Time (UTC)", 20), ("Host", 20), ("What happened", 60), ("Account", 18), ("Source", 24), ("ATT&CK", 14), ("Finding", 13), ("Confidence", 12), ("Status", 14), ("Clock note", 28), ("Record", 24)],
          [[when(m["at"]), m["host"], m["what"], m["account"], kind_name(m["kind"]), ", ".join(m["finding"].get("mitre", [])), m["finding"]["id"], m["finding"]["confidence"], status(m["finding"]), m["clock"], m["ref"]]
           for m in c.timeline()], "No timeline entries in the findings yet")
    sheet(book, "IOCs", [("Type", 14), ("Value", 52), ("Defanged", 52), ("What it was used for", 46), ("First seen (UTC)", 20), ("Last seen (UTC)", 20), ("Hosts", 24), ("Notes", 28), ("Findings", 14), ("Status", 14), ("Records", 26)],
          [[KIND[i["kind"]], i["value"], defang(i["kind"], i["value"]), "; ".join(i["context"]), min(i["times"]) if i["times"] else "", max(i["times"]) if i["times"] else "", ", ".join(i["hosts"]), "; ".join(i["notes"]),
            ", ".join(i["findings"]), "DRAFT, not approved" if i["draft"] else "Approved", ", ".join(i["refs"])] for i in c.iocs()], "No indicators in the findings yet")
    sheet(book, "Findings", [("Finding", 13), ("Title", 36), ("What was seen", 60), ("What it means", 50), ("Confidence", 12), ("Why that confidence", 44), ("Not sure about", 40), ("Skeptic", 24), ("Strongest objection", 44), ("ATT&CK", 14),
                             ("Scripts", 14), ("Status", 14), ("Decided by", 14), ("Decided (UTC)", 20)],
          [[f["id"], f["title"], f["observation"], f["interpretation"], f["confidence"], f.get("why_this_confidence", ""), f.get("unsure_about", ""), SKEPTIC[f["challenge"]["outcome"]] if f["challenge"] else "Not challenged",
            f["challenge"]["strongest_objection"] if f["challenge"] else "", ", ".join(f.get("mitre", [])), ", ".join(f.get("runs", [])), status(f), f["decided_by"] or "", when(f["decided_at"]) if f.get("decided_at") else ""]
           for f in c.findings], "No findings yet")
    sheet(book, "Evidence", [("File", 34), ("Bytes", 16), ("SHA-256", 68), ("Integrity", 50), ("Registered by", 16), ("Registered (UTC)", 20), ("Last checked (UTC)", 20)],
          [[k, e["bytes"], e["sha256"], e["status"], e["added_by"], when(e["added"]), when(e["checked"])] for k, e in c.evidence.items()], "No evidence was registered")
    sheet(book, "Gaps", [("Where", 34), ("What could not be seen or checked", 110)], [list(g) for g in c.gaps()], "None recorded")
    book.properties.title, book.properties.creator = f"{c.id} timeline and indicators", "RocketIR"
    book.save(path)


# ── Word ─────────────────────────────────────────────────────────────────────

def shade(cell, color: str) -> None:
    s = OxmlElement("w:shd")
    for k, v in (("w:val", "clear"), ("w:color", "auto"), ("w:fill", color)):
        s.set(qn(k), v)
    cell._tc.get_or_add_tcPr().append(s)


class Report:
    def __init__(self, c: Case):
        self.d = Document()
        section = self.d.sections[0]
        section.page_width, section.page_height = Pt(612), Pt(792)
        section.left_margin = section.right_margin = section.top_margin = section.bottom_margin = Pt(64)
        self.width = 612 - 128
        for name, size, before, after in (("Normal", 11, 0, 6), ("Title", 24, 0, 4), ("Heading 1", 16, 20, 6), ("Heading 2", 13, 14, 4), ("Heading 3", 11, 8, 2)):
            st = self.d.styles[name]
            st.font.name, st.font.size = FONT, Pt(size)
            st.element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:eastAsia"), FONT)
            for theme in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
                st.element.rPr.rFonts.attrib.pop(qn(theme), None)
            st.paragraph_format.space_before, st.paragraph_format.space_after = Pt(before), Pt(after)
            if name != "Normal":
                st.font.color.rgb, st.font.bold, st.paragraph_format.keep_with_next = RGBColor.from_string(DARK), True, True
        for border in self.d.styles["Title"].element.iter(qn("w:pBdr")):
            border.getparent().remove(border)
            break
        footer = section.footer.paragraphs[0]
        run = footer.add_run(f"{c.id}   Page ")
        run.font.size = Pt(9)
        for kind, text in (("begin", None), (None, "PAGE"), ("end", None)):
            run = footer.add_run()
            run.font.size = Pt(9)
            e = OxmlElement("w:instrText" if text else "w:fldChar")
            if text:
                e.text = text
            else:
                e.set(qn("w:fldCharType"), kind)
            run._r.append(e)

    def h(self, text, level=1):
        self.d.add_heading(clean(text), level)

    def p(self, text, bold_start: str = "", style=None):
        for n, part in enumerate(x for x in clean(text).splitlines() if x.strip()):
            q = self.d.add_paragraph(style=style)
            if bold_start and n == 0:
                q.add_run(bold_start + " ").bold = True
            q.add_run(part.strip())

    def table(self, heads: list[str], widths: list[int], rows: list[list]):
        """Widths are shares of the page."""
        t = self.d.add_table(1, len(heads))
        t.style, t.alignment, t.autofit = "Table Grid", WD_TABLE_ALIGNMENT.CENTER, False
        points = [self.width * w / sum(widths) for w in widths]
        for row_n, values in enumerate([heads, *rows]):
            cells = t.rows[0].cells if row_n == 0 else t.add_row().cells
            for cell, v, w in zip(cells, values, points):
                cell.width = Pt(w)
                q = cell.paragraphs[0]
                q.paragraph_format.space_after = Pt(1)
                run = q.add_run(clean(v))
                run.font.size, run.bold = Pt(9), row_n == 0
                if row_n == 0:
                    shade(cell, PALE)
        for g, w in zip(t._tbl.tblGrid.findall(qn("w:gridCol")), points):
            g.set(qn("w:w"), str(round(w * 20)))
        head = t.rows[0]._tr.get_or_add_trPr()
        head.append(OxmlElement("w:tblHeader"))
        for r in t.rows:
            r._tr.get_or_add_trPr().insert(0, OxmlElement("w:cantSplit"))
        self.d.add_paragraph().paragraph_format.space_after = Pt(2)


def report(c: Case, path: Path) -> None:
    r = Report(c)
    r.d.add_heading(clean(c.about["title"]), 0)
    r.p(f"{c.id}. Prepared {stamp(c.made)} UTC. All times are UTC unless a note says otherwise.")
    if c.drafts:
        r.p(f"This copy includes {len(c.drafts)} finding(s) that nobody has approved. Don't send it outside the team.", "DRAFT.")
    if c.open:
        r.p(f"{len(c.open)} question(s) or piece(s) of evidence haven't been finished. They are listed under What we checked.", "INTERIM.")
    r.h("Summary")
    if c.summary:
        r.p(c.summary["text"])
        newer = [f["id"] for f in c.findings if f.get("decided_at", "") > c.summary["at"]]
        if newer:
            r.p(f"{', '.join(newer)} was approved after this summary was written.", "Out of date:")
    else:
        r.p("No summary has been approved yet." + (" The approved findings are:" if c.findings else ""))
        for f in c.findings:
            r.p(f["title"] + ("" if f["state"] == "LOGGED" else " (draft)"), style="List Bullet")
    r.h("What we were asked to look at")
    r.p("\n".join(filter(None, (c.about["title"], c.about.get("about")))), "As first described:")
    r.p(c.briefing["text"] if c.briefing else "No briefing was recorded for this case.")
    if g := c.go_ahead:
        r.p(f"{g['by']} saw the evidence list and let analysis start on {stamp(g['at'])} UTC, at {g['depth']} depth." + (f" They added: {g['note']}" if g["note"] else ""))
        r.table(["Evidence", "Status", "Not available"], [26, 24, 50], [[x["name"], x["status"], ", ".join(x.get("missing", [])) or ""] for x in g["evidence"]])
    else:
        r.p("No go-ahead on the evidence list was recorded.")

    r.h("Findings")
    if not c.findings:
        r.p("There are no approved findings.")
    for n, f in enumerate(c.findings, 1):
        r.h(f"{n}. {f['title']}" + ("" if f["state"] == "LOGGED" else " (DRAFT, not approved)"), 2)
        if f.get("claims"):
            r.p("Recorded: a record says exactly this. Indicated: a record comes close. Inferred: reasoned from other facts.", "What we saw.")
            r.table(["What we saw", "Basis", "What closes the gap"], [52, 13, 35], [[x["text"], x["basis"], x.get("gap") or ""] for x in f["claims"]])
        else:
            r.p(f["observation"], "What we saw.")
        r.p(f["interpretation"], "What it means.")
        r.p(f.get("why_this_confidence", "No reason was recorded."), f"Confidence: {f['confidence']}.")
        if f.get("tried_to_disprove"):
            r.p(f["tried_to_disprove"], "How we tried to prove it wrong.")
        r.p(f.get("unsure_about", "Not stated"), "What we're not sure about.")
        if "briefing_at" in f and f["briefing_at"] != (c.briefing or {}).get("at"):
            r.p("This was recorded " + ("under an earlier briefing." if f["briefing_at"] else "before there was a briefing."), "Note:")
        if ch := f["challenge"]:
            r.p(ch["strongest_objection"], "No one challenged this. Reason given:" if ch["outcome"] == "not_challenged" else f"{SKEPTIC[ch['outcome']]}. Strongest objection:")
        if f.get("mitre"):
            r.p(", ".join(f["mitre"]), "MITRE ATT&CK:")
        r.table(["Record", "Audit ID", "Type", "Host", "Time (UTC)"], [30, 17, 20, 20, 20], [[x["ref"], x.get("audit_id", "none"), kind_name(x.get("kind", "")), x.get("host") or x["image"], stamp(x["at"]) if x["at"] else "none"] for x in f["records"][:40]])
        for x in f["files_not_verified_by_server"]:
            r.p(f"{x['image']} {x['path']}, SHA-256 {x['sha256']}. Extracted by the agent and not checked by the server.", "File:")
        if f["state"] == "LOGGED":
            r.p(f"{f['id']}, version {f['version']}, approved by {f['decided_by']} on {stamp(f['decided_at'])} UTC. Drafted by an AI model: {c.model[f['id']]}.")

    if c.items:
        r.h("What we checked")
        r.table(["Question or evidence", "Result", "In short"], [32, 16, 56],
                [[i["text"], i["closed"]["result"].replace("_", " ") if i["closed"] else "NOT FINISHED", i["closed"]["summary"] + (f" ({', '.join(i['closed']['findings'])})" if i["closed"]["findings"] else "") if i["closed"] else ""] for i in c.items])

    if c.agreed:
        r.h("Other conclusions an investigator approved")
        r.p("These are below high confidence, so they aren't in the case's findings.")
        for f in c.agreed:
            r.h(f["title"], 2)
            r.p(f["interpretation"], f"{f['confidence'].capitalize()} confidence.")
            r.p(f["tried_to_disprove"], "How we tried to prove it wrong.")
            r.p(f["unsure_about"], "What we're not sure about.")
            r.p("; ".join(f"{a['kind'].replace('_', ' ')}, approved by {a['by']} on {stamp(a['at'])} UTC" + (f" ({a['text']})" if a["text"] else "") for a in f["approvals"]) + f". {f['id']}, version {f['version']}.")

    r.h("Timeline")
    rows = c.timeline()
    if rows:
        r.table(["Time (UTC)", "Host", "What happened", "Finding"], [22, 20, 50, 16],
                [[stamp(m["at"]), m["host"], m["what"] + (" (timezone unknown)" if m["clock"].startswith("Timezone") else ""), m["finding"]["id"] + ("" if m["finding"]["state"] == "LOGGED" else " DRAFT")] for m in rows])
        for note in sorted({m["clock"] for m in rows if m["clock"] and not m["clock"].startswith("Timezone")}):
            r.p(f"{note}. Times above are as each host recorded them.", "Clocks:")
    else:
        r.p("No timeline entries were recorded.")
    r.h("Indicators of compromise")
    iocs = c.iocs()
    if iocs:
        r.p("Addresses are written so they can't be clicked. The Excel workbook has the exact values.")
        r.table(["Type", "Value", "Used for", "Finding"], [18, 48, 34, 16],
                [[KIND[i["kind"]], defang(i["kind"], i["value"]), "; ".join([*i["context"], *i["notes"]]), ", ".join(i["findings"]) + (" DRAFT" if i["draft"] else "")] for i in iocs])
    else:
        r.p("No indicators were recorded.")
    r.h("Evidence")
    if c.evidence:
        r.table(["File", "SHA-256", "Integrity"], [24, 44, 36], [[k, e["sha256"], f"{e['status']}. Last checked {e['checked'][:10]} by {e['checked_by']}"] for k, e in c.evidence.items()])
    else:
        r.p("Evidence hashes were never registered for this case.")
    r.h("What we could not see")
    gaps = c.gaps()
    r.p("Not finding something in these places doesn't mean it didn't happen." if gaps else "The checks recorded no gaps.")
    if gaps:
        r.table(["Where", "Limit"], [30, 74], [list(g) for g in gaps])
    if c.left_out:
        r.p(f"Not in this report, because nobody has decided on them: {c.left_out} draft finding(s).")
    if c.runs:
        r.h("Scripts the findings rest on")
        r.p("Each script is kept with the case, with its output, and can be run again.")
        r.table(["Run", "Command", "Script SHA-256"], [16, 44, 44], [[k, " ".join(x.get("command", ["missing"])), x.get("script_sha256", "missing")] for k, x in c.runs.items()])
    r.h("AI models used")
    if c.used:
        r.p("Counted on the agent's machine. Costs are list prices, so an estimate.")
        r.table(["Agent and run", "Model", "Effort", "Tokens in", "Tokens out", "Cost"], [24, 26, 12, 18, 14, 10],
                [[f"{u['agent']}, {stamp(u['from'])}", u["model"], u["effort"], f"{sum(v for k, v in u['tokens'].items() if k != 'output'):,}", f"{u['tokens']['output']:,}", f"${u['usd']:.2f}"] for u in c.used])
    else:
        r.p("The agent's machine recorded no model use for this case.")
    r.d.core_properties.title, r.d.core_properties.author = clean(c.about["title"]), "RocketIR"
    r.d.save(path)


def main() -> int:
    args = [a for a in sys.argv[1:] if a not in ("--drafts", "--interim")]
    if len(args) != 1 or not re.fullmatch(r"ir-\d{4}-\d{4}", args[0]):
        sys.exit("Usage: report ir-2026-0001 [--drafts] [--interim]")
    c = Case(args[0], "--drafts" in sys.argv, "--interim" in sys.argv)
    folder = Path(ENV("RIR_REPORTS", "/reports")) / c.id
    folder.mkdir(parents=True, exist_ok=True)
    name = f"{when(c.made):%Y%m%d-%H%M%S}" + ("-DRAFT" if c.drafts else "-INTERIM" if c.open else "")
    report(c, folder / f"{c.id}-report-{name}.docx")
    workbook(c, folder / f"{c.id}-timeline-{name}.xlsx")
    originals = [records.original(c.id, x["ref"]) for f in [*c.findings, *c.agreed] for x in f["records"]]
    with open(folder / f"{c.id}-records-{name}.jsonl", "w") as out:              # every cited record as it was, with its hash and audit id
        out.writelines(json.dumps(o, ensure_ascii=False) + "\n" for o in {o["ref"]: o for o in originals}.values())
    why = Path(ENV("RIR_EXPORTS", "/exports")) / c.id / "forensic_reasoning.md"
    if why.exists():
        (folder / "forensic_reasoning.md").write_text(why.read_text())
    print(f"{len(c.findings) - len(c.drafts)} approved findings, {len(c.drafts)} drafts, {len(c.timeline())} timeline entries, {len(c.iocs())} indicators\n"
          f"Written to reports/{c.id}: {c.id}-report-{name}.docx, {c.id}-timeline-{name}.xlsx, {c.id}-records-{name}.jsonl" + (" and forensic_reasoning.md" if why.exists() else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
