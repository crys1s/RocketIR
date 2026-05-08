"""Minimal regression tests for RocketIR.

Targets the highest-risk pieces: tool-result slimming, history compaction,
dispatch arg validation, tactic file slicing, search_opensearch size cap,
case.summary severity ordering, and tools_for_openai cache marker.

Run from the repo root:
    python -m unittest discover -s tests -v
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

# Make sibling modules importable when tests are run from any cwd.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import agent_tools  # noqa: E402
from agent_tools import (  # noqa: E402
    _slim_hit, _split_tactic_sections, dispatch, tools_for_openai,
    tool_search_opensearch, _SEARCH_SIZE_CAP,
)
from case_state import Case, Finding  # noqa: E402
from dfir_agent import _compact_history, _HISTORY_KEEP_LAST  # noqa: E402


# ─── Fixtures ─────────────────────────────────────────────────────────────

def _fake_case() -> Case:
    return Case(
        case_id="CASE-TEST-0001",
        case_name="unit-test case",
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
    )


def _fake_finding(severity: str, discovered_at: str, title: str = "f") -> Finding:
    return Finding(
        finding_id=f"F-{title}",
        timestamp="2026-01-01T00:00:00Z",
        discovered_at=discovered_at,
        hostname="HOST",
        username=None,
        event_id=None,
        detection_type="test",
        severity=severity,
        confidence="high",
        title=title,
        description="",
        evidence={},
    )


# ─── _slim_hit ────────────────────────────────────────────────────────────

class SlimHitTests(unittest.TestCase):
    def test_drops_xml_string_and_truncates_message(self):
        long_msg = "x" * 5000
        hit = {"_source": {
            "datetime_string": "2026-01-01T00:00:00Z",
            "hostname": "HOST",
            "event_identifier": 4624,
            "xml_string": "<heavy>" * 1000,
            "strings": ["a"] * 100,
            "message": long_msg,
        }}
        slim = _slim_hit(hit)
        self.assertNotIn("xml_string", slim)
        self.assertNotIn("strings", slim)
        self.assertEqual(slim["hostname"], "HOST")
        self.assertEqual(slim["event_identifier"], 4624)
        # Message truncated to ~500 chars with ellipsis suffix.
        self.assertLess(len(slim["message"]), 510)
        self.assertTrue(slim["message"].endswith("..."))

    def test_skips_empty_fields(self):
        hit = {"_source": {"hostname": "HOST", "username": "", "filename": None}}
        slim = _slim_hit(hit)
        self.assertNotIn("username", slim)
        self.assertNotIn("filename", slim)

    def test_handles_raw_source_dict_too(self):
        # Some callers pass a bare _source rather than the full hit envelope.
        slim = _slim_hit({"hostname": "RAW"})
        self.assertEqual(slim["hostname"], "RAW")


# ─── _compact_history ─────────────────────────────────────────────────────

class CompactHistoryTests(unittest.TestCase):
    def test_no_op_when_under_threshold(self):
        h = [{"role": "user", "content": str(i)} for i in range(10)]
        original = list(h)
        _compact_history(h)
        self.assertEqual(h, original)

    def test_compacts_when_over_threshold(self):
        h = [{"role": "user", "content": str(i)} for i in range(30)]
        _compact_history(h)
        self.assertEqual(len(h), _HISTORY_KEEP_LAST + 1)  # placeholder + tail
        self.assertIn("compacted", h[0]["content"].lower())
        # Tail is the most-recent messages, in order.
        self.assertEqual(h[-1]["content"], "29")
        self.assertEqual(h[1]["content"], str(30 - _HISTORY_KEEP_LAST))


# ─── dispatch validation ──────────────────────────────────────────────────

class DispatchValidationTests(unittest.TestCase):
    def test_search_opensearch_missing_query_returns_structured_error(self):
        case = _fake_case()
        result = dispatch("search_opensearch",
                          {"purpose": "looking around"},
                          case, client=None, index="pilot*")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["missing_arguments"], ["query"])
        self.assertIn("query", result["message"].lower())

    def test_load_tactic_missing_consent_returns_structured_error(self):
        case = _fake_case()
        result = dispatch("load_tactic",
                          {"tactic": "lateral-movement"},
                          case, client=None, index="pilot*")
        self.assertEqual(result["status"], "error")
        self.assertIn("user_consent_note", result["missing_arguments"])

    def test_unknown_tool_name_returns_error(self):
        case = _fake_case()
        result = dispatch("not_a_real_tool", {},
                          case, client=None, index="pilot*")
        # Unknown tools fall through both validation and dispatch lookup
        # → "error" key (legacy shape) or "status: error" — accept either.
        self.assertTrue("error" in result or result.get("status") == "error")


# ─── _split_tactic_sections ───────────────────────────────────────────────

class SplitTacticSectionsTests(unittest.TestCase):
    SAMPLE = (
        "# Lateral Movement\n\nIntro paragraph.\n\n"
        "## Detections in this tactic\n- 28. SMB\n- 30. WinRM\n\n"
        "## 28. SMB Lateral Movement\n```json\n{\"query\": {}}\n```\n\n"
        "## 30. WinRM Sessions\n```json\n{\"query\": {}}\n```\n"
    )

    def test_preamble_is_separated(self):
        preamble, sections = _split_tactic_sections(self.SAMPLE)
        self.assertIn("Lateral Movement", preamble)
        self.assertIn("Intro paragraph", preamble)

    def test_sections_have_headings_and_bodies(self):
        _, sections = _split_tactic_sections(self.SAMPLE)
        headings = [h for h, _ in sections]
        self.assertIn("Detections in this tactic", headings)
        self.assertTrue(any(h.startswith("28.") for h in headings))
        self.assertTrue(any(h.startswith("30.") for h in headings))

    def test_section_body_starts_with_its_heading(self):
        _, sections = _split_tactic_sections(self.SAMPLE)
        for heading, body in sections:
            self.assertTrue(body.lstrip().startswith("## "))


# ─── search_opensearch size cap ───────────────────────────────────────────

class SearchSizeCapTests(unittest.TestCase):
    def test_oversized_size_is_capped_in_demo_mode(self):
        case = _fake_case()
        out = tool_search_opensearch(
            case, client=None, index="pilot*",
            query={"query": {"match_all": {}}, "size": 10000},
            purpose="size cap test",
        )
        self.assertEqual(out["status"], "demo_mode")
        self.assertEqual(out["query"]["size"], _SEARCH_SIZE_CAP)
        self.assertIn("note", out)

    def test_small_size_is_passed_through_unchanged(self):
        case = _fake_case()
        out = tool_search_opensearch(
            case, client=None, index="pilot*",
            query={"query": {"match_all": {}}, "size": 25},
            purpose="ok size",
        )
        self.assertEqual(out["query"]["size"], 25)
        self.assertNotIn("note", out)


# ─── case.summary severity ordering ───────────────────────────────────────

class SummaryOrderingTests(unittest.TestCase):
    def test_critical_before_high_before_medium(self):
        case = _fake_case()
        case.findings = [
            _fake_finding("medium",   "2026-01-01T03:00:00Z", "old-medium"),
            _fake_finding("high",     "2026-01-01T01:00:00Z", "old-high"),
            _fake_finding("critical", "2026-01-01T02:00:00Z", "the-critical"),
        ]
        text = case.summary(max_findings=10)
        idx_crit  = text.index("the-critical")
        idx_high  = text.index("old-high")
        idx_med   = text.index("old-medium")
        self.assertLess(idx_crit, idx_high)
        self.assertLess(idx_high, idx_med)

    def test_within_tier_most_recent_survives_cap(self):
        case = _fake_case()
        # 5 high-severity findings, only 3 should survive a max=3 cap.
        # Newest 3 must be present, oldest 2 should be cut.
        case.findings = [
            _fake_finding("high", f"2026-01-01T0{i}:00:00Z", f"h{i}")
            for i in range(1, 6)
        ]
        text = case.summary(max_findings=3)
        self.assertIn("h5", text)
        self.assertIn("h4", text)
        self.assertIn("h3", text)
        self.assertNotIn("h1 (", text)  # 'h1' could substring-match 'h10' etc.
        self.assertNotIn("h2 (", text)


# ─── tools_for_openai cache marker ────────────────────────────────────────

class ToolsCacheMarkerTests(unittest.TestCase):
    def test_last_tool_carries_cache_control(self):
        tools = tools_for_openai()
        self.assertGreater(len(tools), 0)
        self.assertEqual(tools[-1].get("cache_control"),
                         {"type": "ephemeral"})
        # Earlier tools should not carry the marker.
        for t in tools[:-1]:
            self.assertNotIn("cache_control", t)


if __name__ == "__main__":
    unittest.main(verbosity=2)
