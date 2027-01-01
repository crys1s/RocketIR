"""python -m unittest discover -s sift/tests"""
import importlib.util, json, os, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import spending

PRICES = spending.Prices(Path(__file__).parent.parent / "prices.json")


def reply(id, model="claude-opus-5-6", i=0, w5=0, w1=0, r=0, o=0):
    return json.dumps({"type": "assistant", "message": {"id": id, "model": model, "usage": {"input_tokens": i, "cache_creation_input_tokens": w5 + w1, "cache_read_input_tokens": r, "output_tokens": o,
                       "cache_creation": {"ephemeral_5m_input_tokens": w5, "ephemeral_1h_input_tokens": w1}}}}) + "\n"


class T(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp()); self.p = self.d / ".claude/projects/-cases"; (self.p / "s1/subagents").mkdir(parents=True); self.kept = self.d / "kept.jsonl"
    def meter(self): m = spending.Meter(self.d, os.getuid(), self.kept, PRICES); m.read(); return m

    def test_counts_each_reply_once(self):
        """A reply is written once per block, and its output count grows. A helper agent has its own file."""
        (self.p / "s1.jsonl").write_text(reply("a", i=10, o=1) + reply("a", i=10, o=1_000_000) + '{"type":"user"}\n' + reply("x", model="<synthetic>", o=9))
        (self.p / "s1/subagents/agent-1.jsonl").write_text(reply("b", model="claude-sonnet-5-6", r=10_000_000)); m = self.meter(); (self.p / "s2.jsonl").write_text(reply("a", i=10, o=1_000_000) + reply("c", w5=1_000_000, w1=1_000_000))
        m.read(); self.assertEqual(m.totals("s1"), {"claude-opus-5-6": {"replies": 1, "tokens": [10, 0, 0, 0, 1_000_000], "usd": 20.0}, "claude-sonnet-5-6": {"replies": 1, "tokens": [0, 0, 0, 10_000_000, 0], "usd": 1.0}})
        self.assertEqual(m.totals("s2")["claude-opus-5-6"]["usd"], 13.0); self.assertAlmostEqual(m.spent(), 34.0, 3)                         # 5 + 8, and "a" isn't counted again in a copied session

    def test_only_reads_what_is_new_and_whole(self):
        f = self.p / "s1.jsonl"; line = reply("a", o=1_000_000); f.write_text(line[:80]); m = self.meter(); self.assertEqual(m.spent(), 0)
        f.write_text(line); m.read(); self.assertEqual(m.spent(), 20)
        with open(f, "a") as out: out.write(reply("b", o=1_000_000))
        m.read(); self.assertEqual(m.spent(), 40)

    def test_deleting_the_file_changes_nothing(self):
        (self.p / "s1.jsonl").write_text(reply("a", o=1_000_000)); self.meter(); (self.p / "s1.jsonl").unlink(); self.assertEqual(self.meter().spent(), 20)

    def test_links_and_other_peoples_files_are_ignored(self):
        other = self.d / "other.jsonl"; other.write_text(reply("a", o=1_000_000)); (self.p / "link.jsonl").symlink_to(other); os.mkfifo(self.p / "pipe.jsonl"); (self.p / "bad.jsonl").write_text('{"usage" broken\n{"message": {"usage": 5}}\n')
        self.assertEqual(self.meter().spent(), 0); self.assertEqual(spending.Meter(self.d, 12345, self.d / "k2", PRICES).replies, {})

    def test_unknown_model_counts_at_the_highest_price(self):
        (self.p / "s1.jsonl").write_text(reply("a", model="claude-next-9", o=1_000_000) + reply("b", model="claude-haiku-4-5-20251001", o=1_000_000)); t = self.meter().totals()
        self.assertEqual((t["claude-next-9"]["usd"], t["claude-haiku-4-5-20251001"]["usd"]), (40.0, 5.0)); self.assertIn("unknown", t["claude-next-9"]["price"])

    def test_verdict(self):
        v = lambda tool, spent, limit=10, event="PreToolUse": spending.verdict({"hook_event_name": event, "tool_name": tool}, spent, limit)
        self.assertIsNone(v("Bash", 8.99)); self.assertIn("writing up", v("Bash", 9)); self.assertIn("writing up", v("mcp__rocketir__run_query", 9.5)); self.assertIsNone(v("mcp__rocketir__record_finding", 9.5)); self.assertIsNone(v("mcp__rocketir__close_item", 9.5))
        self.assertIn("limit reached", v("mcp__rocketir__record_finding", 10)); self.assertIn("limit reached", v("", 10, event="UserPromptSubmit")); self.assertIsNone(v("", 9.5, event="UserPromptSubmit")); self.assertIsNone(v("", 99, event="Stop")); self.assertIsNone(v("Bash", 99, 0))

    def test_output_size_and_errors_are_noted(self):
        spec = importlib.util.spec_from_file_location("call_log", Path(__file__).parent.parent / "call-log.py"); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
        done = lambda said: m.came_back({"hook_event_name": "PostToolUse", "tool_response": said})
        self.assertEqual(done({"stdout": "h\u00e9llo", "stderr": "xx", "interrupted": False}), {"output_bytes": 8}); self.assertEqual(done("abc"), {"output_bytes": 3}); self.assertEqual(done({"stdout": None}), {"output_bytes": 0})
        self.assertEqual(done([{"type": "text", "text": "a"}])["output_bytes"], len('[{"type": "text", "text": "a"}]')); self.assertEqual(done("\ud800")["output_bytes"], 1); self.assertEqual(m.came_back({"hook_event_name": "PreToolUse"}), {})
        self.assertEqual(m.came_back({"hook_event_name": "PostToolUseFailure", "error": "e" * 900}), {"output_bytes": 900, "error": "e" * 500}); self.assertIn("error", m.came_back({"hook_event_name": "PostToolUseFailure"}))
        self.assertLessEqual(len(json.dumps(m.came_back({"hook_event_name": "PostToolUseFailure", "error": "\u00e9" * 900})["error"])), 800)

    def test_scripts_without_saving_get_a_reminder(self):
        spec = importlib.util.spec_from_file_location("call_log", Path(__file__).parent.parent / "call-log.py"); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
        did = lambda tool, who="ann", **k: m.reminder(who, {"hook_event_name": "PostToolUse", "tool_name": tool, "session_id": "s1", **k})
        self.assertFalse(any(did("Bash") for _ in range(40))); did("mcp__rocketir__recall")      # no reminder while memory is off
        self.assertFalse(any(did("Bash") for _ in range(11))); self.assertIsNone(did("Read")); self.assertIsNone(did("Bash", "bob")); self.assertIsNone(did("Bash", agent_type="finding-skeptic")); self.assertIsNone(did("Bash", hook_event_name="PreToolUse"))
        self.assertIn("12 commands", did("Bash")); self.assertIsNone(did("Bash")); did("mcp__rocketir__remember_event"); self.assertFalse(any(did("Bash") for _ in range(11))); self.assertTrue(did("Bash"))
        self.assertFalse(any(did("Bash") for _ in range(11))); self.assertIn("24 commands", did("Bash"))

    def test_the_hook_passes_a_reminder_on_and_still_blocks(self):
        import socket, subprocess, threading
        hook, path = Path(__file__).parent.parent / "audit-hook.py", str(self.d / "s")
        def ask(answer):
            s = socket.socket(socket.AF_UNIX); s.bind(path); s.listen()
            def serve():
                c, _ = s.accept()
                while c.recv(4096): pass
                c.sendall(answer); c.close()
            t = threading.Thread(target=serve); t.start(); p = subprocess.run([sys.executable, str(hook)], input=b"{}", capture_output=True, env={"RIR_CALL_LOG": path}); t.join(); s.close(); os.unlink(path); return p
        p = ask(b"note Save it"); self.assertEqual(p.returncode, 0); self.assertEqual(json.loads(p.stdout)["hookSpecificOutput"], {"hookEventName": "PostToolUse", "additionalContext": "Save it"})
        self.assertEqual((ask(b"ok").returncode, ask(b"ok").stdout), (0, b"")); self.assertEqual(ask(b"no spent").returncode, 2); self.assertEqual(ask(b"").returncode, 2); self.assertFalse(json.loads(ask(b"stop spent").stdout)["continue"])


if __name__ == "__main__":
    unittest.main()
