"""Volatility results: every row loaded, nesting flattened, times and addresses in the shared fields."""
import json, os, sys, tempfile, unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import loader, memory
from opensearchpy import OpenSearch
from stub import Stub

CASE = "ir-2026-0009"
P = lambda pid, name, **k: {"PID": pid, "PPID": 4, "ImageFileName": name, "CreateTime": "2026-01-02T03:04:05+00:00", "ExitTime": None, "__children": [], **k}


class Memory(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp()); self.stub = Stub(); os.environ.update(OPENSEARCH_URL=self.stub.url, OPENSEARCH_USER="x", OPENSEARCH_PASS="x", OPENSEARCH_VERIFY="false", RIR_CUSTODY=str(self.d / "custody"))
        loader.STATE = self.d / "state"; self.f = self.d / "dc01.raw"; self.f.mkdir()
        w = lambda n, *rows: (self.f / f"{n}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
        w("info", {"Variable": "SystemTime", "Value": "2026-01-02 04:00:00+00:00", "__children": []})
        w("pslist", P(4, "System"), P(700, "lsass.exe")); w("psscan", P(4, "System"), P(700, "lsass.exe"), P(666, "evil.exe"), P(9, "old.exe", ExitTime="2026-01-02T03:05:00+00:00"))
        w("pstree", P(4, "System", Path=None, Cmd=None, __children=[P(700, "lsass.exe", Path=r"C:\Windows\System32\lsass.exe", Cmd="lsass", __children=[P(701, "cmd.exe")])]))
        w("netscan", {"Proto": "TCPv4", "LocalAddr": "10.0.0.5", "LocalPort": 50000, "ForeignAddr": "203.0.113.9", "ForeignPort": 443, "State": "ESTABLISHED", "PID": 666, "Owner": "evil.exe", "Created": "2026-01-02T03:10:00+00:00", "__children": []},
          {"Proto": "TCPv4", "LocalAddr": "0.0.0.0", "LocalPort": 445, "ForeignAddr": "0.0.0.0", "ForeignPort": 0, "State": "LISTENING", "PID": 4, "Owner": "System", "Created": "1600-01-01T00:00:00+00:00", "__children": []})
        w("malfind", {"PID": 666, "Process": "evil.exe", "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "4d 5a", "Disasm": "", "__children": []})
        (self.f / "capture.json").write_text(json.dumps({"sha256": "a" * 64, "host": "DC01", "failed": {"svcscan": "Unsatisfied requirement"}}))
        self.c = OpenSearch(self.stub.url)
    def tearDown(self): self.stub.stop() if hasattr(self.stub, "stop") else None
    def go(self):
        with redirect_stdout(StringIO()): return memory.load(self.c, CASE, self.f)
    def docs(self): return [h["_source"] for h in self.c.search(index=f"rir-{CASE}", body={"size": 100, "query": {"match_all": {}}})["hits"]["hits"]]

    def test_every_row(self):
        self.assertTrue(self.go()); self.assertTrue(self.go()); d = self.docs()                  # loading twice doesn't double anything
        self.assertEqual(len(d), 13); net = next(x for x in d if x.get("dst_ip") == "203.0.113.9")
        self.assertEqual((net["pid"], net["proc_name"], net["src_ip"], net["dst_port"], net["@timestamp"][:19], net["host_reported"], net["image"]), (666, "evil.exe", "10.0.0.5", 443, "2026-01-02T03:10:00", "DC01", "memory/dc01.raw"))
        self.assertFalse([x for x in d if x.get("@timestamp", "2").startswith("1600")])
        deep = next(x for x in d if x["data_type"] == "memory:pstree" and x["pid"] == 701); self.assertEqual(deep["attrs"]["depth"], "2")
        e = json.loads((self.d / f"state/{CASE}/logs.json").read_text())["memory/dc01.raw"]
        self.assertEqual((e["status"], e["records"], e["failed_plugins"], e["capture_time"][:10]), ("ready_with_warnings", 13, ["svcscan"], "2026-01-02"))
        self.assertEqual(e["worth_a_look"][0], "1 processes are in psscan but not pslist, with no exit time: evil.exe (666)")       # not the one that had ended

    def test_wrong_file_is_refused(self):
        (self.d / "custody" / CASE).mkdir(parents=True)
        (self.d / "custody" / CASE / "evidence.json").write_text(json.dumps({"memory/dc01.raw": {"label": "memory/dc01.raw", "ok": True, "sha256": "b" * 64, "status": "ok"}}))
        self.assertFalse(self.go()); self.assertEqual(json.loads((self.d / f"state/{CASE}/logs.json").read_text())["memory/dc01.raw"]["status"], "failed")


if __name__ == "__main__":
    unittest.main()
