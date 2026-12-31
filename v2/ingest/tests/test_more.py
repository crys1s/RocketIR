"""Artifact fields, grouping, clocks and formats."""
import gzip, json, sys, unittest
from pathlib import Path
from test_ingest import Base, T0, evtx
import clock, formats, groups, ingest, loader
from groups import group

G = "{0000000%d-1111-2222-3333-444444444444}"
data = lambda **k: "".join(f'<Data Name="{n}">{v}</Data>' for n, v in k.items())


class Artifacts(unittest.TestCase):
    def doc(self, kind, **e):
        return ingest.plaso_doc({"data_type": kind, "timestamp": T0, "timestamp_desc": "x", "display_name": "NTFS:\\$MFT", **e}, "line", {"image_id": "i"})[1]

    def test_paths_come_from_the_right_field(self):
        d = self.doc("fs:stat:ntfs", filename="\\$MFT", path_hints=["\\Users\\bob\\evil.exe"], attribute_type=16)
        self.assertEqual((d["file_path"], d["file_group"], d["attrs"]["attribute_type"]), ("\\Users\\bob\\evil.exe", "\\users\\{user}\\evil.exe", "16"))
        self.assertEqual(self.doc("fs:stat:ntfs", filename="\\$MFT", name="lost.exe")["file_path"], "lost.exe")
        self.assertEqual(self.doc("fs:ntfs:usn_change", filename="gone.ps1")["file_path"], "gone.ps1")
        d = self.doc("windows:registry:bam", path="\\Device\\HarddiskVolume3\\Temp\\x.exe", user_identifier="S-1-5-21-1-2-3-500")
        self.assertEqual((d["proc_name"], d["proc_group"], d["user"]), ("x.exe", "c:\\temp\\x.exe", "S-1-5-21-1-2-3-500"))
        d = self.doc("windows:prefetch:execution", executable="CMD.EXE", path_hints=["\\WINDOWS\\SYSTEM32\\CMD.EXE"])
        self.assertEqual((d["proc_name"], d["proc_path"]), ("CMD.EXE", "\\WINDOWS\\SYSTEM32\\CMD.EXE"))
        d = self.doc("windows:registry:service", name="Upd", image_path="C:\\x.exe -k", service_dll="C:\\bad.dll", key_path="HKLM\\S")
        self.assertEqual((d["service_group"], d["cmd_group"], d["file_path"]), ("upd", "c:\\x.exe -k", "C:\\bad.dll"))
        self.assertEqual(self.doc("windows:registry:run", entries=["Upd: C:\\a.exe"], key_path="k")["proc_cmd"], "Upd: C:\\a.exe")
        self.assertEqual(self.doc("windows:lnk:link", network_path="\\\\srv\\share\\a.doc")["file_path"], "\\\\srv\\share\\a.doc")

    def test_no_time_is_not_1970(self):
        d = ingest.plaso_doc({"data_type": "windows:registry:userassist", "timestamp": 0, "timestamp_desc": "Not a time", "value_name": "a.exe"}, "l", {"image_id": "i"})[1]
        self.assertNotIn("@timestamp", d); self.assertEqual(d["proc_name"], "a.exe")

    def test_groups(self):
        same = lambda *v: self.assertEqual(len({group(x) for x in v}), 1, [group(x) for x in v])
        differ = lambda *v: self.assertEqual(len({group(x) for x in v}), len(v), [group(x) for x in v])
        same(r"C:\Users\bob smith\a.exe", r"c:\users\Al\A.EXE"); same(r"\??\C:\Windows\a.exe", r"%SystemRoot%\a.exe", r"\Device\HarddiskVolume2\Windows\a.exe")
        same(r"%PROGRAMFILES% (%SYSTEMDRIVE%\Program Files)\a.exe", r"C:\Program Files\a.exe")
        same(r"C:\P\Upd\1.3.36.112\a.exe", r"C:\P\Upd\2.0.1\a.exe")
        differ(r"C:\Users\Public\a.exe", r"C:\Users\bob\a.exe"); differ("curl http://10.0.0.5/a", "curl http://10.0.0.6/a"); differ(r"net use \\10.0.0.5\c$", r"net use \\10.0.0.6\c$")
        differ("nc h:4444", "nc h:5555"); differ("x " + "a " * 400, "x " + "a " * 399 + "b"); self.assertLess(len(group("a" * 9000)), 420)


class LongValues(Base):
    def test_a_very_long_command_is_kept(self):
        """OpenSearch 3.5 refuses a whole record over one value of more than 32,766 bytes, unless doc values are off."""
        long = "powershell -enc " + "A" * 40000
        self.image("DC01.E01"); self.timeline("DC01.jsonl.gz", [evtx(1, T0, 4688, data=data(NewProcessName="C:\\p.exe", CommandLine=long))]); self.storage("DC01.plaso", 1)
        self.assertNotEqual(self.run_it()["DC01.E01"]["status"], "failed")
        self.assertEqual([d["proc_cmd"] for d in self.stub.docs.values()], [long])

    def test_long_names_never_refuse_a_record(self):
        """An attacker also picks user names and field names. One refused record fails the whole host."""
        self.image("DC01.E01"); self.timeline("DC01.jsonl.gz", [evtx(1, T0, 4688, data=data(NewProcessName="C:\\" + "p" * 40000 + ".exe", TargetUserName="u" * 40000)),
            evtx(2, T0 + 1, 4688, data=data(**{"N" * 9000: "\U0001F600" * 9000, "SubjectUserName": "\u4e2d" * 20000}))]); self.storage("DC01.plaso", 2)
        h = self.run_it()["DC01.E01"]; self.assertNotEqual(h["status"], "failed", h); self.assertEqual(len(self.stub.docs), 2)
        self.assertTrue(all(len(k) <= 150 for d in self.stub.docs.values() for k in d["win"]))

    def test_an_older_case_still_loads(self):
        """OpenSearch refuses to change a field that exists, so only new fields are added."""
        m = json.loads((ingest.HERE / "mapping.json").read_text())["mappings"]["properties"]
        old = {k: {a: b for a, b in v.items() if a != "doc_values"} for k, v in m.items() if k != "cloud_key"}
        self.stub.mapping = dict(old); ingest.ensure_index(self.client, "rir-x")
        self.assertEqual(self.stub.mapping, {**old, "cloud_key": m["cloud_key"]})


class Clocks(Base):
    def test_within_a_host(self):
        s = 10**6
        events = [evtx(1, T0), evtx(3, T0 + 5 * s), evtx(2, T0 + 700 * s),
                  evtx(4, T0 + 701 * s, 4616, data=data(PreviousTime="2020-09-13T12:38:20.1234567Z", NewTime="2020-09-13T12:26:45.0Z", ProcessName="C:\\evil.exe")),
                  evtx(5, T0 + 702 * s, 4616, data=data(PreviousTime="2020-09-13T12:38:20Z", NewTime="2020-09-13T12:38:21Z")), evtx(9, T0 + 800 * s, channel="Application")]
        self.image("DC01.E01"); self.timeline("DC01.jsonl.gz", events); self.storage("DC01.plaso", len(events))
        c = self.run_it()["DC01.E01"]["clock"]
        self.assertEqual([(x["seconds"], x["by"]) for x in c["time_changes"]], [(-695, "C:\\evil.exe")])      # one second is normal upkeep
        self.assertEqual([(x["record_id"], x["went_back_seconds"]) for x in c["went_back"]], [(3, 695)])

    def test_cleared_log_is_not_a_clock_fault(self):
        w = clock.Watch()
        for r, us in ((1, T0), (2, T0 + 1), (1, T0 + 10**9), (2, T0 + 10**9 + 1)):
            w.see({"ts_us": us, "record_id": r, "channel": "Security", "event_id": 4624})
        self.assertEqual((w.report()["went_back"], len(w.report()["order_not_checked"])), ([], 1))

    def test_service_groups(self):
        g = lambda name, eid: groups.add_groups({"service_name": name, "event_id": eid}).get("service_group")
        self.assertEqual((g("GoogleUpdaterService131.0.6395.67", 7045), g("WS-07$", 4769), g("PSEXESVC", 7045)), ("googleupdaterservice{version}", None, "psexesvc"))

    def test_between_hosts(self):
        s, day = 10**6, 86400 * 10**6
        def pair(n, at, delay, ahead): return ("g%d" % n, at * s + T0, "before"), ("g%d" % n, at * s + T0 + (delay + ahead) * s, "after")
        def hosts(ahead, delays=(0, 1, 0, 9000, 20000)):
            rows = [pair(i, i * 600, d, ahead) for i, d in enumerate(delays)]
            return {"DC": [a for a, _ in rows], "WS": [b for _, b in rows], "LONE": []}
        for ahead in (0, 312, -312):
            r = clock.between(hosts(ahead)); self.assertEqual([(m["host"], m["compared_with"], m["ahead_seconds"]) for m in r["measured"]], [("WS", "DC", ahead)])
            self.assertEqual(r["unknown"], ["LONE"])
        self.assertEqual(clock.between(hosts(5, (100, 4000, 9000)))["measured"], [])                             # no agreement: unknown, not a guess
        one = [pair(i, i * 86400, 0.05, -1092) for i in range(4)]                                               # one logon a day is still enough
        r = clock.between({"DC": [x for x, _ in one], "WS": [y for _, y in one]})["measured"]; self.assertEqual([(m["host"], m["ahead_seconds"]) for m in r], [("WS", -1092)])
        a, b = hosts(300), hosts(0)
        two = {h: a[h] + [(g + "x", t + day, r) for g, t, r in b[h]] for h in a}
        self.assertEqual([m["ahead_seconds"] for m in clock.between(two)["measured"]], [300, 0])                 # it changed overnight


class Formats(Base):
    def go(self, text, spec, name="x.log"):
        p = self.d / name
        (gzip.open(p, "wb") if name.endswith("gz") else open(p, "wb")).write(text if isinstance(text, bytes) else text.encode())
        f = formats.Format({"log_type": "test log", "explanation": "e", **spec}); t, good, bad = loader.read(f, p); return t, good, bad, *loader.judge(f, t, p)

    def test_kinds(self):
        T = lambda *f, fmt="iso", tz="UTC", **k: {"fields": list(f), "format": fmt, "timezone": tz, **k}
        asa = "Jan 05 10:00:01 fw01 %ASA-6-302013: Built outbound TCP connection 1 for outside:203.0.113.9/443 to inside:10.0.0.5/50000\n"
        for text, spec, want in (
            ('date=2026-01-05 time=10:00:01 srcip=10.0.0.5 dstip=203.0.113.9 dstport=443 action="accept" sentbyte=900 msg="a b=c"\n',
             dict(kind="keyvalue", time=T("date", "time", tz="America/Chicago"), fields=dict(src_ip="srcip", dst_ip="dstip", dst_port="dstport", action="action", bytes_out="sentbyte")),
             dict(src_ip="10.0.0.5", dst_port=443, action="accept", bytes_out=900, **{"@timestamp": "2026-01-05T16:00:01+00:00"}, time_basis="given as America/Chicago")),
            (asa, dict(kind="regex", pattern=r"^(?P<t>\w{3} \d\d [\d:]{8}) (?P<h>\S+) .*outside:(?P<d>[\d.]+)/(?P<dp>\d+) to inside:(?P<s>[\d.]+)/", time=T("t", fmt="%b %d %H:%M:%S", tz="unknown", year=2026),
             fields=dict(src_ip="s", dst_ip="d", dst_port="dp", host_reported="h")), dict(src_ip="10.0.0.5", dst_ip="203.0.113.9", host_reported="fw01", time_basis="assumed UTC")),
            ('"ts","src","note"\n"2026-01-05T10:00:01+05:30","10.0.0.5","two\nlines"\n', dict(kind="csv", time=T("ts"), fields=dict(src_ip="src")), dict(src_ip="10.0.0.5", line_no=2, time_basis="in the log", **{"@timestamp": "2026-01-05T04:30:01+00:00"})),
            ('{"Records":[{"when":1767607201,"who":{"name":"bob"}}]}', dict(kind="json", time=T("when", fmt="epoch_s"), fields=dict(user="who_name")), dict(user="bob", **{"@timestamp": "2026-01-05T10:00:01+00:00"})),
            ("#Software: IIS\n#Fields: date time c-ip cs-uri-stem\n2026-01-05 10:00:01 10.0.0.5 /shell.aspx\n", dict(kind="w3c", time=T("date", "time"), fields=dict(src_ip="c-ip", url="cs-uri-stem")), dict(src_ip="10.0.0.5", url="/shell.aspx"))):
            t, good, bad, stop, warn = self.go(text, spec); self.assertEqual((stop, bad, t["records"]), ([], [], 1), spec)
            self.assertEqual({k: good[0].get(k) for k in want}, want)
            self.assertEqual(any("Timezone unknown" in w for w in warn), good[0].get("time_basis") == "assumed UTC")
            t2, *_ = self.go(text, spec, "y.log.gz"); self.assertEqual(t2["records"], 1)
        t, good, *_ = self.go("hostname fw01\n\naccess-list X permit ip any any\n", dict(kind="text")); self.assertEqual((t["records"], t["blank"], good[1]["line_no"]), (2, 1, 3))

    def test_every_line_is_accounted_for(self):
        text = "# c\n\n2026-01-05T10:00:00Z ok\n junk\n2026-01-05T10:00:01Z ok\n at line two\n"
        t, *_ = self.go(text, dict(kind="regex", pattern=r"^(?P<t>\d\S+) ", record_start=r"^\d", comment="#", time=dict(fields=["t"], format="iso", timezone="UTC")))
        self.assertEqual(t["lines"], t["records"] + t["blank"] + t["comments"] + t["continued"] + t["headers"]); self.assertEqual(t["records"], 2)

    def test_wrong_readings_are_caught(self):
        line = "05/01/2026 10:00:00 10.0.0.5 99999 x\n"
        spec = lambda **k: dict(kind="regex", pattern=r"^(?P<d>\S+) (?P<c>\S+) (?P<s>\S+) (?P<n>\S+)", **{"time": dict(fields=["d", "c"], format="%d/%m/%Y %H:%M:%S", timezone="unknown"), **k})
        *_, stop, warn = self.go(line * 5, spec()); self.assertFalse(stop); self.assertTrue(any("swapped" in w for w in warn)); self.assertTrue(any("Timezone unknown" in w for w in warn))
        *_, stop, _ = self.go(line * 5, spec(fields=dict(src_ip="n"))); self.assertIn("wrong field", stop[0])
        *_, stop, _ = self.go(line * 5 + "nope\n" * 5, spec()); self.assertIn("Only 5 of 10", stop[0])
        *_, stop, _ = self.go(line.replace("2026", "2062"), spec()); self.assertIn("future", stop[0])
        *_, stop, _ = self.go(line, spec(time=dict(fields=["d"], format="iso", timezone="UTC"))); self.assertIn("time can't be read", stop[0])
        t, good, *_ = self.go("Dec 31 23:59:59 a\nJan 01 00:00:01 a\n", dict(kind="regex", pattern=r"^(?P<t>\w+ \d+ \S+)", time=dict(fields=["t"], format="%b %d %H:%M:%S", timezone="UTC", year=2025)))
        self.assertEqual([g["@timestamp"][:10] for g in good], ["2025-12-31", "2026-01-01"])

    def test_packed_files_count_at_their_real_size(self):
        text = "".join(f"2026-01-05T10:00:00Z the same words every time, so this packs very small {i % 9}\n" for i in range(3000))
        p = self.d / "a.log.gz"; p.write_bytes(gzip.compress(text.encode())); f = formats.Format(dict(kind="regex", log_type="x", pattern=r"^(?P<t>\S+)", time=dict(fields=["t"], format="iso", timezone="UTC")))
        t, *_ = loader.read(f, p, 1000); w = loader.whole_size(p, t, 1)
        self.assertLess(p.stat().st_size * 20, len(text)); self.assertAlmostEqual(w["text_bytes"], len(text), delta=len(text) // 50); self.assertAlmostEqual(w["records"], 3000, delta=60)

    def test_bad_formats(self):
        for spec in (dict(kind="python"), dict(kind="regex", pattern="("), dict(kind="regex", pattern="nogroups"), dict(kind="regex", pattern=r"(?P<a>x)(?=y)"), dict(kind="csv", script="x"),
                     dict(kind="csv", fields=dict(raw="x")), dict(kind="csv", fields=dict(image_id="x")), dict(kind="csv", time=dict(fields=["a"], format="iso", timezone="Mars")),
                     dict(kind="csv", time=dict(fields=["a"], format="%b %d", timezone="UTC"))):
            with self.assertRaises(formats.BadFormat, msg=spec): formats.Format({"log_type": "t", "explanation": "e", **spec})
        with self.assertRaisesRegex(formats.BadFormat, "binary"): self.go(b"MZ\0\0", dict(kind="text"))
        import time; began = time.time(); self.go("a" * 50000 + "!\n", dict(kind="regex", pattern=r"(?P<x>(a+)+)$")); self.assertLess(time.time() - began, 5)      # hangs an ordinary regex engine


class Web(Formats):
    test_kinds = test_every_line_is_accounted_for = test_wrong_readings_are_caught = test_bad_formats = test_packed_files_count_at_their_real_size = None

    def test_web_servers(self):
        apache = ('203.0.113.9 - - [05/Jan/2026:10:00:01 -0600] "GET /a.php?id=1%2520UNION%2520SELECT HTTP/1.1" 200 512 "-" "sqlmap/1.8 \\"x\\""\n'
                  'www.shop.example:443 10.0.0.5 - "bob smith" [05/Jan/2026:10:00:02 -0600] "POST /uploads/x.php HTTP/1.1" 500 - "http://r/" "Mozilla"\n'
                  '198.51.100.7 - - [05/Jan/2026:10:00:03 -0600] "\\x16\\x03\\x01" 400 226\n')
        t, good, bad, stop, warn = self.go(apache, dict(kind="apache")); self.assertEqual((t["records"], bad, stop, warn), (3, [], [], []))
        a, b, c = good
        self.assertEqual((a["src_ip"], a["method"], a["status"], a["bytes_out"], a["url_decoded"], a["url_group"], a["@timestamp"]),
                         ("203.0.113.9", "GET", 200, 512, "/a.php?id=1 UNION SELECT", "/a.php", "2026-01-05T16:00:01+00:00"))
        self.assertEqual((b["host_reported"], b["user"], b["url"], b["status"]), ("www.shop.example", '"bob smith"', "/uploads/x.php", 500)); self.assertNotIn("url", c)
        iis = ("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent) sc-status\n2026-01-05 10:00:01 10.0.0.1 POST /a.aspx cmd=whoami 203.0.113.9 curl/8 200\n"
               "#Fields: date time c-ip cs-uri-stem\n2026-01-05 10:00:02 203.0.113.9 /b.aspx\n")                     # IIS can change its columns part way
        t, good, bad, stop, warn = self.go(iis, dict(kind="w3c")); self.assertEqual((bad, stop, warn), ([], [], []))
        self.assertEqual([(g["url"], g["src_ip"], g.get("status")) for g in good], [("/a.aspx?cmd=whoami", "203.0.113.9", 200), ("/b.aspx", "203.0.113.9", None)])
        lx = dict(kind="syslog", time=dict(fields=["when"], format="%b %d %H:%M:%S", timezone="UTC", year=2026))
        t, good, bad, stop, warn = self.go("Jan  5 10:00:01 web1 sshd[99]: Failed password for root from 203.0.113.9 port 5\n", lx)
        self.assertEqual((good[0]["proc_name"], good[0]["host_reported"], good[0]["log"]["text"][:15], stop), ("sshd", "web1", "Failed password", []))
        t, good, *_ = self.go(f'203.0.113.9 - {"A" * 40000} [05/Jan/2026:10:00:01 +0000] "GET / HTTP/1.1" 401 1\n', dict(kind="apache")); self.assertEqual((len(good[0]["user"]), t["shortened"]), (8000, 1))

    def test_hostile_nesting(self):
        p = self.d / "deep.json"; p.write_text('{"a": [' + "[" * 100_000)
        with self.assertRaisesRegex(formats.BadFormat, "nested"): list(formats.Format(dict(kind="json", log_type="x", explanation="x")).documents(p, loader.tally()))
        p.write_text('{"a": 1}\n' + "[" * 100_000 + "\n" + '{"b": ' * 5000 + "1" + "}" * 5000 + '\n{"s": "' + "[" * 900 + '\\\\\\"[["}\n'); t = loader.tally()
        self.assertEqual([d["data_type"] for _, d in formats.Format(dict(kind="jsonl", log_type="x", explanation="x")).documents(p, t)], ["other:log", "other:unparsed", "other:unparsed", "other:log"])
        d = formats.Depth()                                              # any way of cutting the same text gives the same answer
        for c in b'{"a\\\\": "[[\\"[", "b": [[1]]}': d.feed(bytes([c]))
        self.assertEqual((d.depth, d.inside), (0, False))

    def test_keep(self):
        text = "".join(f'10.0.{i % 4}.5 - - [05/Jan/2026:10:{i // 60:02d}:{i % 60:02d} +0000] "GET /p{i} HTTP/1.1" {500 if i % 50 == 0 else 200} 1\n' for i in range(600)) + "junk\n"
        p = self.d / "a.log"; p.write_text(text); f = formats.Format(dict(kind="apache", log_type="web"))
        def go(rule, **k):
            keep = formats.Keep(rule); t, good, bad = loader.read(f, p, None, keep, **k); return t, loader.judge(f, t, p, keep)[0]
        t, stop = go({"field": "status", "op": "at_least", "value": 500}); self.assertEqual((t["records"], t["left_out"], stop), (601, 588, []))      # 12 errors and the unreadable line stay
        self.assertEqual(loader.summary(t)["left_out_by"]["status"], {200: 588})
        self.assertEqual(go({"field": "status", "op": "at_least", "value": 500}, always={2, 3})[0]["left_out"], 586)                                # cited lines stay
        t, _ = go({"all": [{"field": "time", "op": "after", "value": "2026-01-05T10:05:00Z"}, {"any": [{"field": "src_ip", "op": "in_network", "value": "10.0.3.0/24"}, {"field": "url", "op": "contains", "value": ["/p400", "/p401"]}]}]})
        self.assertEqual(601 - t["left_out"], 75 + 2 + 1)                    # a quarter of 300, two pages, and the unreadable line
        self.assertEqual(601 - go({"field": "line_no", "op": "equals", "value": [5, 9]})[0]["left_out"], 3)
        self.assertIn("no record has", go({"field": "nope", "op": "exists"})[1][0])
        for bad in ({}, {"field": "x"}, {"field": "x", "op": "eval", "value": 1}, {"field": "time", "op": "after", "value": "2026-01-05T10:00:00"}, {"field": "x", "op": "after", "value": "2026-01-05T10:00:00Z"},
                    {"field": "x", "op": "matches", "value": "("}, {"field": "x", "op": "in_network", "value": "zz"}, {"all": []}, {"field": "x", "op": "equals"}):
            with self.assertRaises(formats.BadFormat, msg=bad): formats.Keep(bad)
