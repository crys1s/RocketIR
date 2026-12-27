"""The six made-up cloud cases, loaded from files by the real loader and answered by the real searches."""
import json, shutil, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / p) for p in ("ingest", "ingest/tests", "mcp", "lab")]
import cloud_cases, cloudwork
from opensearchpy import OpenSearch
from stub import Stub

FORMAT = {"aws": dict(kind="cloudtrail", log_type="aws"), "azure": dict(kind="azure", log_type="azure"), "gcp": dict(kind="gcp", log_type="gcp"), "web": dict(kind="apache", log_type="web log")}


class Cases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import loader                                    # not at the top: it reads its folders from the environment, which test_mcp sets
        cls.d, cls.stubs, cls.loaded = Path(tempfile.mkdtemp()), {}, {}
        cls.want = cloud_cases.make(cls.d / "made"); cls.patches = [mock.patch.object(loader, k, cls.d / v) for k, v in dict(EVIDENCE="evidence", STATE="state", REQUESTS="findings").items()]
        for p in cls.patches: p.start()
        for n, name in enumerate(cls.want):
            case = f"ir-2026-1{n:03d}"; shutil.copytree(cls.d / "made" / name / "logs", cls.d / "evidence" / case / "logs"); (cls.d / "findings" / case).mkdir(parents=True)
            cls.stubs[name] = Stub(); client = OpenSearch(cls.stubs[name].url)                       # the stand-in has one index, so one for each case
            cls.loaded[name] = {"case": case, "client": client, **{f.name: loader.answer(client, dict(id="X", case=case, by="l", file=f"logs/{f.name}/" if f.name != "web" else "logs/web/access.log", files=["logs/web/access.log"], format=FORMAT[f.name], keep=None, mode="load")) for f in (cls.d / "evidence" / case / "logs").iterdir()}}
            cls.loaded[name]["ids"] = [v["image_id"] for v in json.loads((cls.d / "state" / case / "logs.json").read_text()).values() if "image_id" in v]

    @classmethod
    def tearDownClass(cls):
        for p in cls.patches: p.stop()
        for s in cls.stubs.values(): s.server.shutdown()
        shutil.rmtree(cls.d)

    def find(self, name):
        return lambda filters, **body: self.loaded[name]["client"].search(index=f"rir-{self.loaded[name]['case']}", body={"query": {"bool": {"filter": [*filters, {"terms": {"image_id": self.loaded[name]["ids"]}}]}}, **body})

    def each(self, *skip):
        for name, want in self.want.items():
            if name not in skip:
                yield name, want, self.find(name)

    def test_all_loaded(self):
        for name, got in self.loaded.items():
            for k, v in got.items():
                if isinstance(v, dict): self.assertEqual((v["status"], v["problems"]), ("loaded", []), (name, k, v))
        g = self.loaded["gcp"]["gcp"]; self.assertEqual((g["records"], g["counts"]["repeats_removed"]), (self.want["gcp"]["records"], 5))
        said = json.dumps(self.loaded["azure"]["azure"]["accounts"])
        for x in self.want["azure"]["missing"]: self.assertIn(x, said)

    def test_changes(self):
        for name, want, find in self.each():
            rows, notes, _ = cloudwork.changes(find, [cloudwork.IS_CLOUD], 400); bad = [x for x in rows if x.get("from") == cloud_cases.BAD]
            self.assertEqual(sorted({x["action"] for x in bad}), sorted(want["changes"]), name)
            for action, undone in want.get("undone", {}).items(): self.assertEqual([x["undone"] != "not seen" for x in bad if x["action"] == action], [undone], (name, action))

    def test_undoes(self):
        for a, b in (("createuser", "deleteuser"), ("google.iam.admin.v1.createserviceaccountkey", "google.iam.admin.v1.deleteserviceaccountkey"), ("microsoft.x/y/write", "microsoft.x/y/delete"), ("getuser", None), ("add member to role", "remove member to role"), ("v1.compute.instances.insert", None)): self.assertEqual(cloudwork.undoes(a), b)

    def test_refused_and_first_seen(self):
        for name, want, find in self.each("harmless"):
            rows, _ = cloudwork.refused(find, [{"term": {"src_ip": cloud_cases.BAD}}], 100); self.assertEqual({x["action"] for x in rows} >= {x.lower() for x in want["refused"]}, True, (name, rows))
            rows, notes = cloudwork.first_seen(find, [cloudwork.IS_CLOUD], want["began"], 200); self.assertIn(("src_ip", want["attacker_ip"]), {(x["what"], x["value"]) for x in rows}); self.assertNotIn(("src_ip", cloud_cases.OFFICE), {(x["what"], x["value"]) for x in rows}); self.assertIn("Compared", notes[0])
        rows, notes = cloudwork.first_seen(self.find("manual"), [], "2020-01-01T00:00:00Z", 5); self.assertIn("proves nothing", notes[0])

    def test_follow(self):
        for name, want, find in self.each("harmless"):
            r = cloudwork.follow(find, want["start_key"]); self.assertEqual(r["came_from"][0].get("using_key"), want["came_from_key"], (name, r["came_from"]))
            if "came_from_user" in want: self.assertEqual(r["came_from"][0]["made_by"], want["came_from_user"])
            self.assertEqual([n["key"] for n in r["led_to"]], want["chain"], name)
            if "from_top" in want:
                down = cloudwork.follow(find, want["from_top"])["led_to"]; names = {n.get("key") or n.get("user") for n in down}
                self.assertIn(want["start_key"], names, (name, names))
        r = cloudwork.follow(self.find("manual"), "AKIADANA0001"); self.assertEqual({n.get("key") for n in r["led_to"]}, {"AKIADANA0001", "AKIABACKUP0666", "ASIAADMIN0777"}); self.assertIn("2 addresses", r["led_to"][0]["look"]); self.assertIn("before the logs begin", r["notes"][0])
        self.assertEqual(cloudwork.follow(self.find("manual"), "AKIANOBODY")["led_to"][0]["records"], 0)

    def test_automation(self):
        for name, want, find in self.each():
            r = cloudwork.automation(find, cloudwork.load_marks()); bad = [s for a in r["actors"] if cloud_cases.BAD in a["addresses"] for s in a["signs"]]
            if want["automation"] == "attacker_not_flagged": self.assertEqual((bad, r["tools"]), ([], {})); continue
            self.assertEqual(r["answer"], want["automation"], (name, r)); self.assertEqual({s["sign"] for s in bad if s["strength"] != "weak"}, set(want.get("signs", [])), name); self.assertEqual(list(r["tools"]), [want["tool"]] if "tool" in want else [])
            self.assertNotIn("was AI", r["you_may_say"].replace("don't say it was AI", ""))
            if "lone_mark" in want: self.assertIn("isn't named", " ".join(r["notes"])); self.assertTrue(any("terraform" in a.get("says_it_is", "") for a in r["actors"]))


    def test_weak_support_never_names_a_tool(self):
        """A stray mark from the same address as a fast deployment tool."""
        name = "harmless"; k = next(k for k, d in self.stubs[name].docs.items() if d.get("user_agent", "").startswith("norma/")); was = self.stubs[name].docs[k]
        self.stubs[name].docs[k] = {**was, "src_ip": cloud_cases.CI, "@timestamp": "2026-12-09T02:00:05+00:00"}
        try: r = cloudwork.automation(self.find(name), {**cloudwork.load_marks()})
        finally: self.stubs[name].docs[k] = was
        self.assertEqual((r["answer"], r["tools"]), ("automated", {}), r["tools"])

    def test_answers_for_each_actor(self):
        """The office's own automation and the attacker must not share one answer."""
        r = cloudwork.automation(self.find("script"), cloudwork.load_marks())
        bad = [a for a in r["actors"] if cloud_cases.BAD in a["addresses"]]
        self.assertEqual([(a["answer"], a["new_here"], cloud_cases.CI in a["addresses"]) for a in bad], [("automated", True, False)])
        r = cloudwork.automation(self.find("manual"), cloudwork.load_marks()); self.assertFalse([a for a in r["actors"] if cloud_cases.BAD in a["addresses"]])
        self.assertIn("what they did", r["notes"][-1])

    def test_random_cases(self):
        """A few of the random cases in lab/cloud_random.py. Score more of them there before trusting a change."""
        import cloud_random
        for seed in range(6):
            x, both = cloud_random.harmless(seed)
            if not both: self.assertEqual(x["tools"], {}, seed)
        for hide in ((), ("renamed", "proxies")):
            x = cloud_random.attack(3, hide); self.assertTrue(cloud_random.caught(x), hide); self.assertEqual("ARTEX" in x["tools"], not hide)

    def test_server_credentials_used_elsewhere(self):
        """Modelled on a public data set (OTRF ec2_proxy_s3_exfiltration): a web server's credentials, used from a person's address with a program on a Mac."""
        import cloud_random
        from datetime import timedelta
        def case(ip, ua):
            a = cloud_cases.Aws(9); a.office(3, 40); t = cloud_cases.DAY + timedelta(days=2, hours=3)
            for i in range(40): a.call(cloud_cases.DAY + timedelta(hours=i), None, "ASIASRV1", "GetObject", "s3", "198.51.100.99", "aws-cli/1.18 Linux", "web", "i-0317f6c6b66ae9c40", ask={"bucketName": "site", "key": f"{i}.css"})
            for i in range(30): a.call(t + timedelta(seconds=i), None, "ASIASRV2", "GetObject", "s3", ip, ua, "web", "i-0317f6c6b66ae9c40", ask={"bucketName": "payroll", "key": f"{i}.csv"})
            return a.events
        for ip, ua, want in (("185.220.101.7", "aws-cli/1.18.136 Python/3.8.5 Darwin/19.5.0", 2), (cloud_cases.OFFICE, "Boto3/1.4 Linux", 2), ("198.51.100.99", "aws-cli/1.18 Linux", 0)):
            s = Stub(); s.mapping = cloud_random.MAP; r = cloud_random.cloudtrail.Reading()
            for i, e in enumerate(case(ip, ua)): s.docs[str(i)] = cloud_random.cloudtrail.finish(r.document(e, "{}", "f", i))
            o = OpenSearch(s.url); find = lambda f, **b: o.search(index="x", body={"query": {"bool": {"filter": f}}, **b})
            away = cloudwork.server_keys(find, []); self.assertEqual([len(x["why"]) for x in away], [want] if want else [], away)
            rows, notes = cloudwork.data_reads(find, [], 50); self.assertEqual(rows[0]["from"][0], "payroll" if ip.startswith("185") else rows[0]["from"][0]); self.assertEqual(sum(x["reads"] for x in rows), 70)
            self.assertEqual(bool(rows[0].get("new_address")), ip.startswith("185")); s.server.shutdown()
        rows, notes = cloudwork.data_reads(self.find("manual"), [], 50); self.assertEqual(rows, []); self.assertIn("does not mean", notes[0])

    def test_unsorted_changes_are_named(self):
        _, notes, kinds = cloudwork.changes(self.find("harmless"), [cloudwork.IS_CLOUD], 50)
        self.assertEqual([x["action"].lower() for x in kinds["not_sorted"]], ["createtags"]); self.assertIn("not_sorted", " ".join(notes))

    def test_kinds(self):
        for a, k in (("ConsoleLogin", "keys and sign-in"), ("PutBucketPolicy", "data shared or copied"), ("AttachUserPolicy", "people, roles and permissions"), ("AuthorizeSecurityGroupIngress", "network opened or closed"), ("PutBucketLifecycle", "logging and defences"), ("DeleteBucket", "data, backups or servers destroyed"),
                     ("UpdateFunctionCode20150331v2", "code and servers"), ("SetIamPolicy", "people, roles and permissions"), ("storage.setIamPermissions", "data shared or copied"), ("Add member to role", "people, roles and permissions"), ("Consent to application", "people, roles and permissions"), ("v1.compute.firewalls.insert", "network opened or closed"), ("DescribeVpcs", None), ("CreateTags", None)): self.assertEqual(cloudwork.kind_of(a), k, a)


if __name__ == "__main__":
    unittest.main()
