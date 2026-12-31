"""CloudTrail files: every layout, nothing lost, nothing counted twice, and what is missing is said."""
import base64, gzip, hashlib, json, subprocess, unittest
from pathlib import Path
from unittest import mock
from test_ingest import Base
import cloudtrail, loader

A, B = "111122223333", "444455556666"
KEY = {}


def rsa():
    """One throwaway key for all tests, made with openssl, so the check here isn't tested against itself."""
    if not KEY:
        d = Path(__file__).parent / "_key"; d.mkdir(exist_ok=True)
        try:
            subprocess.run(["openssl", "genrsa", "-traditional", "-out", d / "k.pem", "2048"], check=True, capture_output=True)
            KEY["der"] = subprocess.run(["openssl", "rsa", "-in", d / "k.pem", "-RSAPublicKey_out", "-outform", "DER"], check=True, capture_output=True).stdout
            KEY["pem"] = (d / "k.pem").read_text()
        finally:
            for p in d.iterdir(): p.unlink()
            d.rmdir()
    return KEY


def event(n, name="ListUsers", at="2026-11-28T10:00:00Z", acct=A, region="us-east-1", ip="45.1.2.3", key="ASIA1", who="frick", **more):
    return {"eventVersion": "1.11", "userIdentity": {"type": "AssumedRole", "principalId": f"AROAX:{who}", "arn": f"arn:aws:sts::{acct}:assumed-role/{who}/sess-1", "accountId": acct, "accessKeyId": key,
            "sessionContext": {"sessionIssuer": {"type": "Role", "arn": f"arn:aws:iam::{acct}:role/{who}", "userName": who}, "attributes": {"mfaAuthenticated": "false"}}},
            "eventTime": at, "eventSource": "iam.amazonaws.com", "eventName": name, "awsRegion": region, "sourceIPAddress": ip, "userAgent": "Boto3/1.35", "requestParameters": None, "responseElements": None,
            "requestID": f"r{n}", "eventID": f"e{n}", "readOnly": True, "eventType": "AwsApiCall", "managementEvent": True, "recipientAccountId": acct, "eventCategory": "Management", **more}


class CloudTrail(Base):
    def setUp(self):
        super().setUp()
        self.case, self.root = "ir-2026-0001", self.d / "evidence/ir-2026-0001/logs"
        self.root.mkdir(parents=True); (self.d / "findings" / self.case).mkdir(parents=True)
        for k, v in dict(EVIDENCE="evidence", STATE="state", REQUESTS="findings").items():
            p = mock.patch.object(loader, k, self.d / v); p.start(); self.addCleanup(p.stop)

    def put(self, name, events, wrap="Records"):
        p = self.root / name; p.parent.mkdir(parents=True, exist_ok=True)
        data = json.dumps({wrap: events} if wrap else events).encode()
        p.write_bytes(gzip.compress(data) if name.endswith(".gz") else data)
        return hashlib.sha256(data).hexdigest()

    def go(self, mode="load", file="logs/", keep=None):
        return loader.answer(self.client, dict(id="X-1", case=self.case, by="l", file=file, files=[file], format=dict(kind="cloudtrail", log_type="aws"), keep=keep, mode=mode))

    def logs(self): return json.loads((self.d / "state" / self.case / "logs.json").read_text())

    def digest(self, name, files, prev=None, end="2026-11-28T11:00:00Z", acct=A):
        d = {"awsAccountId": acct, "digestStartTime": "2026-11-28T10:00:00Z", "digestEndTime": end, "digestS3Bucket": "b", "digestS3Object": f"AWSLogs/{acct}/CloudTrail-Digest/{name}",
             "digestPublicKeyFingerprint": "f1", "digestSignatureAlgorithm": "SHA256withRSA", "previousDigestS3Bucket": "b" if prev else None, "previousDigestS3Object": prev and prev[0], "previousDigestSignature": prev and prev[1],
             "logFiles": [{"s3Bucket": "b", "s3Object": f"AWSLogs/{acct}/{k}", "hashValue": v, "hashAlgorithm": "SHA-256"} for k, v in files.items()]}
        data = json.dumps(d).encode(); p = self.root / "digest" / name; p.parent.mkdir(exist_ok=True); p.write_bytes(gzip.compress(data))
        text = f"{end}\nb/{d['digestS3Object']}\n{hashlib.sha256(data).hexdigest()}\n{d['previousDigestSignature'] or 'null'}"
        k = self.d / "k.pem"; k.write_text(rsa()["pem"])
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", k], input=text.encode(), check=True, capture_output=True).stdout.hex()
        return d["digestS3Object"], sig

    def keys(self): (self.root / "keys.json").write_text(json.dumps({"PublicKeyList": [{"Value": base64.b64encode(rsa()["der"]).decode(), "Fingerprint": "f1"}]}))

    def test_every_layout_and_no_repeats(self):
        self.put("aws/a.json.gz", [event(1), event(2, ip="lambda.amazonaws.com"), event(3, acct=B)])
        self.put("aws/deep/er/b.json", [event(1), event(4)])                                                      # e1 delivered twice
        self.put("aws/lookup.json", [{"EventId": "e5", "CloudTrailEvent": json.dumps(event(5))}, {"EventId": "e4", "CloudTrailEvent": json.dumps(event(4))}], "Events")
        (self.root / "aws/lines.json").write_text("".join(json.dumps(event(n)) + "\n" for n in (6, 7)))
        (self.root / "aws/one.json").write_text(json.dumps(event(8)))
        self.put("aws/list.json", [event(9)], None); (self.root / "aws/empty.json").write_text(""); self.put("aws/none.json.gz", [])
        r = self.go("try"); self.assertEqual((r["status"], r["counts"]["records"], r["counts"]["repeats_removed"]), ("fits", 9, 2), r)
        self.assertEqual({k: v["records"] for k, v in r["accounts"].items()}, {f"aws/{A}": 8, f"aws/{B}": 1}); self.assertEqual(self.docs(), [])
        r = self.go(); self.assertEqual((r["status"], r["records"], len(self.docs())), ("loaded", 9, 9), r)
        again = {k for k in self.stub.docs}; self.go(); self.assertEqual((len(self.docs()), {k for k in self.stub.docs}), (9, again))   # same refs after a reload
        logs = self.logs(); self.assertEqual(sorted(k for k, v in logs.items() if v["status"].startswith("ready")), [f"aws/{A}", f"aws/{B}"])
        self.assertEqual(logs["logs/aws/a.json.gz"]["of"], [f"aws/{A}", f"aws/{B}"])

    def test_fields(self):
        self.put("a.json", [event(1, "AssumeRole", ip="ec2.amazonaws.com", errorCode="AccessDenied", responseElements={"credentials": {"accessKeyId": "ASIA2"}}, requestParameters={"roleArn": "x"}), event(2, readOnly=False),
                            {**event(3), "userIdentity": {"type": "Root", "accountId": A}, "eventCategory": None, "managementEvent": False, "sourceIPAddress": {"odd": 1}, "eventName": ["x"]}])
        self.assertEqual(self.go()["records"], 3); d = {x["cloud_event_id"]: x for x in self.docs()}
        want = dict(user="frick", cloud_via="ec2.amazonaws.com", error_code="AccessDenied", cloud_key="ASIA1", cloud_new_key="ASIA2", cloud_role=f"arn:aws:iam::{A}:role/frick", cloud_session="sess-1", cloud_region="us-east-1",
                    cloud_account=A, mfa="false", read_only="true", cloud_event_type="Management", action="AssumeRole", time_basis="in the log", image=f"aws/{A}")
        self.assertEqual({k: d["e1"].get(k) for k in want}, want); self.assertNotIn("src_ip", d["e1"]); self.assertEqual((d["e2"]["src_ip"], d["e2"]["read_only"]), ("45.1.2.3", "false"))
        self.assertEqual((d["e3"]["user"], d["e3"]["cloud_event_type"], d["e3"].get("action")), ("root", "Data", None))
        self.assertEqual(json.loads(d["e1"]["raw"])["responseElements"]["credentials"]["accessKeyId"], "ASIA2")

    def test_signed_missing_changed(self):
        good, other = self.put("a_us-east-1_1.json.gz", [event(1)]), self.put("a_us-east-1_2.json.gz", [event(2)])
        first = self.digest("d1.json.gz", {"a_us-east-1_1.json.gz": good}); self.digest("d2.json.gz", {"a_us-east-1_2.json.gz": other, "a_us-east-1_3.json.gz": "0" * 64}, first, "2026-11-28T12:00:00Z"); self.keys()
        a = self.go("try")["accounts"][f"aws/{A}"]
        self.assertIn("2 files match AWS's hashes, 1 of them", a["file_check"]); self.assertIn("1 log file(s) that AWS delivered are missing", a["warnings"][0]); self.assertIn("couldn't be checked", " ".join(a["warnings"]))    # the newest digest has no signature
        self.put("a_us-east-1_1.json.gz", [event(1, "Nothing")]); a = self.go("try")["accounts"][f"aws/{A}"]; self.assertIn("DON'T match AWS's hash", " ".join(a["warnings"])); self.assertIn("1 files match", a["file_check"])
        self.digest("d1.json.gz", {"a_us-east-1_1.json.gz": self.put("a_us-east-1_1.json.gz", [event(1, "Nothing")])})                                   # changes the digest as well: only the signature shows it
        a = self.go("try")["accounts"][f"aws/{A}"]; self.assertIn("WRONG signature", " ".join(a["warnings"])); self.assertIn("0 of them", a["file_check"])

    def test_says_what_it_cannot_show(self):
        self.put("a.json", [event(1, readOnly=False), event(2, readOnly=False, region="eu-west-1", at="2026-12-01T00:00:00Z")])
        a = self.go("try")["accounts"][f"aws/{A}"]; text = " ".join(a["warnings"] + a["limits"])
        for x in ("eu-west-1, us-east-1", "No S3 file-level events", "Every record is a change", "No digest files"): self.assertIn(x, text)
        self.put("b.json", [event(3, eventCategory="Data", eventSource="s3.amazonaws.com", managementEvent=False)]); self.assertNotIn("No S3 file-level", " ".join(self.go("try")["accounts"][f"aws/{A}"]["warnings"]))

    def test_same_id_different_content(self):
        self.put("a.json", [event(1)]); self.put("b.json", [event(1, "DeleteTrail")]); r = self.go()
        self.assertEqual((r["records"], sum(d.get("cloud_conflict") == "true" for d in self.docs())), (2, 1)); self.assertIn("share an event ID", " ".join(r["warnings"]))

    def test_bad_input(self):
        (self.root / "x.csv").write_text("Event name,Event time\nA,B\n"); (self.root / "y.json").write_text('{"hello": 1}'); (self.root / "z.json.gz").write_bytes(gzip.compress(b'{"Records": [' + json.dumps(event(1)).encode() + b","  )[:-12])
        (self.root / "deep.json").write_text("[" * 100_000); r = self.go("try"); self.assertEqual(r["status"], "needs_work", r); self.assertIn("No CloudTrail records", r["problems"][0])
        self.put("a.json", [event(2), {"no": "id"}]); self.assertIn("aren't CloudTrail records", self.go("try")["problems"][0])
        self.put("a.json", [event(n) for n in range(2, 60)] + [{"no": "id"}]); r = self.go(); self.assertEqual((r["status"], r["records"]), ("loaded", 58)); self.assertIn("4 file(s) could not be read", " ".join(r["warnings"])); self.assertNotIn("logs/x.csv", self.logs())
        for bad in ("aws/", "logs/nope/", "logs/../../other/"):
            with self.assertRaises(loader.BadFormat): self.go("try", bad)

    def test_part_of_an_account(self):
        self.put("one/a.json", [event(1)]); self.put("two/b.json", [event(2)]); self.go(file="logs/one/")
        r = self.go(file="logs/two/"); self.assertIn("already loaded from other files", r["problems"][0]); self.assertEqual(len(self.docs()), 1)
        self.assertEqual(self.go()["records"], 2)

    def test_keep(self):
        self.put("a.json", [event(1), event(2, region="eu-west-1"), event(3, region="eu-west-1")]); self.go(); ref = next(k for k, d in self.stub.docs.items() if d["cloud_event_id"] == "e1")
        (self.d / "findings" / self.case / "findings.jsonl").write_text(json.dumps({"records": [{"ref": ref, "image": f"aws/{A}"}]}) + "\n")
        r = self.go(keep={"field": "cloud_region", "op": "equals", "value": "eu-west-1"}); self.assertEqual(r["records"], 3)                          # a cited record stays
        (self.d / "findings" / self.case / "findings.jsonl").unlink(); r = self.go(keep={"field": "cloud_region", "op": "equals", "value": "eu-west-1"})
        self.assertEqual((r["records"], self.logs()[f"aws/{A}"]["partial"]["of"]), (2, 3)); self.assertIn("no record has", self.go("try", keep={"field": "nope", "op": "exists"})["problems"][0])

    def test_lost_records_are_noticed(self):
        self.put("a.json", [event(n) for n in range(5)]); self.stub.lose = 1; r = self.go()
        self.assertEqual((r["status"], self.logs()[f"aws/{A}"]["status"]), ("failed", "failed"))

    def test_more_than_two_thousand_files(self):
        for n in range(2600): self.put(f"ct/{n // 100}/{n}.json", [])
        loader.notice_files(self.case); self.assertEqual(sum(v["status"] == "not_loaded" for v in self.logs().values()), 2600)


if __name__ == "__main__":
    unittest.main()
