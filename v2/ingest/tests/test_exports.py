"""The same events, given as each tool exports them, must load with the same count and the same key fields as the cloud's own files."""
import csv, gzip, io, json, shutil, sys, tempfile, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(HERE / x) for x in ("ingest", "lab")]
import yaml
import cloud_cases, clouds, exports
from formats import BadFormat

j = lambda x: json.dumps(x, ensure_ascii=False)
lines = lambda rows: "\n".join(map(j, rows)) + "\n"


def table(rows, bom=True, **k):
    o = io.StringIO(newline=""); w = csv.DictWriter(o, list(dict.fromkeys(c for r in rows for c in r)), **k); w.writeheader(); w.writerows(rows)
    return ("\ufeff" if bom else "") + o.getvalue()


def athena(v, top=True):
    """How Athena prints a struct."""
    return "{" + ", ".join(f"{k.lower()}={athena(x) if isinstance(x, dict) else 'null' if x is None else x}" for k, x in v.items()) + "}"


class Exports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = Path(tempfile.mkdtemp()); cloud_cases.make(cls.d / "made")
        read = lambda p: gzip.decompress(p.read_bytes()).decode() if p.suffix == ".gz" else p.read_text()
        cls.aws = [r for p in sorted((cls.d / "made/manual/logs/aws").rglob("*.gz")) for r in json.loads(read(p))["Records"]]
        cls.azure = [json.loads(x) for p in sorted((cls.d / "made/azure/logs/azure").rglob("*.json")) for x in read(p).splitlines()]
        g = cls.d / "made/gcp/logs/gcp"; rows = [json.loads(x) for x in read(next(g.rglob("a.json"))).splitlines()] + json.loads(read(g / "gcloud-read.json"))
        cls.gcp = list({r["insertId"]: r for r in rows}.values())

    @classmethod
    def tearDownClass(cls): shutil.rmtree(cls.d)

    def read(self, cloud, *texts, name="x"):
        files = []
        for i, t in enumerate(texts):
            p = self.d / f"{name}{i}"; p.write_bytes(t if isinstance(t, bytes) else t.encode()); files.append((getattr(t, "name", f"{name}{i}"), p))
        r = clouds.READERS[cloud](); return [d for _, d in r.go(files)], r

    KEYS = ("@timestamp", "user", "action", "src_ip", "cloud_key", "cloud_target", "cloud_account", "error_code", "cloud_new_key", "cloud_role", "cloud_session", "read_only")

    def same(self, cloud, text, native, keys=KEYS, what=""):
        got, r = self.read(cloud, text); want, _ = self.read(cloud, lines(native))
        self.assertEqual((len(got), r.unread, r.skipped), (len(want), 0, {}), what)
        pick = lambda rows: sorted(tuple(str(d.get(k)).lower() for k in keys) for d in rows); self.assertEqual(pick(got), pick(want), what)
        return r

    def test_wrappers_give_back_the_original(self):
        for cloud, rows in (("cloudtrail", self.aws), ("azure", self.azure), ("gcp", self.gcp)):
            wrapped = {"Splunk JSON": lines({"preview": False, "offset": i, "result": {"_raw": j(x), "_time": "2026-12-09"}} for i, x in enumerate(rows)), "Splunk CSV": table([{"_time": "t", "_raw": j(x)} for x in rows]),
                       "Elastic hits": j({"took": 3, "hits": {"total": {"value": 9}, "hits": [{"_index": "a", "_source": {"@timestamp": "x", "event": {"original": j(x), "kind": "event"}}} for x in rows]}}),
                       "Elastic flat": lines({"_index": "a", "_source": {"event.original": j(x)}} for x in rows), "Elastic fields": lines({"_index": "a", "fields": {"event.original": [j(x)]}} for x in rows), "Elastic as stored": lines({"_index": "a", "_source": x} for x in rows),
                       "CloudWatch API": j({"events": [{"logStreamName": "s", "timestamp": 1, "ingestionTime": 2, "message": j(x)} for x in rows]}), "Insights API": j({"results": [[{"field": "@timestamp", "value": "x"}, {"field": "@message", "value": j(x)}] for x in rows]}),
                       "Insights CSV": table([{"@timestamp": "x", "@message": j(x)} for x in rows], bom=False), "CloudWatch to S3": "".join(f"2026-12-09T10:00:00.000Z {j(x)}\n" for x in rows)}
            for name, text in wrapped.items():
                r = self.same(cloud, text, rows, what=f"{cloud} {name}"); self.assertNotIn("rewritten", " ".join(r.export_notes()))
        event = lines({"version": "0", "detail-type": "AWS API Call via CloudTrail", "time": "x", "detail": x} for x in self.aws); r = self.same("cloudtrail", event, self.aws)
        self.assertIn("EventBridge", r.export_notes()[0])
        both, r = self.read("cloudtrail", lines(self.aws), event); self.assertEqual((len(both), r.repeats, r.conflicts), (len(self.aws), len(self.aws), 0))          # the same record twice is one record

    def test_athena_and_console(self):
        rows = [{**{k.lower(): v for k, v in x.items() if not isinstance(v, (dict, bool)) and v is not None}, "useridentity": athena(x["userIdentity"]), "requestparameters": j(x["requestParameters"]), "responseelements": j(x["responseElements"]), "readonly": str(x["readOnly"]).lower()} for x in self.aws]
        r = self.same("cloudtrail", table(rows, bom=False), self.aws); self.assertIn("rewritten", r.export_notes()[0])
        rows = [{"Event name": x["eventName"], "Event time": x["eventTime"], "User name": x["userIdentity"].get("userName", ""), "Event source": x["eventSource"], "AWS access key": x["userIdentity"]["accessKeyId"], "Source IP address": x["sourceIPAddress"], "Event ID": x["eventID"], "AWS region": x["awsRegion"], "Error code": x.get("errorCode", "")} for x in self.aws]
        self.same("cloudtrail", table(rows), self.aws, ("@timestamp", "action", "src_ip", "cloud_key", "error_code"))
        # beside the real thing, the real thing wins, whichever name sorts first
        files = [("a.csv", self.d / "a.csv"), ("z.json", self.d / "z.json")]; files[0][1].write_text(table(rows)); files[1][1].write_text(lines(self.aws))
        r = clouds.READERS["cloudtrail"](); got = [d for _, d in r.go(files)]; self.assertEqual((len(got), r.twice, r.conflicts, [d for d in got if "cloud_export" in d]), (len(self.aws), len(self.aws), 0, []))

    def test_a_user_cannot_break_out_of_athenas_struct(self):
        d = exports.struct("{type=AssumedRole, principalid=AROA:x=1,y=2, arn=arn:aws:sts::1:assumed-role/r/x=1,y=2,arn=evil, accountid=1, sessioncontext={attributes={mfaauthenticated=false}, sessionissuer={type=Role, username=r}}, accesskeyid=ASIA1}")
        self.assertEqual((d["arn"], d["accessKeyId"], d["sessionContext"]["sessionIssuer"]["userName"], d["principalId"]), ("arn:aws:sts::1:assumed-role/r/x=1,y=2,arn=evil", "ASIA1", "r", "AROA:x=1,y=2"))
        with self.assertRaises(BadFormat): exports.struct("{a=" * 100_000)

    def test_security_lake(self):
        rows = [{"class_uid": 6003, "time": 1796810400000 + i, "activity_name": "Create", "metadata": {"uid": x["eventID"], "event_code": "AwsApiCall"}, "api": {"operation": x["eventName"], "service": {"name": x["eventSource"]}, "request": {"uid": "r", "data": j(x["requestParameters"])}}, "cloud": {"region": "us-east-1", "account": {"uid": "481516234200"}},
                 "src_endpoint": {"ip": x["sourceIPAddress"]}, "actor": {"user": {"type": "IAMUser", "name": "dana", "credential_uid": "AKIA1"}}} for i, x in enumerate(self.aws)]
        got, r = self.read("cloudtrail", lines(rows)); self.assertEqual((len(got), r.unread, got[0]["cloud_account"], got[0]["cloud_key"]), (len(rows), 0, "481516234200", "AKIA1"))

    def test_log_analytics(self):
        T, S = cloud_cases.TENANT, cloud_cases.SUB; names = {"SignInLogs": "SigninLogs", "ServicePrincipalSignInLogs": "AADServicePrincipalSignInLogs", "AuditLogs": "AuditLogs", "Administrative": "AzureActivity"}; rows = []
        for x in self.azure:
            p, row = x["properties"], {"TenantId": "00000000-aaaa-4bbb-8ccc-000000000000", "TimeGenerated": x["time"], "Type": names[x["category"]], "CorrelationId": x.get("correlationId")}
            if row["Type"] == "AzureActivity": row |= {"OperationNameValue": x["operationName"], "CallerIpAddress": x["callerIpAddress"], "Caller": x["identity"]["claims"].get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"), "SubscriptionId": S, "_ResourceId": x["resourceId"], "ActivityStatusValue": x["resultType"], "CategoryValue": "Administrative", "Claims": j(x["identity"]["claims"])}
            elif row["Type"] == "AuditLogs": row |= {"OperationName": x["operationName"], "Category": "ApplicationManagement", "Result": "success", "AADTenantId": T, "InitiatedBy": j(p["initiatedBy"]), "TargetResources": j(p["targetResources"]), "Id": p["id"]}
            else: row |= {"ResultType": x["resultType"], "IPAddress": x["callerIpAddress"], "AADTenantId": T, "UniqueTokenIdentifier": p["uniqueTokenIdentifier"], "Id": p["id"], **{k[0].upper() + k[1:]: p[k] for k in ("userPrincipalName", "servicePrincipalName", "servicePrincipalId", "servicePrincipalCredentialKeyId", "appDisplayName") if k in p}}
            rows.append({k: v for k, v in row.items() if v is not None})
        keys = ("@timestamp", "user", "action", "src_ip", "cloud_key", "cloud_new_key", "cloud_account", "error_code", "cloud_event_type")
        for text in (j(rows), table([{("TimeGenerated [UTC]" if k == "TimeGenerated" else k): v for k, v in r.items()} for r in rows])): self.same("azure", text, self.azure, keys)

    def test_entra_portal_and_purview(self):
        text = "\ufeffDate (UTC),Request ID,User agent,Correlation ID,User ID,User,Username,Application,Resource,Resource tenant ID,IP address,Status,Sign-in error code,Failure reason\r\n" + \
            f"2026-12-09T21:11:00Z,r1,Mozilla/5.0,c1,u1,Help Desk,helpdesk@corp.example,Azure Portal,Graph,{cloud_cases.TENANT},185.220.101.7,Success,,Other.\r\n2026-12-09T21:10:00Z,r2,Mozilla/5.0,c2,u1,Help Desk,helpdesk@corp.example,Azure Portal,Graph,{cloud_cases.TENANT},185.220.101.7,Failure,50126,Wrong password\r\n"
        got, r = self.read("azure", text); self.assertEqual([(d["user"], d["action"], d.get("error_code"), d["src_ip"], d["cloud_account"]) for d in got], [("helpdesk@corp.example", "Sign-in activity", c, "185.220.101.7", f"tenant-{cloud_cases.TENANT}") for c in (None, "50126")])
        text = "Date (UTC),CorrelationId,Service,Category,Activity,Result,ResultReason,ActorType,ActorDisplayName,ActorObjectId,ActorUserPrincipalName,IPAddress,Target1Type,Target1DisplayName,Target1ObjectId,Target1ModifiedProperty1Name,Target1ModifiedProperty1OldValue,Target1ModifiedProperty1NewValue\n" + \
            f'2026-12-09T21:14:00Z,c,Core Directory,ApplicationManagement,Add service principal credentials,success,,User,,o1,helpdesk@corp.example,185.220.101.7,ServicePrincipal,backup-app,t1,KeyDescription,[],"[""[KeyIdentifier={cloud_cases.APP_KEY},KeyType=Password]""]"\n'
        got, _ = self.read("azure", text); d, = got; self.assertEqual((d["user"], d["action"], d["cloud_target"], d["cloud_new_key"], d["cloud_event_type"], d["src_ip"]), ("helpdesk@corp.example", "Add service principal credentials", "backup-app", cloud_cases.APP_KEY, "AuditLogs", "185.220.101.7"))
        a = {"CreationTime": "2026-12-09T21:20:00", "Id": "i", "Operation": "New-InboxRule", "OrganizationId": cloud_cases.TENANT, "RecordType": 1, "ResultStatus": "True", "UserId": "helpdesk@corp.example", "ClientIP": "185.220.101.7:4431", "Workload": "Exchange", "ObjectId": "helpdesk\\hide", "Parameters": [{"Name": "DeleteMessage", "Value": "True"}]}
        for text in (table([{"RecordId": "i", "CreationDate": "x", "RecordType": "1", "Operation": "New-InboxRule", "UserId": "h", "AuditData": j(a)}]), j([{"RecordType": 1, "CreationDate": "2026-12-09", "Operations": "New-InboxRule", "AuditData": j(a)}]), '#TYPE Deserialized\n' + table([{"Operations": "x", "AuditData": j(a)}], bom=False)):
            got, _ = self.read("azure", text); d, = got; self.assertEqual((d["user"], d["action"], d["src_ip"], d["cloud_target"], d["cloud_account"], d["@timestamp"][:19]), ("helpdesk@corp.example", "New-InboxRule", "185.220.101.7", "helpdesk\\hide", f"tenant-{cloud_cases.TENANT}", "2026-12-09T21:20:00"))

    def test_google(self):
        self.same("gcp", yaml.safe_dump_all(self.gcp, explicit_start=True, sort_keys=False), self.gcp); self.same("gcp", yaml.safe_dump(self.gcp, sort_keys=False), self.gcp)
        rows = []
        for x in self.gcp:
            p = dict(x["protoPayload"]); p.pop("@type")
            if "response" in p: p["responseJson"] = j(p.pop("response"))
            rows.append({**{k: v for k, v in x.items() if k != "protoPayload"}, "timestamp": x["timestamp"][:10] + " " + x["timestamp"][11:26] + " UTC", "protopayload_auditlog": p})
        r = self.same("gcp", lines(rows), self.gcp, tuple(k for k in self.KEYS if k != "@timestamp")); self.assertIn("counted twice", " ".join(self.read("gcp", lines(rows), lines(self.gcp))[1].export_notes()))

    def test_refusals_name_the_reason(self):
        for text, says in ((b"PAR1xxxx", "Parquet"), (b"PK\x03\x04xx", "zip or Excel"), ("\ufeffa,b\n1,2\n".encode("utf-16"), "UTF-16"), ("hello there\n", "starts: 'hello there'"), ('{"Records": [{"eventID": 1', "Damaged part way"), ('{"a": [1, 2]}', "Sound JSON"),
                           (lines([{"_source": {"@timestamp": "2026-12-09T10:00:00Z", "event": {"action": "CreateUser", "provider": "iam.amazonaws.com"}, "aws": {}}}]), "event.original"), (lines([{"result": {"_time": "x", "user": "dana"}}]), "without _raw")):
            got, r = self.read("cloudtrail", text); self.assertEqual(got, []); self.assertIn(says, " ".join(r.skipped.values()), text[:60])

    def test_hostile_yaml_and_csv(self):
        bomb = "logName: x\na: &a [x,x,x]\nb: &b [*a,*a]\nc: [*b,*b]\n"; deep = "logName: x\na: " + "[" * 5000 + "]" * 5000 + "\n"; dashes = "- " * 5000 + "logName: x\n"; tag = 'logName: !!python/object/apply:os.system ["true"]\n'
        for text in (bomb, deep, dashes, tag, "logName: x\na: " + "y" * 6_000_000):
            got, r = self.read("gcp", text); self.assertEqual(got, [], text[:40])
        got, r = self.read("gcp", "---\n" + yaml.safe_dump(self.gcp[0]) + "---\na: [broken\n---\n" + yaml.safe_dump(self.gcp[1])); self.assertEqual((len(got), r.unread), (2, 1))       # one bad entry costs only itself
        got, r = self.read("cloudtrail", '"Event name","Event time"\nCreateUser,2026-12-09T10:00:00Z\nshort\n'); self.assertEqual((len(got), r.unread), (1, 1))
        got, r = self.read("cloudtrail", "_time,_raw\nx," + "y" * 6_000_000 + "\n"); self.assertIn("broken", " ".join(r.skipped.values()))


if __name__ == "__main__":
    unittest.main()
