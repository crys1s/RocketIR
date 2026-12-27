"""Azure and Google Cloud logs in the shapes people really hand over."""
import gzip, json, unittest
from test_cloudtrail import CloudTrail as Folder, event
import cloudtrail, clouds, loader

T, S = "7c0f6a52-6d0f-4c58-9a31-0d7f3a1c2b44", "b1f2c3d4-1111-4222-8333-944455556666"


class Clouds(Folder):
    def go(self, kind, file="logs/", mode="load", keep=None):
        return loader.answer(self.client, dict(id="X-1", case=self.case, by="l", file=file, files=[file], format=dict(kind=kind, log_type=kind), keep=keep, mode=mode))
    def write(self, name, text): p = self.root / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(text if isinstance(text, bytes) else text.encode())
    def by(self, k): return {d.get(k): d for d in self.docs()}

    def test_azure_shapes(self):
        act = lambda n, **k: {"time": "2026-12-09T10:00:00.1234567Z", "resourceId": f"/SUBSCRIPTIONS/{S.upper()}/RESOURCEGROUPS/a", "operationName": f"Microsoft.X/{n}/write", "category": "Administrative", "resultType": "Success", "callerIpAddress": "203.0.113.9", **k}
        self.write("az/PT1H.json", b"\xef\xbb\xbf" + "\r\n".join(json.dumps(act(n)) for n in "ab").encode())                                      # storage: one a line, with a byte mark at the start
        self.write("az/hub.json", json.dumps({"records": [act("c", resultType="Failure", resultSignature="Forbidden", resultDescription="AuthorizationFailed")]}))
        self.write("az/cli.json", json.dumps([{"eventTimestamp": "2026-12-09T11:00:00Z", "caller": "ana@x.example", "operationName": {"value": "Microsoft.Y/d/delete", "localizedValue": "D"}, "category": {"value": "Administrative"}, "status": {"value": "Succeeded"}, "subscriptionId": S, "resourceId": f"/subscriptions/{S}/x",
            "httpRequest": {"clientIpAddress": "203.0.113.10"}, "eventDataId": "ev1", "claims": {"uti": "tok9"}}], indent=2))
        self.write("az/graph.json", json.dumps({"value": [{"id": "s1", "createdDateTime": "2026-12-09T12:00:00Z", "userPrincipalName": "ben@x.example", "userId": "u1", "appId": "a", "appDisplayName": "Portal", "ipAddress": "203.0.113.11", "status": {"errorCode": 50126}, "resourceTenantId": T, "uniqueTokenIdentifier": "tok9"},
            {"id": "d1", "category": "RoleManagement", "activityDateTime": "2026-12-09T12:05:00Z", "activityDisplayName": "Add member to role", "result": "success", "initiatedBy": {"user": {"userPrincipalName": "ben@x.example", "id": "u1", "ipAddress": "203.0.113.11"}}, "targetResources": [{"displayName": "eve"}]}]}))
        blob = act("e", category="StorageRead", operationName="GetBlob", callerIpAddress="203.0.113.12:51234", statusCode=404, uri="https://x.blob.core.windows.net/c/f", properties={"userAgentHeader": "AzCopy"})
        self.write("az/blob.json", json.dumps(blob) + "\n" + json.dumps({**blob, "time": "12/9/2026 6:11:52 PM", "statusCode": 200}))
        self.write("az/other.txt", "hello"); r = self.go("azure"); self.assertEqual((r["status"], r["records"]), ("loaded", 8), r)
        a = self.by("action"); self.assertEqual((a["Microsoft.X/a/write"]["src_ip"], a["Microsoft.X/a/write"]["image"], a["Microsoft.X/a/write"]["read_only"]), ("203.0.113.9", f"azure/{S}", "false")); self.assertEqual(a["Microsoft.X/c/write"]["error_code"], "Forbidden")
        self.assertEqual({k: a["Microsoft.Y/d/delete"][k] for k in ("user", "cloud_key", "src_ip")}, dict(user="ana@x.example", cloud_key="tok9", src_ip="203.0.113.10"))
        s = a["Sign-in activity"]; self.assertEqual((s["user"], s["error_code"], s["cloud_new_key"], s["image"], s["cloud_event_type"]), ("ben@x.example", "50126", "tok9", f"azure/tenant-{T}", "SignInLogs")); self.assertEqual((a["Add member to role"]["cloud_event_type"], a["Add member to role"]["cloud_target"]), ("AuditLogs", "eve"))
        g = [d for d in self.docs() if d["action"] == "GetBlob"]; self.assertEqual({(d["src_ip"], d.get("error_code"), d["read_only"], d["user_agent"]) for d in g}, {("203.0.113.12", "404", "true", "AzCopy"), ("203.0.113.12", None, "true", "AzCopy")}); self.assertIn("2026-12-09T18:11:52+00:00", {d["@timestamp"] for d in g})
        w = " ".join(self.logs()[f"azure/tenant-{T}"]["warnings"]); self.assertIn("ServicePrincipalSignInLogs", w); self.assertIn("Microsoft Graph", w); self.assertNotIn("SignInLogs (people signing in)", w)

    def test_google_shapes(self):
        e = lambda n, kind="activity", **p: {"insertId": n, "logName": f"projects/shop/logs/cloudaudit.googleapis.com%2F{kind}", "timestamp": "2026-12-09T10:00:00.123456789Z", "protoPayload": {"methodName": "SetIamPolicy", "serviceName": "s", "resourceName": "r", "authenticationInfo": {"principalEmail": "a@x"}, "requestMetadata": {"callerIp": "203.0.113.9"}, **p}}
        self.write("g/a.json", "\n".join(json.dumps(x) for x in (e("1"), e("2", status={"code": 7}), e("3", requestMetadata={"callerIp": "private"})))); self.write("g/b.json", json.dumps([e("1"), {**e("4"), "logName": "organizations/123/logs/cloudaudit.googleapis.com%2Factivity"}], indent=1))
        r = self.go("gcp"); self.assertEqual((r["records"], r["counts"]["repeats_removed"]), (4, 1)); d = self.by("cloud_event_id"); self.assertEqual((d["2"]["error_code"], d["3"]["cloud_via"], d["4"]["image"]), ("PERMISSION_DENIED", "private", "gcp/organizations-123")); self.assertNotIn("src_ip", d["3"])
        w = self.logs()["gcp/shop"]; self.assertIn("No Data Access logs", w["warnings"][0]); self.assertIn("hid the caller's address in 1", " ".join(w["limits"]))

    def test_three_clouds_in_one_folder(self):
        self.put("aws.json", [event(1), {k: v for k, v in event(2).items() if k != "eventID"}]); self.write("g.json", json.dumps([{"insertId": "1", "logName": "projects/p/logs/x", "timestamp": "2026-12-09T10:00:00Z"}])); self.write("z.json", json.dumps([{"time": "2026-12-09T10:00:00Z", "category": "Administrative", "operationName": "x"}] * 2))
        for kind, n in (("cloudtrail", 2), ("gcp", 1), ("azure", 1)):
            r = self.go(kind); self.assertEqual((r["status"], r["records"]), ("loaded", n), (kind, r))                                   # AWS records from before 2013 have no ID and still load
        self.assertEqual({k for k, v in self.logs().items() if v["status"] == "part_of"}, {"logs/aws.json", "logs/g.json", "logs/z.json"})

    def test_hostile_values(self):
        odd = [None, 1, [], {}, [[]], "x", {"a": None}, [None], [1, {"b": []}]]
        for k in ("properties", "identity", "claims", "status", "category", "operationName", "resourceId", "callerIpAddress", "initiatedBy", "tenantId", "resultType"):
            for v in odd:
                r = clouds.Azure(); r2 = {"time": "2026-12-09T10:00:00Z", "category": "SignInLogs", "operationName": "x", k: v}
                if u := r.usable(r2): cloudtrail.finish(r.document(u, "{}", "f", 1))
        for k in ("protoPayload", "resource", "insertId"):
            for v in odd: cloudtrail.finish(clouds.Google().document({"logName": "projects/p/logs/x", "timestamp": "2026-12-09T10:00:00Z", k: v}, "{}", "f", 1))
        for k in ("authenticationInfo", "requestMetadata", "status", "authorizationInfo", "response", "request", "methodName"):
            for v in odd: cloudtrail.finish(clouds.Google().document({"logName": "projects/p/logs/x", "timestamp": "2026-12-09T10:00:00Z", "protoPayload": {k: v}}, "{}", "f", 1))


for k in [k for k in dir(Folder) if k.startswith("test_")]:                     # only the helpers are wanted from there
    setattr(Clouds, k, None)

if __name__ == "__main__":
    unittest.main()
