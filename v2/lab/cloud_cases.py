#!/usr/bin/env python3
"""Make six made-up cloud cases with known answers:  python3 lab/cloud_cases.py OUTPUT_FOLDER

manual     AWS: a person with a stolen key, slowly
script     AWS: the same kind of theft by an ordinary fast script
framework  AWS and web: an ARTEX-style framework, with the marks Microsoft and Google published
harmless   AWS and web: no attack. Terraform, an audit tool and an inventory job, all fast, and one stray mark
azure      Entra and Azure: a guessed password, a secret planted on an app, storage read
gcp        Google Cloud: a leaked service account key, a borrowed account, a deleted log sink

Each folder holds logs/ and answers.json. The people who wrote the detector wrote these cases, so passing them shows that
the tools work as meant. It doesn't show they would catch a real intruder."""
import gzip, json, random, sys, uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

DAY = datetime(2026, 12, 7, tzinfo=timezone.utc)
ACCT, BAD, OFFICE, CI = "481516234200", "185.220.101.7", "198.51.100.20", "198.51.100.80"
iso = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Aws:
    def __init__(self, seed): self.r, self.events = random.Random(seed), []
    def call(self, t, who, key, name, service="iam", ip=OFFICE, ua="aws-cli/2.31 md/awscrt", role=None, session=None, error=None, ask=None, gave=None, read=None, region="us-east-1", acct=ACCT):
        ident = {"type": "AssumedRole", "principalId": f"AROA{role}:{session}", "arn": f"arn:aws:sts::{acct}:assumed-role/{role}/{session}", "accountId": acct, "accessKeyId": key,
                 "sessionContext": {"sessionIssuer": {"type": "Role", "arn": f"arn:aws:iam::{acct}:role/{role}", "accountId": acct, "userName": role}, "attributes": {"mfaAuthenticated": "false"}}} if role else \
                {"type": "IAMUser", "principalId": f"AIDA{who}", "arn": f"arn:aws:iam::{acct}:user/{who}", "accountId": acct, "accessKeyId": key, "userName": who}
        if read is None: read = name.startswith(("Get", "List", "Describe", "Head", "Invoke", "Assume"))
        self.events.append({"eventVersion": "1.11", "userIdentity": ident, "eventTime": iso(t), "eventSource": f"{service}.amazonaws.com", "eventName": name, "awsRegion": region, "sourceIPAddress": ip, "userAgent": ua,
                            **({"errorCode": error, "errorMessage": "refused"} if error else {}), "requestParameters": ask, "responseElements": gave, "requestID": str(uuid.UUID(int=self.r.getrandbits(128))),
                            "eventID": str(uuid.UUID(int=self.r.getrandbits(128))), "readOnly": read, "eventType": "AwsApiCall", "managementEvent": True, "recipientAccountId": acct, "eventCategory": "Management"})
    def office(self, days=3, each=220):
        """Ordinary work: people in the day, a deployment role through the day."""
        for d in range(days):
            for i in range(each):
                who = self.r.choice(["dana", "omar", "priya"]); t = DAY + timedelta(days=d, hours=9, seconds=self.r.randrange(8 * 3600))
                n, s = self.r.choice([("DescribeInstances", "ec2"), ("ListBuckets", "s3"), ("GetUser", "iam"), ("DescribeAlarms", "monitoring"), ("ListFunctions20150331", "lambda"), ("DescribeDBInstances", "rds")])
                self.call(t, who, f"AKIA{who.upper()}0001", n, s, ask={}, error="AccessDenied" if self.r.random() < .01 else None)
            self.terraform(DAY + timedelta(days=d, hours=14), 60)
    def terraform(self, t, n, rate=3):
        key = f"ASIACI{t.day}{t.hour}"
        self.call(t, "ci", "AKIACI0001", "AssumeRole", "sts", CI, ask={"roleArn": f"arn:aws:iam::{ACCT}:role/deploy", "roleSessionName": "ci"}, gave={"credentials": {"accessKeyId": key}})
        for i in range(n):
            a, s = self.r.choice([("DescribeVpcs", "ec2"), ("GetRole", "iam"), ("ListRolePolicies", "iam"), ("DescribeSubnets", "ec2"), ("GetFunction20150331v2", "lambda"), ("DescribeSecurityGroups", "ec2"), ("CreateTags", "ec2"), ("UpdateFunctionCode20150331v2", "lambda")])
            self.call(t + timedelta(seconds=1 + i // rate), None, key, a, s, CI, "APN/1.0 HashiCorp/1.0 Terraform/1.9.8 (+https://www.terraform.io)", "deploy", "ci", ask={"functionName": f"app-{i % 9}"} if "Function" in a else {})
    def save(self, d):
        d = d / f"logs/aws/AWSLogs/{ACCT}/CloudTrail/us-east-1"; d.mkdir(parents=True, exist_ok=True); groups = {}
        for e in sorted(self.events, key=lambda e: e["eventTime"]): groups.setdefault(e["eventTime"][:15], []).append(e)
        for k, v in groups.items(): (d / f"{ACCT}_CloudTrail_us-east-1_{k.replace('-', '').replace(':', '')}.json.gz").write_bytes(gzip.compress(json.dumps({"Records": v}).encode(), mtime=0))


def web(d, lines):
    p = d / "logs/web/access.log"; p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("".join(f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET {path} HTTP/1.1" {code} 512 "-" "{ua}"\n' for t, ip, path, code, ua in sorted(lines)))


def visitors(r, n=900): return [(DAY + timedelta(days=2, seconds=r.randrange(86400)), f"203.0.113.{r.randrange(1, 90)}", f"/shop/item{r.randrange(40)}", 200, "Mozilla/5.0 (Windows NT 10.0; Win64; x64)") for _ in range(n)]


def manual(d):
    a = Aws(1); a.office(); t, ua = DAY + timedelta(days=2, hours=22), "aws-cli/2.27 Linux/6.8 kali"
    def go(name, service="iam", key="AKIADANA0001", who="dana", wait=None, **k):
        nonlocal t; t += timedelta(seconds=wait or a.r.randrange(35, 150)); a.call(t, who, key, name, service, BAD, ua, **k)
    go("GetCallerIdentity", "sts"); go("ListUsers"); go("ListAttachedUserPolicies", ask={"userName": "dana"}); go("ListSecrets", "secretsmanager", error="AccessDenied"); go("CreateUser", error="AccessDenied", ask={"userName": "aws-support"})
    go("CreateAccessKey", ask={"userName": "svc-backup"}, gave={"accessKey": {"accessKeyId": "AKIABACKUP0666", "userName": "svc-backup"}})
    go("GetCallerIdentity", "sts", "AKIABACKUP0666", "svc-backup"); go("AssumeRole", "sts", "AKIABACKUP0666", "svc-backup", ask={"roleArn": f"arn:aws:iam::{ACCT}:role/admin", "roleSessionName": "backup"}, gave={"credentials": {"accessKeyId": "ASIAADMIN0777"}})
    adm = dict(key="ASIAADMIN0777", who=None, role="admin", session="backup")
    go("StopLogging", "cloudtrail", ask={"name": "main"}, **adm); go("GetSecretValue", "secretsmanager", ask={"secretId": "prod/db"}, **adm); go("CreateUser", ask={"userName": "aws-support"}, **adm)
    go("AttachUserPolicy", ask={"userName": "aws-support", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, **adm); go("ModifySnapshotAttribute", "ec2", ask={"snapshotId": "snap-0prod"}, **adm); go("StartLogging", "cloudtrail", ask={"name": "main"}, **adm)
    a.save(d)
    return {"start_key": "AKIABACKUP0666", "came_from_key": "AKIADANA0001", "chain": ["AKIABACKUP0666", "ASIAADMIN0777"], "attacker_ip": BAD, "began": iso(DAY + timedelta(days=2, hours=22)),
            "changes": ["CreateAccessKey", "StopLogging", "GetSecretValue", "CreateUser", "AttachUserPolicy", "ModifySnapshotAttribute", "StartLogging"], "refused": ["ListSecrets", "CreateUser"], "undone": {"StopLogging": True, "CreateUser": False}, "automation": "attacker_not_flagged"}


def script(d):
    a = Aws(2); a.office(); t = DAY + timedelta(days=2, hours=3); k = dict(ip=BAD, ua="Boto3/1.40 Python/3.12 Linux/6.1")
    a.call(t, "omar", "AKIAOMAR0001", "GetCallerIdentity", "sts", **k)
    for i in range(80): a.call(t + timedelta(seconds=2 + i // 20), "omar", "AKIAOMAR0001", "DescribeInstanceAttribute", "ec2", ask={"instanceId": f"i-{i % 40:04d}", "attribute": "userData"}, **k)
    a.call(t + timedelta(seconds=9), "omar", "AKIAOMAR0001", "CreateAccessKey", ask={"userName": "omar"}, gave={"accessKey": {"accessKeyId": "AKIAOMAR0666", "userName": "omar"}}, **k)
    a.save(d)
    return {"start_key": "AKIAOMAR0666", "came_from_key": "AKIAOMAR0001", "chain": ["AKIAOMAR0666"], "attacker_ip": BAD, "began": iso(t), "changes": ["CreateAccessKey"], "refused": [], "undone": {"CreateAccessKey": False}, "automation": "automated", "signs": ["startup scripts read from many servers"]}


def framework(d):
    a = Aws(3); a.office(); r, t = a.r, DAY + timedelta(days=2, hours=4); ua = "python-requests/2.32"
    a.call(t - timedelta(days=2), "admin-old", "AKIAROOTED01", "ListUsers")
    for i, w in enumerate(["dana", "omar", "priya", "admin-old"]): a.call(t + timedelta(seconds=i), w, "AKIAROOTED01" if w == "admin-old" else f"AKIA{w.upper()}0001", "GetCallerIdentity", "sts", BAD, ua)
    me = dict(who="admin-old", key="AKIAROOTED01", ip=BAD, ua=ua)
    for i in range(27): a.call(t + timedelta(seconds=20 + i * 23 // 27), name=["RunInstances", "CreateSnapshot", "AuthorizeSecurityGroupIngress", "CreateVolume"][i % 4], service="ec2", error="Client.DryRunOperation" if i % 3 else "Client.UnauthorizedOperation", ask={"dryRun": True}, **me)
    for i, acct in enumerate(["123456789012", "210987654321"]): a.call(t + timedelta(seconds=60 + i), name="AssumeRole", service="sts", error="AccessDenied", ask={"roleArn": f"arn:aws:iam::{acct}:role/OrganizationAccountAccessRole", "roleSessionName": "audit"}, **me)
    a.call(t + timedelta(seconds=70), name="CreateUser", ask={"userName": "ArtexProbe-10422"}, **me)
    a.call(t + timedelta(seconds=72), name="CreateAccessKey", ask={"userName": "ArtexProbe-10422"}, gave={"accessKey": {"accessKeyId": "AKIAPROBE0666", "userName": "ArtexProbe-10422"}}, **me)
    a.call(t + timedelta(seconds=75), "ArtexProbe-10422", "AKIAPROBE0666", "InvokeModel", "bedrock", BAD, ua, ask={"modelId": "some-model"}); a.save(d)
    hits = [(t - timedelta(minutes=9) + timedelta(seconds=i // 5), BAD, f"/{r.choice(['api', 'admin', 'v1', 'old'])}/{chr(97 + i % 26)}{chr(97 + i // 26 % 26)}x", 404 if i % 9 else 200, "Go-http-client/1.1") for i in range(260)]
    web(d, visitors(r) + hits + [(t - timedelta(minutes=10), BAD, "/", 200, "artex-enrich/1.0"), (t - timedelta(minutes=8), BAD, "/uploads/artex-probe-10421.txt", 200, "norma/0.4")])
    return {"start_key": "AKIAPROBE0666", "came_from_key": "AKIAROOTED01", "chain": ["AKIAPROBE0666"], "attacker_ip": BAD, "began": iso(t), "changes": ["CreateUser", "CreateAccessKey", "InvokeModel"], "refused": ["RunInstances", "AssumeRole"], "undone": {"CreateUser": False}, "automation": "named_tool", "tool": "ARTEX",
            "signs": ["mark of a named tool", "made-up account number", "several stolen keys tried from one place", "burst of permission tests", "web paths guessed at machine speed"]}


def harmless(d):
    a = Aws(4); a.office(); t = DAY + timedelta(days=2, hours=2); a.terraform(t, 1200, 15)
    for i in range(300): a.call(t + timedelta(hours=1, seconds=i // 4), None, "ASIAAUDIT01", a.r.choice(["ListUsers", "GetBucketPolicy", "DescribeTrails", "ListKeys", "GetAccountSummary"]), "iam", CI, "Prowler/5.4 Boto3/1.40", "security-audit", "prowler", error="AccessDenied" if i % 6 == 0 else None)
    for i in range(45): a.call(t + timedelta(hours=2, seconds=i), None, "ASIAINVENT01", "DescribeInstanceAttribute", "ec2", CI, "Boto3/1.38 inventory", "inventory", "nightly", ask={"instanceId": f"i-{i:04d}", "attribute": "userData"})
    a.save(d); web(d, visitors(a.r) + [(DAY + timedelta(days=2, hours=11), "203.0.113.200", "/", 200, "norma/0.4")])                   # one stray mark, nothing behind it
    return {"attacker_ip": None, "automation": "automated", "never": "named_tool", "changes": [], "lone_mark": "ARTEX"}


TENANT, SUB = "7c0f6a52-6d0f-4c58-9a31-0d7f3a1c2b44", "b1f2c3d4-1111-4222-8333-944455556666"
APP_KEY, TOKEN1, TOKEN2 = "5b1e7c1a-9f7d-4a83-8d5e-2f0f9a7c6e11", "tok-admin-Zm9v", "tok-app-YmFy"


def azure(d):
    r, out = random.Random(5), {}
    def put(folder, **k): out.setdefault(folder, []).append(k)
    ms = lambda t: t.strftime("%Y-%m-%dT%H:%M:%S.0000000Z")
    def sign_in(t, user, ip, code=0, token=None, kind="SignInLogs", **p):
        put(kind, time=ms(t), resourceId=f"/tenants/{TENANT}/providers/Microsoft.aadiam", operationName="Sign-in activity", category=kind, tenantId=TENANT, resultType=str(code), callerIpAddress=ip, correlationId=str(uuid.UUID(int=r.getrandbits(128))),
            properties={"id": str(uuid.UUID(int=r.getrandbits(128))), "createdDateTime": ms(t), "ipAddress": ip, "status": {"errorCode": code}, "uniqueTokenIdentifier": token or f"tok-{r.getrandbits(40):x}", **({"userPrincipalName": user} if kind == "SignInLogs" else {"servicePrincipalName": user}), **p})
    def act(t, user, token, op, target, ip, kind="Administrative", result="Success", oid="oid", **p):
        put("activity", time=ms(t), resourceId=f"/SUBSCRIPTIONS/{SUB.upper()}{target}", operationName=op, category=kind, resultType=result, callerIpAddress=ip, correlationId=str(uuid.UUID(int=r.getrandbits(128))),
            identity={"authorization": {"action": op}, "claims": {"uti": token, "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": user, "http://schemas.microsoft.com/identity/claims/objectidentifier": oid}}, properties=p)
    for i in range(400): u = r.choice(["ana", "ben", "helpdesk"]); sign_in(DAY + timedelta(days=i % 3, hours=8, seconds=r.randrange(32000)), f"{u}@corp.example", OFFICE, 50126 if r.random() < .03 else 0, appDisplayName="Office 365")
    for i in range(120): act(DAY + timedelta(days=i % 3, hours=9, seconds=r.randrange(28000)), "ben@corp.example", f"tok-ben-{i // 40}", r.choice(["Microsoft.Compute/virtualMachines/write", "Microsoft.Network/networkInterfaces/write"]), f"/resourceGroups/app/x{i % 5}", OFFICE)
    t = DAY + timedelta(days=2, hours=21)
    for i in range(14): sign_in(t + timedelta(seconds=40 * i), "helpdesk@corp.example", BAD, 50126)
    sign_in(t + timedelta(minutes=11), "helpdesk@corp.example", BAD, 0, TOKEN1, appDisplayName="Azure Portal")
    put("AuditLogs", time=ms(t + timedelta(minutes=14)), resourceId=f"/tenants/{TENANT}/providers/Microsoft.aadiam", operationName="Add service principal credentials", category="AuditLogs", tenantId=TENANT, properties={"id": "Directory_1", "activityDisplayName": "Add service principal credentials", "result": "success", "loggedByService": "Core Directory",
        "initiatedBy": {"user": {"userPrincipalName": "helpdesk@corp.example", "id": "oid-helpdesk", "ipAddress": BAD}}, "targetResources": [{"displayName": "backup-app", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "KeyDescription", "oldValue": "[]", "newValue": f"[\"[KeyIdentifier={APP_KEY},KeyType=Password,KeyUsage=Verify,DisplayName=x]\"]"}]}]})
    for i, app in enumerate(["crm-sync", "hr-export", "billing", "wiki"]): sign_in(t + timedelta(minutes=16, seconds=5 * i), app, BAD, 7000215, kind="ServicePrincipalSignInLogs", servicePrincipalId=app)
    sign_in(t + timedelta(minutes=17), "backup-app", BAD, 0, TOKEN2, "ServicePrincipalSignInLogs", servicePrincipalId="sp-backup", servicePrincipalCredentialKeyId=APP_KEY)
    act(t + timedelta(minutes=18), None, TOKEN2, "Microsoft.Authorization/roleAssignments/write", "/providers/Microsoft.Authorization/roleAssignments/r1", BAD, oid="sp-backup"); act(t + timedelta(minutes=19), None, TOKEN2, "Microsoft.Storage/storageAccounts/listKeys/action", "/resourceGroups/app/providers/Microsoft.Storage/storageAccounts/corpfiles", BAD, oid="sp-backup")
    act(t + timedelta(minutes=20), None, TOKEN2, "Microsoft.Insights/diagnosticSettings/delete", "/providers/microsoft.insights/diagnosticSettings/toSIEM", BAD, oid="sp-backup")
    for folder, rows in out.items():
        p = d / f"logs/azure/insights-logs-{folder.lower()}/PT1H.json"; p.parent.mkdir(parents=True, exist_ok=True); p.write_text("".join(json.dumps(x) + "\r\n" for x in sorted(rows, key=lambda x: x["time"])))
    return {"start_key": TOKEN2, "came_from_key": APP_KEY, "chain": [TOKEN2], "from_top": TOKEN1, "attacker_ip": BAD, "began": iso(t), "changes": ["Add service principal credentials", "Microsoft.Authorization/roleAssignments/write", "Microsoft.Storage/storageAccounts/listKeys/action", "Microsoft.Insights/diagnosticSettings/delete"],
            "refused": ["Sign-in activity"], "undone": {}, "automation": "automated", "signs": ["wrong secrets tried for several apps"], "missing": ["NonInteractiveUserSignInLogs", "Microsoft Graph", "storage read", "Key Vault"]}


def gcp(d):
    r, rows, P = random.Random(6), [], "shop-prod"
    sa = lambda n: f"{n}@{P}.iam.gserviceaccount.com"
    def log(t, user, method, service, target, ip=OFFICE, kind="activity", key=None, behind=None, code=None, perm="ADMIN_WRITE", labels=None, response=None, ua="google-cloud-sdk gcloud/550.0.0"):
        rows.append({"insertId": f"{r.getrandbits(48):x}", "logName": f"projects/{P}/logs/cloudaudit.googleapis.com%2F{kind}", "timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.123456789Z"), "receiveTimestamp": iso(t), "severity": "NOTICE", "resource": {"type": "project", "labels": {"project_id": P, **(labels or {})}},
            "protoPayload": {"@type": "type.googleapis.com/google.cloud.audit.AuditLog", "authenticationInfo": {"principalEmail": user, **({"serviceAccountKeyName": f"//iam.googleapis.com/projects/{P}/serviceAccounts/{user}/keys/{key}"} if key else {}), **({"serviceAccountDelegationInfo": [{"firstPartyPrincipal": {"principalEmail": behind}}]} if behind else {})},
            "authorizationInfo": [{"permission": "x", "permissionType": perm, "granted": code is None}], "methodName": method, "serviceName": service, "resourceName": target, "requestMetadata": {"callerIp": ip, "callerSuppliedUserAgent": ua}, "status": {"code": code, "message": "x"} if code else {}, **({"response": response} if response else {})}})
    for i in range(300): log(DAY + timedelta(days=i % 3, hours=8, seconds=r.randrange(32000)), r.choice(["ana@corp.example", sa("ci")]), r.choice(["v1.compute.instances.setLabels", "storage.buckets.get", "google.container.v1.ClusterManager.GetCluster"]), "compute.googleapis.com", f"projects/{P}/x{i % 7}", key="k-ci" if i % 2 else None)
    t = DAY + timedelta(days=2, hours=23); w = dict(ip=BAD, ua="python-requests/2.32")
    log(t, sa("web"), "storage.objects.list", "storage.googleapis.com", "projects/_/buckets/backups", kind="data_access", key="k-web", code=7, perm="DATA_READ", **w)
    log(t + timedelta(minutes=2), sa("web"), "GenerateAccessToken", "iamcredentials.googleapis.com", "projects/-/serviceAccounts/1099", kind="data_access", key="k-web", perm="ADMIN_READ", labels={"email_id": sa("admin")}, **w)
    log(t + timedelta(minutes=3), sa("admin"), "SetIamPolicy", "cloudresourcemanager.googleapis.com", f"projects/{P}", behind=sa("web"), **w)
    log(t + timedelta(minutes=5), sa("admin"), "google.iam.admin.v1.CreateServiceAccountKey", "iam.googleapis.com", "projects/-/serviceAccounts/1099", behind=sa("web"), response={"name": f"projects/{P}/serviceAccounts/{sa('admin')}/keys/k-evil"}, **w)
    log(t + timedelta(minutes=6), sa("admin"), "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion", "secretmanager.googleapis.com", f"projects/{P}/secrets/db", kind="data_access", key="k-evil", perm="DATA_READ", **w)
    log(t + timedelta(minutes=8), sa("admin"), "google.logging.v2.ConfigServiceV2.DeleteSink", "logging.googleapis.com", f"projects/{P}/sinks/siem", key="k-evil", **w)
    rows.sort(key=lambda x: x["timestamp"]); half = len(rows) // 2
    for name, text in (("cloudaudit.googleapis.com/activity/2026/12/09/a.json", "".join(json.dumps(x) + "\n" for x in rows[:half + 5])), ("gcloud-read.json", json.dumps(rows[half:], indent=2))):          # five entries are in both exports
        p = d / "logs/gcp" / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text)
    return {"start_key": "k-evil", "came_from_key": None, "came_from_user": sa("admin"), "chain": ["k-evil"], "from_top": "k-web", "attacker_ip": BAD, "began": iso(t), "repeats": 5, "records": len(rows),
            "changes": ["GenerateAccessToken", "SetIamPolicy", "google.iam.admin.v1.CreateServiceAccountKey", "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion", "google.logging.v2.ConfigServiceV2.DeleteSink"], "refused": ["storage.objects.list"], "undone": {}, "automation": "cant_tell"}


CASES = {f.__name__: f for f in (manual, script, framework, harmless, azure, gcp)}


def make(root):
    out = {}
    for name, f in CASES.items():
        d = Path(root) / name; d.mkdir(parents=True, exist_ok=True); out[name] = f(d); (d / "answers.json").write_text(json.dumps(out[name], indent=2))
    return out


if __name__ == "__main__":
    if len(sys.argv) != 2: sys.exit(__doc__)
    for k, v in make(sys.argv[1]).items(): print(f"{k}: {sum(1 for p in (Path(sys.argv[1]) / k / 'logs').rglob('*') if p.is_file())} files")
