"""Cloud logs that came out of another tool: Splunk, Elastic, CloudWatch, Athena, Log Analytics, Purview, the cloud consoles, BigQuery, gcloud.

Two kinds of export. Some only wrap the original record: unwrap() takes it out, unchanged. Others rewrote it: to_aws(), to_azure()
and to_google() put their columns back under the names the cloud itself uses. Those records say less than the original, and the loader says so."""
from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Iterator

import yaml

from formats import BadFormat, Depth, one_json

# names found at the top of a wrapper or a rewritten record, and never in a digest
MARKS = ("detail", "result", "_source", "_raw", "fields", "event", "event.original", "message", "@message", "TimeGenerated", "AuditData", "class_uid", "eventname", "Event name")
STAMPED = re.compile(rb"^\d{4}-\d\d-\d\dT[\d:.]+Z?\s+\{")                                # CloudWatch's export to S3: a time, then the record
NOT_THESE = ((b"PAR1", "a Parquet file. Security Lake and Athena write these; export it as JSON or CSV"), (b"PK\x03\x04", "a zip or Excel file. Unpack it, or save it as CSV"),
             (b"\xff\xfe", "a UTF-16 text file. Save it as UTF-8 CSV or JSON"), (b"ElfFile", "a Windows event log, not a cloud log"), (b"SQLite", "a SQLite database"), (b"Obj\x01", "an Avro file. Export it as JSON"))
COLUMNS = {"_raw", "auditdata", "@message", "message", "event.original", "timegenerated", "eventname", "requestid", "activity", "activitydisplayname", "logname"}
WIDEST = 5_000_000                                                                      # one CSV cell or one YAML document


def short(name: str) -> str:
    """'TimeGenerated [UTC]', 'Event name' and 'event_name' all come down to one spelling."""
    return re.sub(r"\s*[\[(]utc[\])]$|[\s_\-]", "", str(name).strip().lower())


def sniff(start: bytes) -> str:
    """What a file that doesn't start like JSON is: csv, yaml or stamped. BadFormat names anything else."""
    for magic, name in NOT_THESE:
        if start.startswith(magic):
            raise BadFormat(f"This is {name}")
    if STAMPED.match(start):
        return "stamped"
    text = start.decode("utf-8", "replace")
    line = next((x for x in text.splitlines() if x.strip() and not x.startswith("#TYPE")), "")
    names = {short(x) for d in ",;\t" for x in next(csv.reader([line], delimiter=d), [])}
    if len(names) > 1 and names & {short(c) for c in COLUMNS} or names == {"_raw"}:
        return "csv"
    if line.startswith("---") or re.match(r"(insertId|logName|protoPayload|- insertId|- logName|caller|- caller|authorization|- authorization|- [A-Za-z]+:)", line):
        return "yaml"
    raise BadFormat("Not JSON, not YAML, and not a CSV with columns a cloud log export has. It starts: " + repr(line[:60]))


# ── reading rows ─────────────────────────────────────────────────────────────

def rows_csv(f) -> Iterator[tuple[int, dict]]:
    csv.field_size_limit(WIDEST)
    text = io.TextIOWrapper(io.BufferedReader(f, 1 << 20), "utf-8-sig", errors="replace", newline="")
    head = text.readline()
    if head.startswith("#TYPE"):                                                        # older PowerShell puts this first
        head = text.readline()
    mark = max(",;\t", key=head.count)
    names = next(csv.reader([head], delimiter=mark), [])
    try:
        for n, row in enumerate(csv.reader(text, delimiter=mark), 2):
            if row:
                yield n, dict(zip(names, row)) if len(row) == len(names) else None
    except csv.Error as e:
        raise BadFormat(f"The CSV is broken: {e}")


class NoTimes(yaml.CSafeLoader):
    """Keeps times as the text in the file. Refuses anchors, which can make a small file unpack to gigabytes."""
    yaml_implicit_resolvers = {k: [x for x in v if x[0] != "tag:yaml.org,2002:timestamp"] for k, v in yaml.CSafeLoader.yaml_implicit_resolvers.items()}


def one_yaml(text: str):
    depth = 0
    for e in yaml.parse(text, yaml.CSafeLoader):
        if isinstance(e, yaml.AliasEvent) or getattr(e, "anchor", None):
            raise BadFormat("The YAML uses anchors, which no cloud export does. It wasn't read")
        depth += isinstance(e, yaml.CollectionStartEvent) - isinstance(e, yaml.CollectionEndEvent)
        if depth > 60:
            raise BadFormat("The YAML is nested too deeply. It wasn't read")
    return yaml.load(text, NoTimes)


def rows_yaml(f) -> Iterator[tuple[int, object]]:
    """gcloud writes one document for each entry; az writes one list. Each document or list item is read on its own, so memory stays small."""
    held, began, listed, size = [], 1, None, 0

    def read():
        try:
            d = one_yaml("".join(held))
        except (yaml.YAMLError, RecursionError, ValueError):
            return [None]
        return d if isinstance(d, list) else [d] if d is not None else []
    for n, line in enumerate(io.TextIOWrapper(io.BufferedReader(f, 1 << 20), "utf-8-sig", errors="replace"), 1):
        if listed is None and line.strip() and not line.startswith("---"):
            listed = line.startswith("- ")
        if held and (line.startswith("---") or listed and line.startswith("- ")):
            for x in read():
                yield began, x
            held, began, size = [], n, 0
        if not line.startswith("---"):
            held.append(line)
            size += len(line)
            if size > WIDEST:
                raise BadFormat("One YAML entry is over 5 MB. No cloud log entry is")
    for x in read() if held else []:
        yield began, x


def rows_stamped(f) -> Iterator[tuple[int, dict | None]]:
    for n, line in enumerate(io.BufferedReader(f, 1 << 20), 1):
        if line.strip():
            try:
                yield n, one_json(line.split(b" ", 1)[1])
            except (ValueError, IndexError):
                yield n, None


ROWS = {"csv": rows_csv, "yaml": rows_yaml, "stamped": rows_stamped}


# ── taking the original record out of a wrapper ──────────────────────────────

def parsed(text):
    try:
        x = one_json(text) if isinstance(text, str) and text.lstrip()[:1] == "{" else None
        return x if isinstance(x, dict) else None
    except ValueError:
        return None


def one(x):
    return x[0] if isinstance(x, list) and len(x) == 1 else x


def unwrap(r) -> tuple[str, dict] | None:
    """(which export, the record inside), or None if this isn't a wrapper."""
    if isinstance(r, list) and all(isinstance(x, dict) and "field" in x for x in r):       # CloudWatch Logs Insights through the API
        r = {x["field"]: x.get("value") for x in r}
    if not isinstance(r, dict):
        return None
    if isinstance(r.get("detail"), dict) and "detail-type" in r:
        return "EventBridge", r["detail"]
    if isinstance(r.get("result"), dict) and "_raw" in r["result"]:
        r = r["result"]
    if x := parsed(r.get("_raw")):
        return "Splunk", x
    doc = r["_source"] if isinstance(r.get("_source"), dict) else r["fields"] if isinstance(r.get("fields"), dict) and "_index" in r else r
    ev = doc.get("event") if isinstance(doc.get("event"), dict) else {}
    for text in (one(ev.get("original")), one(doc.get("event.original"))):
        if x := parsed(text):
            return "Elastic", x
    if "_source" in r and doc is not r and not ev and "event.original" not in doc:
        return ("Elastic", x) if (x := parsed(one(doc.get("message")))) else ("Elastic", doc)
    for k in ("@message", "message"):
        if x := parsed(one(r.get(k))):
            return "CloudWatch Logs" if k == "@message" or "ingestionTime" in r or "logStreamName" in r else "a log shipper", x
    return None


def why_not(r) -> str | None:
    """For a record nobody could use: what would have made it usable."""
    doc = r.get("_source") if isinstance(r, dict) and isinstance(r.get("_source"), dict) else r
    if isinstance(doc, dict) and (isinstance(doc.get("event"), dict) or any(str(k).startswith("event.") for k in doc)) and ("@timestamp" in doc or "ecs" in doc):
        return "An Elastic export without the original records. Export the field event.original too, or get the logs from the cloud itself"
    if isinstance(r, dict) and isinstance(r.get("result"), dict) or isinstance(r, dict) and "_time" in r:
        return "A Splunk export without _raw. Add _raw to the search's output"
    return None


# ── putting rewritten columns back ───────────────────────────────────────────

NOTHING = (None, "", "null", "-", "None", "NULL")


def cells(r: dict) -> dict:
    return {short(k): v for k, v in r.items() if v not in NOTHING}


def as_json(v):
    """Columns often hold JSON as text."""
    if isinstance(v, str) and v.lstrip()[:1] in ("{", "["):
        try:
            return one_json(v)
        except ValueError:
            pass
    return v


STRUCT = {k.lower(): k for k in ("type", "principalId", "arn", "accountId", "invokedBy", "accessKeyId", "userName", "sessionContext", "sessionIssuer", "attributes", "mfaAuthenticated", "creationDate", "webIdFederationData", "sourceIdentity")}


def struct(text: str) -> dict:
    """Athena prints a struct as {type=IAMUser, arn=arn:aws:..., sessioncontext={attributes={...}}}. Names of people and roles can't hold ', ', so that splits it safely."""
    Depth().feed(text.encode("utf-8", "surrogatepass"))
    stack: list[dict] = [{}]
    for bit in re.split(r", (?=[a-z_]+=)", text.strip().removeprefix("{")):
        while (m := re.match(r"([a-z_]+)=\{", bit)) and len(stack) < 20:
            stack[-1][STRUCT.get(m[1], m[1])] = new = {}
            stack.append(new)
            bit = bit[m.end():]
        ends = len(bit) - len(bit.rstrip("}"))
        k, eq, v = bit.rstrip("}").partition("=")
        if eq and v not in NOTHING:
            stack[-1][STRUCT.get(k, k)] = v
        del stack[max(1, len(stack) - ends):]
    return stack[0]


def to_aws(r: dict) -> tuple[str, dict] | None:
    c = cells(r)
    if "classuid" in c and isinstance(r.get("api"), dict):
        return ocsf(r)
    if not {"eventname", "eventtime"} <= set(c) or "eventTime" in r:
        return None
    who = c.get("useridentity")
    athena = who is not None or "eventversion" in c
    who = who if isinstance(who, dict) else parsed(who) or (struct(who) if isinstance(who, str) and who.startswith("{") else None)
    if who is None:
        who = {k: v for k, v in (("userName", c.get("username")), ("accessKeyId", c.get("awsaccesskey", c.get("accesskeyid")))) if v}
    ask = as_json(c.get("requestparameters"))
    if not isinstance(ask, dict) and c.get("resourcename"):
        ask = {"name": c["resourcename"]}
    ro, answer = c.get("readonly"), as_json(c.get("responseelements"))
    out = {"eventTime": c["eventtime"], "eventName": c["eventname"], "eventSource": c.get("eventsource"), "awsRegion": c.get("awsregion", c.get("region")), "sourceIPAddress": c.get("sourceipaddress"), "userAgent": c.get("useragent"),
           "errorCode": c.get("errorcode"), "errorMessage": c.get("errormessage"), "requestID": c.get("requestid"), "eventID": c.get("eventid"), "eventType": c.get("eventtype"), "recipientAccountId": c.get("recipientaccountid"), "userIdentity": who,
           "requestParameters": ask if isinstance(ask, dict) else None, "responseElements": answer if isinstance(answer, dict) else None, "readOnly": str(ro).lower() == "true" if ro is not None else None, "eventCategory": c.get("eventcategory")}
    return "an Athena result" if athena else "the CloudTrail console's CSV", {k: v for k, v in out.items() if v is not None}


def ocsf(r: dict) -> tuple[str, dict] | None:
    """Security Lake's own layout, for people who exported it as JSON."""
    g = lambda *p: next((d for d in [_walk(r, p)] if d not in NOTHING), None)
    t = g("time")
    if g("raw_data") and (x := parsed(g("raw_data"))):
        return "Security Lake", x
    stamp = datetime.fromtimestamp(t / 1000, timezone.utc).isoformat() if isinstance(t, (int, float)) else g("time_dt")
    out = {"eventTime": stamp, "eventName": g("api", "operation"), "eventSource": g("api", "service", "name"), "awsRegion": g("cloud", "region"), "sourceIPAddress": g("src_endpoint", "ip") or g("src_endpoint", "domain"), "userAgent": g("http_request", "user_agent"),
           "errorCode": g("api", "response", "error"), "requestID": g("api", "request", "uid"), "eventID": g("metadata", "event_code") and g("metadata", "uid") or g("metadata", "uid"), "recipientAccountId": g("cloud", "account", "uid") or g("cloud", "account_uid"),
           "userIdentity": {k: v for k, v in (("type", g("actor", "user", "type")), ("arn", g("actor", "user", "uid_alt")), ("principalId", g("actor", "user", "uid")), ("userName", g("actor", "user", "name")), ("accountId", g("actor", "user", "account", "uid")), ("accessKeyId", g("actor", "user", "credential_uid"))) if v},
           "requestParameters": as_json(g("api", "request", "data")), "responseElements": as_json(g("api", "response", "data")), "readOnly": {"Read": True}.get(g("activity_name"), False) if g("activity_name") else None}
    return ("Security Lake", {k: v for k, v in out.items() if v is not None}) if out["eventName"] and stamp else None


def _walk(d, path):
    for k in path:
        d = d.get(k) if isinstance(d, dict) else None
    return d


TABLES = {"signinlogs": "SignInLogs", "aadnoninteractiveusersigninlogs": "NonInteractiveUserSignInLogs", "aadserviceprincipalsigninlogs": "ServicePrincipalSignInLogs", "aadmanagedidentitysigninlogs": "ManagedIdentitySignInLogs", "auditlogs": "AuditLogs", "microsoftgraphactivitylogs": "MicrosoftGraphActivityLogs"}
OWN = {"IPAddress": "ipAddress", "IP address": "ipAddress", "User": "displayName", "Username": "userPrincipalName", "User ID": "userId", "Request ID": "id", "User agent": "userAgent", "Application": "appDisplayName", "Application ID": "appId", "Resource": "resourceDisplayName", "Session ID": "sessionId",
       "Service principal ID": "servicePrincipalId", "Service principal name": "servicePrincipalName", "Unique token identifier": "uniqueTokenIdentifier", "Correlation ID": "correlationId", "CorrelationId": "correlationId"}


def lower_first(name: str) -> str:
    return OWN.get(name) or re.sub(r"\s*\[UTC\]$", "", name)[:1].lower() + re.sub(r"\s*\[UTC\]$", "", name)[1:]


def to_azure(r: dict) -> tuple[str, dict] | None:
    c = cells(r)
    inside = {lower_first(k): as_json(v) for k, v in r.items() if v not in NOTHING}
    if isinstance(a := as_json(c.get("auditdata")), dict):
        return purview(a)
    if "timegenerated" in c:
        return "Log Analytics", log_analytics(c, inside)
    if "date" in c and ("requestid" in c or "activity" in c):
        return "the Entra portal's CSV", portal(c, inside)
    return None


def log_analytics(c: dict, inside: dict) -> dict:
    table = str(c.get("type", "")).lower()
    kind = TABLES.get(table) or c.get("categoryvalue") or (c.get("category") if table not in ("azureactivity", "") else None) or ("Administrative" if table == "azureactivity" or "operationnamevalue" in c else "AuditLogs" if "initiatedby" in c
           else "ServicePrincipalSignInLogs" if "serviceprincipalid" in c and "userprincipalname" not in c and "resulttype" in c else "SignInLogs" if "userprincipalname" in c and "resulttype" in c else c.get("category") or c.get("type", "unknown"))
    inside["workspaceId"] = inside.pop("tenantId", None)                                 # in Log Analytics, TenantId is the workspace and not the tenant
    claims, asked = as_json(c.get("claims")), as_json(c.get("authorization"))
    out = {"time": c["timegenerated"], "category": kind, "operationName": first(c.get("operationnamevalue"), c.get("operationname"), c.get("activitydisplayname")), "resourceId": first(c.get("resourceid"), f"/subscriptions/{c['subscriptionid']}" if "subscriptionid" in c else None),
           "tenantId": first(c.get("aadtenantid"), c.get("tenantguid")), "resultType": first(c.get("resulttype"), c.get("activitystatusvalue"), c.get("result"), c.get("activitystatus")), "resultSignature": c.get("resultsignature"), "callerIpAddress": first(c.get("calleripaddress"), c.get("ipaddress")),
           "correlationId": c.get("correlationid"), "caller": c.get("caller"), "eventDataId": c.get("eventdataid"), "properties": {k: v for k, v in inside.items() if v is not None}}
    if isinstance(claims, dict) or isinstance(asked, dict):
        out["identity"] = {"claims": claims if isinstance(claims, dict) else {}, "authorization": asked if isinstance(asked, dict) else {}}
    if isinstance(out["properties"].get("status"), str):
        out["properties"].pop("status")
    return {k: v for k, v in out.items() if v not in NOTHING}


def portal(c: dict, inside: dict) -> dict:
    tenant = first(c.get("resourcetenantid"), c.get("hometenantid"), c.get("tenantid"))
    if "activity" in c or "activitydisplayname" in c:                                    # the audit log
        who = {k: v for k, v in (("userPrincipalName", c.get("actoruserprincipalname")), ("displayName", c.get("actordisplayname")), ("id", c.get("actorobjectid")), ("ipAddress", c.get("ipaddress"))) if v}
        aim = {k: v for k, v in (("userPrincipalName", c.get("target1userprincipalname")), ("displayName", c.get("target1displayname")), ("id", c.get("target1objectid")), ("type", c.get("target1type"))) if v}
        changed = [{"displayName": c[f"target1modifiedproperty{i}name"], "oldValue": c.get(f"target1modifiedproperty{i}oldvalue"), "newValue": c.get(f"target1modifiedproperty{i}newvalue")} for i in range(1, 20) if f"target1modifiedproperty{i}name" in c]
        inside = {**inside, "initiatedBy": {"app" if str(c.get("actortype", "")).lower().startswith(("app", "service")) else "user": who}, "targetResources": [{**aim, "modifiedProperties": changed}], "loggedByService": c.get("service"), "resultReason": c.get("resultreason"), "result": c.get("result")}
        kind, action, result = "AuditLogs", first(c.get("activity"), c.get("activitydisplayname")), c.get("result")
    else:
        kind, action = "ServicePrincipalSignInLogs" if "serviceprincipalid" in c or "serviceprincipalname" in c else "SignInLogs", "Sign-in activity"
        result = first(c.get("signinerrorcode"), "0" if str(c.get("status", "")).lower() == "success" else c.get("status"))
        inside.pop("status", None)
    return {k: v for k, v in {"time": c["date"], "category": kind, "operationName": action, "tenantId": tenant, "resultType": result, "callerIpAddress": c.get("ipaddress"), "correlationId": c.get("correlationid"), "properties": inside}.items() if v not in NOTHING}


def purview(a: dict) -> tuple[str, dict]:
    ok = str(a.get("ResultStatus", "")).lower() not in ("failed", "false", "failure", "partiallysucceeded")
    inside = {**{lower_first(k): v for k, v in a.items()}, "userPrincipalName": a.get("UserId"), "ipAddress": first(a.get("ClientIP"), a.get("ActorIpAddress"), a.get("ClientIPAddress"))}
    return "Purview", {k: v for k, v in {"time": a.get("CreationTime"), "category": f"Unified audit: {a.get('Workload', 'unknown')}", "operationName": a.get("Operation"), "tenantId": a.get("OrganizationId"), "resultType": None if ok else "Failed", "callerIpAddress": inside["ipAddress"],
                                         "resourceId": first(a.get("ObjectId"), a.get("MailboxOwnerUPN")), "properties": inside}.items() if v not in NOTHING}


def first(*options):
    return next((x for x in options if x not in NOTHING), None)


def to_google(r: dict) -> tuple[str, dict] | None:
    """A log sink into BigQuery renames protoPayload, and keeps request and response as text."""
    p = r.get("protopayload_auditlog", r.get("protopayloadAuditlog"))
    if not isinstance(p := as_json(p), dict):
        return None
    p = {**p, **{k: x for k, j in (("request", "requestJson"), ("response", "responseJson"), ("metadata", "metadataJson")) if (x := parsed(p.get(j)))}}
    resource = as_json(r.get("resource"))
    return "BigQuery", {**{k: v for k, v in r.items() if not k.lower().startswith("protopayload")}, "resource": resource if isinstance(resource, dict) else {}, "protoPayload": p}
