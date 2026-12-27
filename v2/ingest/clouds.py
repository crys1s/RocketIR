"""Azure, Entra and Google Cloud logs, read into the same fields as CloudTrail. Files only: nothing here talks to a cloud.

Azure: files a diagnostic setting writes to storage (PT1H.json), `az monitor activity-log list`, and sign-in or audit logs
downloaded from Entra or Microsoft Graph. Google Cloud: log bucket exports and `gcloud logging read --format=json`."""
from __future__ import annotations

import re
from datetime import datetime, timezone

import cloudtrail
import exports
from cloudtrail import base, of, when
from formats import nested
from ingest import flat, to_ip

OID, UPN = "http://schemas.microsoft.com/identity/claims/objectidentifier", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"
GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
SIGN_INS = {"SignInLogs": "people signing in", "NonInteractiveUserSignInLogs": "apps signing in for people", "ServicePrincipalSignInLogs": "apps signing in as themselves", "ManagedIdentitySignInLogs": "Azure resources signing in"}
# google.rpc.Code, the numbers Google Cloud puts in status.code
CODES = {1: "CANCELLED", 2: "UNKNOWN", 3: "INVALID_ARGUMENT", 4: "DEADLINE_EXCEEDED", 5: "NOT_FOUND", 6: "ALREADY_EXISTS", 7: "PERMISSION_DENIED", 8: "RESOURCE_EXHAUSTED", 9: "FAILED_PRECONDITION",
         10: "ABORTED", 11: "OUT_OF_RANGE", 12: "UNIMPLEMENTED", 13: "INTERNAL", 14: "UNAVAILABLE", 15: "DATA_LOSS", 16: "UNAUTHENTICATED"}


def moment(text) -> datetime | None:
    """ISO, or the US style that some Entra exports use. Both are UTC unless they say otherwise."""
    if t := when(text):
        return t
    for f in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y, %I:%M:%S.%f %p", "%m/%d/%Y, %I:%M:%S %p", "%Y-%m-%d %H:%M:%S %Z", "%Y-%m-%d %H:%M:%S.%f %Z"):
        try:
            return datetime.strptime(str(text), f).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def first(*options):
    return next((x for x in options if x not in (None, "")), None)


def address(text):
    """203.0.113.9, 203.0.113.9:51234 (storage logs) and [2001:db8::1]:443 all give the address."""
    s = str(text or "")
    return to_ip(s) or to_ip(re.sub(r"^\[?([^\]]*)\]?:\d+$", r"\1", s))


def in_list(d, *path):
    """Like of(), but steps into the first item of any list on the way."""
    for k in path:
        d = d.get(k) if isinstance(d, dict) else None
        d = d[0] if isinstance(d, list) and d else d
    return d if isinstance(d, (str, int, bool)) else None


class Azure(cloudtrail.Reading):
    cloud, name, log_type = "azure", "Azure or Entra", "azure and entra logs"
    marks = ("category", "operationName", "eventTimestamp", "createdDateTime", "activityDateTime", "tenantId")

    rewritten = staticmethod(exports.to_azure)

    def usable(self, r):
        if not isinstance(r, dict) or not self.time(r):
            return None
        return r if any(k in r for k in ("operationName", "category", "userPrincipalName", "appId", "activityDisplayName", "initiatedBy")) and "eventSource" not in r and "protoPayload" not in r else None

    @staticmethod
    def time(r):
        return next((t for k in ("time", "eventTimestamp", "createdDateTime", "activityDateTime") if (t := moment(r.get(k)))), None)

    def event_id(self, r):
        return None                                   # nothing here is a true event ID: a start and its result share one, and Entra updates a sign-in's risk later

    @staticmethod
    def account(r):
        """A subscription for resources, a tenant for sign-ins and directory changes."""
        text = str(first(of(r, "resourceId"), of(r, "subscriptionId") and f"/subscriptions/{of(r, 'subscriptionId')}", ""))
        if m := re.match(r"/subscriptions/([^/]+)", text, re.I):
            return m[1].lower() if GUID.fullmatch(m[1]) else "unknown"
        m = re.match(r"/tenants/([^/]+)", text, re.I)
        t = str(first(of(r, "tenantId"), m and m[1], of(r, "resourceTenantId"), of(r, "homeTenantId"), of(r, "properties", "tenantId"), of(r, "properties", "resourceTenantId"), ""))
        return f"tenant-{t.lower()}" if GUID.fullmatch(t) else "unknown"

    def document(self, r, text, path_label, n):
        p = r.get("properties") if isinstance(r.get("properties"), dict) else r                        # Graph downloads have no wrapper
        claims = of_dict(r, "identity", "claims") or of_dict(r, "claims")
        who = of_dict(p, "initiatedBy", "user") or of_dict(p, "initiatedBy", "app")
        kind = str(first(of(r, "category"), of(r, "category", "value"), "AuditLogs" if "initiatedBy" in r else "SignInLogs" if "userPrincipalName" in r else "ServicePrincipalSignInLogs" if "servicePrincipalId" in r else None, "unknown"))
        if kind == r.get("category") and "initiatedBy" in r:
            kind = "AuditLogs"                                                                          # here category means the area changed, such as RoleManagement
        action = first(of(r, "operationName"), of(r, "operationName", "value"), of(r, "activityDisplayName"), "Sign-in activity" if "SignIn" in kind else None)
        signing_in = "SignIn" in kind
        if verb := first(of(p, "requestMethod"), of(p, "httpMethod")) if "GraphActivity" in kind else None:
            action = f"Graph {verb}"                                                                   # otherwise every record would say the same
        status = first(of(p, "status", "errorCode"), of(r, "resultType")) if signing_in else first(of(p, "httpStatusCode"), of(p, "responseStatusCode"), of(p, "statusCode"), of(r, "statusCode"), of(r, "resultSignature"))
        failed = first(of(r, "resultType"), of(r, "status", "value"), of(p, "result"), "") if not signing_in else ""
        code = None
        if signing_in:
            code = None if str(status) in ("0", "None") else status
        elif str(failed).lower().startswith("fail") or (str(status).isdigit() and int(status) >= 400):
            code = first(of(p, "statusMessage", "error", "code"), of(p, "resultReason"), status if str(status) not in ("None", "0") else None, of(r, "resultDescription"), "Failed")
        resource = first(in_list(p, "targetResources", "userPrincipalName"), in_list(p, "targetResources", "displayName"), in_list(p, "targetResources", "id"), of(p, "resourceDisplayName") if signing_in else None, of(p, "requestUri"), of(r, "uri"), of(r, "resourceId"))
        op = str(action or "").lower()
        read = "true" if op.endswith("/read") or kind in ("StorageRead",) or "GraphActivity" in kind and verb in (None, "GET") or re.search(r"(get|list)(versions|deleted)?$", op) and kind == "AuditEvent" \
            else None if signing_in else "false"
        ip = first(of(r, "callerIpAddress"), of(p, "ipAddress"), of(p, "callerIpAddress"), of(who, "ipAddress"), of(r, "httpRequest", "clientIpAddress"), of(claims, "ipaddr"))
        uti = first(of(claims, "uti"), of(p, "signInActivityId"))
        return {**base(self.time(r), text, path_label, n, self.log_type, f"azure:{kind}"[:80].lower()),
                "user": first(of(p, "userPrincipalName"), of(who, "userPrincipalName"), of(claims, UPN), of(r, "caller"), of(who, "displayName"), of(p, "servicePrincipalName"), of(r, "identity"), of(who, "servicePrincipalName"), of(claims, "appid"), of(p, "appDisplayName"), of(p, "appId")),
                "action": action, "provider": first(of(r, "resourceProviderName", "value"), of(p, "loggedByService"), kind), "src_ip": address(ip), "user_agent": first(of(p, "userAgent"), of(p, "userAgentHeader"), of(p, "clientInfo")),
                "cloud_account": self.account(r), "cloud_region": of(r, "location") if not signing_in else None,
                "cloud_identity": first(of(claims, OID), of(p, "userId"), of(who, "id"), of(who, "servicePrincipalId"), of(p, "servicePrincipalId")),
                "cloud_key": first(uti, of(p, "servicePrincipalCredentialKeyId")), "cloud_new_key": of(p, "uniqueTokenIdentifier") if signing_in else added_secret(p),       # the same ID turns up in what that token or secret did next
                "cloud_session": first(of(p, "sessionId"), of(claims, "sid")), "cloud_via": None if address(ip) else ip, "cloud_target": resource, "cloud_role": of(r, "identity", "authorization", "evidence", "role"),
                "cloud_event_id": first(of(p, "id"), of(r, "eventDataId")), "cloud_request_id": first(of(r, "correlationId"), of(p, "correlationId")), "cloud_event_type": kind, "error_code": code, "read_only": read, "log": flat(nested(r))}

    def group(self, d):
        return d["cloud_event_type"]

    def coverage(self, acct, a, regions):
        have, warn = set(regions), []
        limits = [f"Kinds of log with records: {', '.join(regions)}. Any other kind is either empty or was never exported; these files can't tell which."]
        if acct.startswith("tenant-"):
            if missing := [f"{k} ({v})" for k, v in SIGN_INS.items() if k not in have]:
                warn.append(f"No records of these sign-in kinds: {', '.join(missing)}. Entra keeps the four kinds apart, so a stolen app secret or token may show only in one that is missing.")
            if "AuditLogs" not in have:
                warn.append("No Entra audit logs, so new credentials, roles and app permissions would not show.")
            if "MicrosoftGraphActivityLogs" not in have:
                warn.append("No Microsoft Graph activity logs, so reading of mail, files and directory data through Graph would not show.")
        elif acct != "unknown":
            if not have & {"Administrative", "Action", "Write", "Delete"}:
                warn.append("No activity log records, so changes to resources would not show.")
            if "StorageRead" not in have:
                warn.append("No storage read logs. File reads and downloads would not show, so their absence proves nothing.")
            if "AuditEvent" not in have:
                warn.append("No Key Vault audit logs, so reading of secrets and keys would not show.")
            limits.append("Azure leaves out requests it refuses before an operation starts, so guessing at permissions may not show.")
        return limits, warn


def added_secret(p) -> str | None:
    """The ID of a secret or certificate this change gave an app. Sign-ins with it carry the same ID."""
    ids = lambda k: [i for t in p.get("targetResources") or [] if isinstance(t, dict) for m in t.get("modifiedProperties") or [] if isinstance(m, dict) for i in re.findall(r"KeyIdentifier=([0-9a-fA-F-]{36})", str(m.get(k) or ""))]
    return next((i for i in ids("newValue") if i not in ids("oldValue")), None) if isinstance(p.get("targetResources"), list) else None


def of_dict(d, *path) -> dict:
    for k in path:
        d = d.get(k) if isinstance(d, dict) else None
    return d if isinstance(d, dict) else {}


class Google(cloudtrail.Reading):
    cloud, name, log_type, marks = "gcp", "Google Cloud", "google cloud logs", ("insertId", "logName", "protoPayload")

    rewritten = staticmethod(exports.to_google)

    def usable(self, r):
        return r if isinstance(r, dict) and not any(str(k).lower().startswith("protopayload_") for k in r) and isinstance(r.get("logName"), str) and moment(first(r.get("timestamp"), r.get("receiveTimestamp"))) else None

    def event_id(self, r):
        return f"{r['logName']} {r.get('timestamp')} {r['insertId']}" if of(r, "insertId") else None                 # Google calls entries with these three the same one

    @staticmethod
    def account(r):
        m = re.match(r"(projects|organizations|folders|billingAccounts)/([\w.:\-]+)", r["logName"])
        if not m:
            return "unknown"
        return m[2] if m[1] == "projects" else f"{m[1]}-{m[2]}"

    def document(self, r, text, path_label, n):
        p, labels = of_dict(r, "protoPayload"), of_dict(r, "resource", "labels")
        who, meta = of_dict(p, "authenticationInfo"), of_dict(p, "requestMetadata")
        kind = r["logName"].rsplit("/", 1)[-1].split("%2F")[-1]
        code, ip = of(p, "status", "code"), of(meta, "callerIp")
        behind = [x for x in who.get("serviceAccountDelegationInfo") or [] if isinstance(x, dict)] if isinstance(who.get("serviceAccountDelegationInfo"), list) else []
        behind = first(*(first(of(x, "firstPartyPrincipal", "principalEmail"), of(x, "principalSubject")) for x in behind))
        kinds = {x.get("permissionType") for x in p.get("authorizationInfo") or [] if isinstance(x, dict)} - {None} if isinstance(p.get("authorizationInfo"), list) else set()
        method = of(p, "methodName")
        made = str(of(p, "response", "name") or "")
        lent = method in ("GenerateAccessToken", "GenerateIdToken", "SignBlob", "SignJwt")
        return {**base(moment(first(r.get("timestamp"), r.get("receiveTimestamp"))), text, path_label, n, self.log_type, f"gcp:{kind}"[:80].lower()),
                "user": first(of(who, "principalEmail"), of(who, "principalSubject")), "action": method, "provider": first(of(p, "serviceName"), of(r, "resource", "type")), "src_ip": address(ip), "user_agent": of(meta, "callerSuppliedUserAgent"),
                "cloud_account": self.account(r), "cloud_region": first(of(labels, "location"), of(labels, "zone"), of(labels, "region")), "cloud_identity": first(of(who, "principalSubject"), of(who, "principalEmail")),
                "cloud_key": str(of(who, "serviceAccountKeyName") or "").rsplit("/", 1)[-1] or None, "cloud_new_key": made.rsplit("/", 1)[-1] if "/keys/" in made else None,
                "cloud_behind": behind, "cloud_via": None if address(ip) else ip, "cloud_target": of(labels, "email_id") if lent else first(of(p, "resourceName"), of(p, "request", "resource")),
                "cloud_event_id": of(r, "insertId"), "cloud_event_type": kind, "error_code": CODES.get(code, str(code)) if code else None,
                "read_only": ("true" if all(str(k).endswith("_READ") for k in kinds) else "false") if kinds else "false" if kind == "activity" else None, "log": flat(nested(r))}

    def note(self, acct, d):
        super().note(acct, d)
        a = self.accounts[acct]
        a["hidden"] = a.get("hidden", 0) + ("src_ip" not in d and "cloud_via" in d)
        a["nobody"] = a.get("nobody", 0) + ("user" not in d)

    def group(self, d):
        return d["cloud_event_type"]

    def coverage(self, acct, a, regions):
        warn, limits = [], [f"Kinds of log with records: {', '.join(regions)}. Any other project is either quiet or was never shared; these files can't tell which."]
        if "data_access" not in regions:
            warn.append("No Data Access logs. Reads of files, secrets and settings, and tokens made for service accounts, would not show, so their absence proves nothing.")
        else:
            limits.append("Data Access logs are switched on for each service, so other services may have none.")
        if "activity" not in regions:
            warn.append("No Admin Activity logs. Google Cloud always records those, so they were left out of the export.")
        if a.get("hidden"):
            limits.append(f"Google hid the caller's address in {a['hidden']:,} records, for example as 'private' or 'gce-internal-ip'. See cloud_via.")
        if a.get("nobody"):
            limits.append(f"{a['nobody']:,} records don't name who made the call.")
        return limits, warn


READERS = {"cloudtrail": cloudtrail.Reading, "azure": Azure, "gcp": Google}
