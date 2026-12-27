"""Questions about cloud logs that need more than one query: what changed, where a key came from and led to, and signs of automation.
Works on the shared cloud_ fields, so AWS, Azure and Google Cloud are treated alike. `find(filters, **body)` runs one search on the case."""
from __future__ import annotations

import collections
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

IS_CLOUD = {"exists": {"field": "cloud_account"}}
WHO = ("user", "cloud_identity", "cloud_key", "cloud_session", "cloud_role", "cloud_behind")
SPAN = {"first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}}}
PERMISSION = re.compile(r"denied|unauthori[sz]|forbidden|notauthorized|authfail|authorizationfailed|unauthenticated|^40[13]$", re.I)
SIGN_IN_ERROR = re.compile(r"^\d{5,7}$")                                              # Entra's numbers, such as 50126 or 7000215
READS = ("InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream", "GetSecretValue", "GetParameter", "GetParameters", "GetPasswordData", "SecretGet", "KeyGet",
         "AccessSecretVersion", "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion", "GenerateAccessToken", "SignBlob", "SignJwt")          # reads that matter as much as a change
KINDS = [(k, re.compile(p, re.I)) for k, p in (
    ("logging and defences", r"st(op|art)logging|create(trail|flowlogs)|bucketlifecycle|insightselectors|(delete|update|put).{0,20}(trail|eventselector|flowlog|detector|sink|diagnosticsetting|configurationrecorder|loggroup|publishingdestination)|diagnosticsettings/delete|disable.{0,20}(guardduty|securityhub|macie|alarm)|configservicev2\.(delete|update)"),
    ("AI models", r"invokemodel|converse|bedrock|modelaccess|foundationmodel|\.predict|cognitiveservices"),
    ("secrets read", r"getsecretvalue|getparameters?$|getpassworddata|secretget|keyget|accesssecretversion|listkeys/action|listsecrets?/action"),
    ("keys and sign-in", r"consolelogin|trustanchor|rolesanywhere|accesskey|loginprofile|credential|serviceaccountkey|sshpublickey|mfadevice|authentication method|generateaccesstoken|signblob|signjwt|password|federated"),
    ("data shared or copied", r"(add|remove)permission|snapshot|bucketpolicy|bucketacl|publicaccessblock|storage\.setiam|buckets?\.(setiam|update|patch)|replication|dbinstancetos3|exporttask|permission.*(image|ami)|imageattribute"),
    ("people, roles and permissions", r"(create|update|delete)(user|role|group)\b|(create|delete)policy|defaultpolicyversion|roletoinstanceprofile|assumerolepolicy|(attach|detach|put|delete).{0,8}policy$|usertogroup|roleassignment|member to role|setiampolicy|consent|app role assignment|owner to|createserviceaccount|add (user|service principal|application)$|set iam policy"),
    ("data or servers destroyed", r"deletebucket$|deletedb(instance|cluster)|terminateinstances|deletevolume|deleteobjects?$|schedulekeydeletion|(vaults|storageaccounts|virtualmachines|servers)/delete|(buckets|instances|disks)\.delete"),
    ("network opened or closed", r"securitygroup(in|e)gress|networkaclentry|securityrules/|firewalls\.(insert|patch|update|delete)"),
    ("code and servers", r"registerimage|updatefunction|createfunction|eventsourcemapping|runinstances|instances\.insert|virtualmachines/(write|runcommand)|sendcommand|startsession|userdata|modifyinstanceattribute|setmetadata|cloudfunctions|websites|sites/write|createstack|launchtemplate"))]
UNDO = {"create": "delete", "attach": "detach", "add": "remove", "put": "delete", "run": "terminate", "start": "stop", "enable": "disable", "authorize": "revoke", "stop": "start"}


def undoes(action: str) -> str | None:
    """The call that would reverse this one: createuser -> deleteuser, a.b.createkey -> a.b.deletekey, x/write -> x/delete."""
    head, dot, last = action.rpartition(".") if "/" not in action else (action.rpartition("/")[0], "/", action.rpartition("/")[2])
    if dot == "/":
        return {"write": f"{head}/delete", "delete": f"{head}/write"}.get(last)
    verb = next((v for v in UNDO if last.startswith(v)), None)
    return head + dot + UNDO[verb] + last[len(verb):] if verb else None


BUILDERS = re.compile(r"terraform|pulumi|cloudformation|ansible|crossplane|prowler|scoutsuite|steampipe|cloud-?custodian|deployment.?manager", re.I)


def who(value: str) -> dict:
    return {"bool": {"minimum_should_match": 1, "should": [{"term": {k: value}} for k in WHO]}}


def terms(*fields, size=200, **inner) -> dict:
    how = {"terms": {"field": fields[0], "size": size}} if len(fields) == 1 else {"multi_terms": {"terms": [{"field": f} for f in fields], "size": size}}
    return {**how, "aggs": {**SPAN, **inner}}


def stamp(b: dict, name: str) -> str | None:
    return b[name].get("value_as_string")


def when(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def kind_of(action: str) -> str | None:
    return next((k for k, p in KINDS if p.search(action or "")), None)


# ── what was refused, what is new, what changed ──────────────────────────────

def refused(find, filters: list, limit: int) -> tuple[list, list]:
    r = find([*filters, {"exists": {"field": "error_code"}}], size=0, aggs={"x": terms("user", "action", "error_code", size=500, addresses={"cardinality": {"field": "src_ip"}})})
    rows = [{"user": b["key"][0], "action": b["key"][1], "error": b["key"][2], "times": b["doc_count"], "addresses": b["addresses"]["value"], "first": stamp(b, "first"), "last": stamp(b, "last"),
             "why": "permission" if PERMISSION.search(b["key"][2]) else "sign-in" if SIGN_IN_ERROR.match(b["key"][2]) else "other"} for b in r["aggregations"]["x"]["buckets"]]
    mine, notes = [x for x in rows if x["why"] != "other"], []
    if rest := [x for x in rows if x["why"] == "other"]:
        notes.append(f"{sum(x['times'] for x in rest):,} other errors, such as {rest[0]['error']}, aren't about permission and are left out.")
    if more := r["aggregations"]["x"].get("sum_other_doc_count"):
        notes.append(f"{more:,} errors fall outside the 500 commonest kinds. Narrow it to see them.")
    return mine[:limit], notes


def first_seen(find, filters: list, start: str, limit: int) -> tuple[list, list]:
    """Values whose first record in ALL the loaded logs is at or after start."""
    fields = ["src_ip", "cloud_region", "provider", "action", "agent_group", "cloud_key", "user"]
    r = find(filters, size=0, aggs={**{f: terms(f, size=1000) for f in fields}, **SPAN})
    a, rows, notes, at = r["aggregations"], [], [], when(start)
    if not stamp(a, "first"):
        return [], ["No records at all."]
    if when(stamp(a, "first")) >= at:
        notes.append(f"The logs only begin at {stamp(a, 'first')}, after that time, so everything looks new. This proves nothing.")
    else:
        notes.append(f"Compared with records back to {stamp(a, 'first')}. Something can be new here and still be old in real life.")
    for f in fields:
        if cut := a[f].get("sum_other_doc_count"):
            notes.append(f"{f} has more than 1,000 values, so {cut:,} records were not compared.")
        rows += [{"what": f, "value": b["key"], "first": stamp(b, "first"), "records": b["doc_count"]} for b in a[f]["buckets"] if when(stamp(b, "first")) >= at]
    rows.sort(key=lambda x: x["first"])
    return rows[:limit], notes


def changes(find, filters: list, limit: int, most: int = 5000) -> tuple[list, list, dict]:
    q = [*filters, {"bool": {"minimum_should_match": 1, "should": [{"term": {"read_only": "false"}}, {"terms": {"action": list(READS)}}]}}, {"bool": {"must_not": [{"exists": {"field": "error_code"}}]}}]
    r = find(q, size=most, sort=[{"@timestamp": "asc"}], track_total_hits=True, _source=["@timestamp", "action", "user", "cloud_key", "cloud_new_key", "cloud_target", "src_ip", "cloud_via", "image", "cloud_region"])
    hits, total, notes, groups, plain = r["hits"]["hits"], r["hits"]["total"]["value"], [], {}, collections.Counter()
    if total > len(hits):
        notes.append(f"Only the first {len(hits):,} of {total:,} changes were read. Narrow it by time or identity to see the rest.")
    done = collections.defaultdict(list)                                               # (undoing action, target) -> times
    for h in hits:
        s = h["_source"]
        for t in {s.get("cloud_target"), s.get("cloud_new_key")} - {None}:
            done[(s.get("action", "").lower(), t.lower())].append(s["@timestamp"])
    for h in hits:
        s, kind = h["_source"], kind_of(h["_source"].get("action", ""))
        if not kind:
            plain[s.get("action", "unknown")] += 1
            continue
        g = groups.setdefault((kind, s.get("action"), s.get("user"), s.get("cloud_target"), s.get("cloud_key")), {"kind": kind, "action": s.get("action"), "by": s.get("user"), "target": s.get("cloud_target"), "key": s.get("cloud_key"),
                              "made": s.get("cloud_new_key"), "where": s.get("image"), "from": s.get("src_ip") or s.get("cloud_via"), "times": 0, "first": s["@timestamp"], "ref": h["_id"]})
        g["times"], g["last"] = g["times"] + 1, s["@timestamp"]
    for g in groups.values():
        if back := undoes((g["action"] or "").lower()):
            later = [t for x in (g["target"], g["made"]) if x for t in done.get((back, x.lower()), []) if t >= g["last"]]
            g["undone"] = min(later) if later else "not seen"
    rows = sorted(groups.values(), key=lambda g: g["first"])
    if len(rows) > limit:
        notes.append(f"Showing {limit} of {len(rows)} kinds of change. by_kind counts them all.")
    if plain:
        notes.append(f"{sum(plain.values()):,} other changes were not sorted, mostly {', '.join(k for k, _ in plain.most_common(5))}. Look at them with view timeline.")
    return [{k: v for k, v in g.items() if v is not None} for g in rows[:limit]], notes, dict(collections.Counter(g["kind"] for g in rows))


# ── where access came from, and what it led to ───────────────────────────────

DEEPEST, MOST = 8, 60
SERVICE = re.compile(r"\.amazonaws\.com$|\.googleapis\.com$")


def summary(find, q: dict) -> dict | None:
    r = find([q], size=0, track_total_hits=True, aggs={**SPAN, "users": terms("user", size=5), "addresses": terms("src_ip", size=10), "actions": terms("action", size=10), "regions": terms("cloud_region", size=10), "agents": terms("agent_group", size=4),
                                "images": terms("image", size=10), "failed": {"filter": {"exists": {"field": "error_code"}}}, "via": terms("cloud_via", size=3)})
    a, n = r["aggregations"], r["hits"]["total"]["value"]
    names = lambda k: [b["key"] for b in a[k]["buckets"]]
    return {"records": n, "first": stamp(a, "first"), "last": stamp(a, "last"), "users": names("users"), "addresses": names("addresses"), "main_actions": {b["key"]: b["doc_count"] for b in a["actions"]["buckets"]},
            "refused": a["failed"]["doc_count"], "regions": names("regions"), "programs": names("agents"), "in": names("images"), "through_service": names("via")} if n else None


def follow(find, start: str) -> dict:
    """Up from a key or identity to what made it, then down through everything it made."""
    is_key = find([{"bool": {"minimum_should_match": 1, "should": [{"term": {"cloud_key": start}}, {"term": {"cloud_new_key": start}}]}}], size=0, track_total_hits=True)["hits"]["total"]["value"] > 0
    q = lambda kind, v: {"term": {"cloud_key": v}} if kind == "key" else {"bool": {"minimum_should_match": 1, "should": [{"term": {"user": v}}, {"term": {"cloud_identity": v}}]}}
    made = lambda v: [h["_source"] | {"ref": h["_id"]} for h in find([{"term": {"cloud_new_key": v}}], size=20, sort=[{"@timestamp": "asc"}])["hits"]["hits"]]
    up, notes, seen, at = [], [], {start}, ("key", start) if is_key else None
    while at and len(up) < DEEPEST:
        births = [b for b in made(at[1]) if b.get("cloud_key") != at[1]]
        if not births:
            break
        b = births[0]
        up.append({"key": at[1], "made_by": b.get("user") or b.get("cloud_via"), "using_key": b.get("cloud_key"), "action": b.get("action"), "from": b.get("src_ip") or b.get("cloud_via"), "at": b["@timestamp"], "ref": b["ref"], **({"other_records": len(births) - 1} if len(births) > 1 else {})})
        parent = b.get("cloud_key")
        at = ("key", parent) if parent and parent not in seen else None
        seen.add(parent)
    if is_key and not up:
        notes.append("No record shows this key being made, so it was made before the logs begin, or somewhere they don't cover.")
    nodes, queue, visited, cut = [], [(("key" if is_key else "user"), start, None, 0)], set(), False
    while queue:
        kind, v, how, depth = queue.pop(0)
        if (kind, v.lower()) in visited:
            continue
        if len(nodes) >= MOST or depth > DEEPEST:
            cut = True
            break
        visited.add((kind, v.lower()))
        s = summary(find, q(kind, v))
        nodes.append({kind: v, **({"reached_through": how} if how else {}), "steps_from_start": depth, **(s or {"records": 0, "note": "No record names this key as the one used"})})
        born = made(v)[:1] if kind == "key" and not s else []                       # a token from a sign-in: carry on with who signed in, from where
        if not s and not any("sign-in" in str(b.get("action")).lower() for b in born):
            continue
        s = s or {"users": [b["user"] for b in born if b.get("user")], "addresses": [b["src_ip"] for b in born if b.get("src_ip")]}
        for h in find([q(kind, v), {"exists": {"field": "cloud_new_key"}}], size=200, sort=[{"@timestamp": "asc"}])["hits"]["hits"]:
            x = h["_source"]
            if x["cloud_new_key"] != v:
                queue.append(("key", x["cloud_new_key"], {"action": x.get("action"), "at": x["@timestamp"], "target": x.get("cloud_target"), "ref": h["_id"]}, depth + 1))
        if kind == "user":
            for b in find([q(kind, v)], size=0, aggs={"k": terms("cloud_key", size=20)})["aggregations"]["k"]["buckets"]:
                queue.append(("key", b["key"], {"action": "used this key", "at": stamp(b, "first")}, depth + 1))
        names = s["users"] if kind == "key" else [v]                              # Google Cloud: a borrowed service account names who borrowed it, not a key
        if kind == "key" and s["addresses"]:                                     # Entra audit logs and Google's own logins name the person but not the key
            for h in find([{"terms": {"user": names[:3]}}, {"terms": {"src_ip": s["addresses"]}}, {"exists": {"field": "cloud_new_key"}}, {"bool": {"must_not": [{"exists": {"field": "cloud_key"}}, {"wildcard": {"action": {"value": "*sign-in*", "case_insensitive": True}}}]}}] if names else [{"match_none": {}}], size=50, sort=[{"@timestamp": "asc"}])["hits"]["hits"]:
                x = h["_source"]
                queue.append(("key", x["cloud_new_key"], {"action": x.get("action"), "at": x["@timestamp"], "target": x.get("cloud_target"), "ref": h["_id"], "weaker_link": "Same user and address. The log doesn't say which key or token was used"}, depth + 1))
        for name in names[:3]:
            for b in find([{"term": {"cloud_behind": name}}], size=0, aggs={"u": terms("user", size=20)})["aggregations"]["u"]["buckets"]:
                queue.append(("user", b["key"], {"action": "borrowed this identity", "at": stamp(b, "first")}, depth + 1))
            for b in find([{"term": {"user": name}}, {"terms": {"action": ["GenerateAccessToken", "SignBlob", "SignJwt"]}}], size=0, aggs={"t": terms("cloud_target", size=20)})["aggregations"]["t"]["buckets"]:
                queue.append(("user", b["key"], {"action": "made a token for this identity", "at": stamp(b, "first")}, depth + 1))
    if cut:
        notes.append(f"Stopped at {len(nodes)} keys and identities. Start again from one further along to see more.")
    ips = list(dict.fromkeys(ip for n in nodes for ip in n.get("addresses", [])))[:20]
    others = []
    if ips:
        mine = {n["key"] for n in nodes if "key" in n}
        r = find([{"terms": {"src_ip": ips}}], size=0, aggs={"k": terms("src_ip", "cloud_key", "user", size=200)})
        others = [{"address": b["key"][0], "key": b["key"][1], "user": b["key"][2], "records": b["doc_count"], "first": stamp(b, "first")} for b in r["aggregations"]["k"]["buckets"] if b["key"][1] not in mine]
    for n in nodes:
        if "key" in n and len(n.get("addresses", [])) > 1:
            n["look"] = f"Used from {len(n['addresses'])} addresses"
    return {"came_from": up, "led_to": nodes, "others_from_the_same_addresses": others[:25], "notes": notes}


# ── signs of automation and of named attack tools ────────────────────────────

def windows(rows: list, minutes: int, enough, value):
    """The busiest stretch of `minutes` where `value(rows in it)` is highest, if `enough`."""
    rows, best, lo = sorted(rows, key=lambda x: x["t"]), None, 0
    for hi in range(len(rows)):
        while rows[hi]["t"] - rows[lo]["t"] > timedelta(minutes=minutes):
            lo += 1
        v = value(rows[lo:hi + 1])
        if best is None or v > best[0]:
            best = (v, rows[lo:hi + 1])
    return best if best and enough(best[0]) else None


def grab(find, filters: list, most: int = 5000) -> tuple[list, bool]:
    r = find(filters, size=most, sort=[{"@timestamp": "asc"}], track_total_hits=True, _source=["@timestamp", "user", "cloud_key", "cloud_role", "src_ip", "action", "cloud_target", "error_code", "image", "user_agent"])
    return [{**h["_source"], "ref": h["_id"], "t": when(h["_source"]["@timestamp"])} for h in r["hits"]["hits"]], r["hits"]["total"]["value"] > most


def automation(find, marks: dict) -> dict:
    signs, notes, cut = [], [], False

    def sign(rule, strength, rows, says, **more):
        kinds = {x["action"] for x in rows if x.get("action")}
        signs.append({"sign": rule, "strength": strength, "says": says, "users": sorted({x["user"] for x in rows if x.get("user")})[:5], "keys": sorted({x["cloud_key"] for x in rows if x.get("cloud_key")})[:5],
                      "addresses": sorted({x["src_ip"] for x in rows if x.get("src_ip")})[:5], "programs": sorted({x["user_agent"][:120] for x in rows if x.get("user_agent")})[:3], "records": len(rows), **({"kinds_of_call": len(kinds)} if kinds else {}), "first": rows[0]["@timestamp"], "last": rows[-1]["@timestamp"], "refs": [x["ref"] for x in rows[:5]], **more})

    def by(rows, *keys):
        out = collections.defaultdict(list)
        for x in rows:
            out[tuple(x.get(k) for k in keys)].append(x)
        return out

    # 1. marks of named tools
    for m in marks["marks"]:
        text, rows = m.get("starts") or m.get("has") or m.get("is"), []
        safe = text.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")
        pattern = safe if "is" in m else safe + "*" if "starts" in m else f"*{safe}*"
        rows, more = grab(find, [{"bool": {"minimum_should_match": 1, "should": [{"wildcard": {f: {"value": pattern, "case_insensitive": True}}} for f in m["fields"]]}}])
        cut |= more
        if rows:
            sign("mark of a named tool", "changeable", rows, m["says"], tool=m["tool"], kind=m["kind"], source=m["source"])
    fake = marks["placeholder_accounts"]
    rows, more = grab(find, [IS_CLOUD, {"bool": {"minimum_should_match": 1, "should": [{"wildcard": {"cloud_target": {"value": f"*{i}*", "case_insensitive": True}}} for i in fake["ids"]]}}, {"bool": {"must_not": [{"terms": {"cloud_account": fake["ids"]}}]}}])
    cut |= more
    if rows:
        sign("made-up account number", "medium", rows, fake["says"], source=fake["source"])

    # 2. patterns published by people who worked real cases
    rows, more = grab(find, [IS_CLOUD, {"term": {"action": "DescribeInstanceAttribute"}}, {"term": {"log.requestParameters_attribute": "userData"}}])
    cut |= more
    for _, g in by(rows, "cloud_key", "src_ip").items():
        if best := windows(g, 10, lambda n: n > 20, lambda w: len({x.get("cloud_target") for x in w})):
            sign("startup scripts read from many servers", "medium", best[1], f"One identity read startup scripts from {best[0]} servers within 10 minutes")
    rows, more = grab(find, [IS_CLOUD, {"term": {"action": "GetCallerIdentity"}}])
    cut |= more
    for (ip,), g in by([x for x in rows if x.get("src_ip") and not x.get("cloud_role")], "src_ip").items():
        if best := windows(g, 10, lambda n: n >= 3, lambda w: len({x.get("user") for x in w})):
            sign("several stolen keys tried from one place", "medium", best[1], f"{best[0]} different users asked 'who am I' from {ip} within 10 minutes")
    rows, more = grab(find, [IS_CLOUD, {"bool": {"minimum_should_match": 1, "should": [{"wildcard": {"error_code": {"value": p, "case_insensitive": True}}} for p in ("*DryRun*", "*denied*", "*unauthori*", "*forbidden*", "*authorizationfailed*")]}}])
    cut |= more
    for _, g in by(rows, "cloud_key", "user", "src_ip").items():
        if best := windows(g, 1, lambda n: n >= 3, lambda w: len({x.get("action") for x in w}) if len(w) >= 20 else 0):
            sign("burst of permission tests", "medium", best[1], f"{len(best[1])} refused or dry-run calls of {best[0]} kinds within a minute")
    rows, more = grab(find, [IS_CLOUD, {"terms": {"error_code": ["7000215", "7000222"]}}])
    cut |= more
    for (ip,), g in by(rows, "src_ip").items():
        if ip and (best := windows(g, 60, lambda n: n >= 3, lambda w: len({x.get("user") for x in w}))):
            sign("wrong secrets tried for several apps", "medium", best[1], f"{best[0]} apps failed to sign in from {ip} within an hour")

    # 3. speed alone
    r = find([IS_CLOUD, {"exists": {"field": "src_ip"}}], size=0, aggs={"who": {"multi_terms": {"terms": [{"field": "user"}, {"field": "src_ip"}], "size": 50}, "aggs": {
        "agents": {"terms": {"field": "agent_group", "size": 5}}, "minutes": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1m", "min_doc_count": 60}, "aggs": {"kinds": {"cardinality": {"field": "action"}}}}}}})
    for b in r["aggregations"]["who"]["buckets"]:
        if mins := [m for m in b["minutes"]["buckets"] if m["doc_count"] >= 60]:
            top, agents = max(mins, key=lambda m: m["doc_count"]), [x["key"] for x in b["agents"]["buckets"]]
            known = sorted({m[0] for x in agents if (m := BUILDERS.search(x))})
            signs.append({"sign": "faster than a person", "strength": "weak", "says": f"{top['doc_count']} calls of {top['kinds']['value']} kinds in one minute, and {len(mins)} minute(s) that busy", "users": [b["key"][0]], "addresses": [b["key"][1]], "programs": agents[:3],
                          "records": sum(m["doc_count"] for m in mins), "first": mins[0]["key_as_string"], "last": mins[-1]["key_as_string"], **({"says_it_is": f"{', '.join(known)}, a normal deployment or audit tool. Anyone can claim that, so check it was expected."} if known else {})})
    r = find([{"exists": {"field": "url"}}, {"exists": {"field": "src_ip"}}], size=0, track_total_hits=True, aggs={"who": {"terms": {"field": "src_ip", "size": 200}, "aggs": {
        "agents": {"terms": {"field": "agent_group", "size": 5}}, "minutes": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1m", "min_doc_count": 100}, "aggs": {"paths": {"cardinality": {"field": "url_group"}}, "errors": {"filter": {"range": {"status": {"gte": 400, "lt": 500}}}}}}}}})
    web = r["hits"]["total"]["value"]
    for b in r["aggregations"]["who"]["buckets"]:
        if mins := [m for m in b["minutes"]["buckets"] if m["paths"]["value"] >= 100 and m["errors"]["doc_count"] >= 50]:
            signs.append({"sign": "web paths guessed at machine speed", "strength": "medium", "says": f"{mins[0]['paths']['value']} different paths and {mins[0]['errors']['doc_count']} errors in one minute", "users": [], "addresses": [b["key"]], "programs": [x["key"] for x in b["agents"]["buckets"]][:3],
                          "records": sum(m["doc_count"] for m in mins), "first": mins[0]["key_as_string"], "last": mins[-1]["key_as_string"]})

    # 4. one careful answer
    named = [s for s in signs if s["sign"] == "mark of a named tool"]
    acts = [s for s in signs if s["strength"] in ("medium", "weak")]
    same = lambda a, b: bool(set(a["addresses"]) & set(b["addresses"]) or set(a.get("keys", [])) & set(b.get("keys", [])))
    tools = {}
    hour = lambda a, b: when(a["first"]) - timedelta(hours=1) <= when(b["last"]) and when(b["first"]) <= when(a["last"]) + timedelta(hours=1)
    for s in named:                                       # one mark plus one odd pattern isn't enough: audit tools make odd patterns too. Speed never counts
        marks_too = {x["kind"] for x in named if x["tool"] == s["tool"] and x["kind"] != s["kind"]}
        patterns = {x["sign"] for x in acts if x["strength"] == "medium" and same(s, x) and hour(s, x) and not any(BUILDERS.search(p) for p in x["programs"])}
        why = [f"a second kind of mark: {k}" for k in marks_too] + ([f"the mark is on {s['records']} calls of {s['kinds_of_call']} kinds"] if s.get("kinds_of_call", 0) >= 3 else []) + (sorted(patterns) if len(patterns) >= 2 or marks_too else [])
        if why:
            tools.setdefault(s["tool"], set()).update(why)
    cloud = find([IS_CLOUD], size=0, track_total_hits=True)["hits"]["total"]["value"]
    missing = ([] if cloud else ["cloud logs"]) + ([] if web else ["web server logs"])
    if missing:
        notes.append(f"Not loaded: {' and '.join(missing)}. ARTEX leaves its clearest marks in web logs.")
    if cut:
        notes.append("Some checks read only their first 5,000 records, so a later burst could be missed. Narrow the time range.")
    if tools:
        answer, may = "named_tool", "Say 'consistent with' and name the tool, with the records. Naming it is an attribution conclusion, so ask your investigator first."
    elif acts:
        answer, may = "automated", "Say it was automated. A script, a deployment tool or an AI framework could all look like this, so don't say it was AI."
    else:
        answer, may = "cant_tell", "Say these logs show no clear sign either way. That doesn't mean a person did it by hand."
    if named and not tools:
        notes.append(f"A mark of {named[0]['tool']} was found without enough to support it. One mark can be faked or left by a harmless program, so the tool isn't named.")
    order = {"changeable": 0, "medium": 1, "weak": 2}
    return {"answer": answer, "you_may_say": may, "tools": {k: sorted(v) for k, v in tools.items()}, "signs": sorted(signs, key=lambda s: (order[s["strength"]], s["first"]))[:40], "marks_checked": marks["checked"], "notes": notes}


def load_marks() -> dict:
    return json.loads((Path(__file__).parent / "ai_marks.json").read_text())
