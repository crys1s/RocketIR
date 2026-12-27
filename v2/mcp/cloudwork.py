"""Questions about cloud logs that need more than one query: what changed, who read files, where a key came from and led to.
Signs of automation are in autosigns.py, and the list of calls that matter in cloudkinds.py.
Works on the shared cloud_ fields, so AWS, Azure and Google Cloud are treated alike. `find(filters, **body)` runs one search on the case."""
from __future__ import annotations

import collections
import re
from datetime import datetime, timedelta

from autosigns import automation, load_marks  # noqa: F401  (server.py and the tests reach them from here)
from cloudkinds import FILE_READS, KINDS, READS, kind_of

IS_CLOUD = {"exists": {"field": "cloud_account"}}
WHO = ("user", "cloud_identity", "cloud_key", "cloud_session", "cloud_role", "cloud_behind")
SPAN = {"first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}}}
PERMISSION = re.compile(r"denied|unauthori[sz]|forbidden|notauthorized|authfail|authorizationfailed|unauthenticated|^40[13]$", re.I)
SIGN_IN_ERROR = re.compile(r"^\d{5,7}$")                                              # Entra's numbers, such as 50126 or 7000215
UNDO = {"create": "delete", "attach": "detach", "add": "remove", "put": "delete", "run": "terminate", "start": "stop", "enable": "disable", "authorize": "revoke", "stop": "start"}


def undoes(action: str) -> str | None:
    """The call that would reverse this one: createuser -> deleteuser, a.b.createkey -> a.b.deletekey, x/write -> x/delete."""
    head, dot, last = action.rpartition(".") if "/" not in action else (action.rpartition("/")[0], "/", action.rpartition("/")[2])
    if dot == "/":
        return {"write": f"{head}/delete", "delete": f"{head}/write"}.get(last)
    verb = next((v for v in UNDO if last.startswith(v)), None)
    return head + dot + UNDO[verb] + last[len(verb):] if verb else None


def who(value: str) -> dict:
    return {"bool": {"minimum_should_match": 1, "should": [{"term": {k: value}} for k in WHO]}}


def terms(*fields, size=200, **inner) -> dict:
    how = {"terms": {"field": fields[0], "size": size}} if len(fields) == 1 else {"multi_terms": {"terms": [{"field": f} for f in fields], "size": size}}
    return {**how, "aggs": {**SPAN, **inner}}


def stamp(b: dict, name: str) -> str | None:
    return b[name].get("value_as_string")


def when(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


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
    hits, total, notes, groups, plain = r["hits"]["hits"], r["hits"]["total"]["value"], [], {}, {}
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
            x = plain.setdefault(s.get("action", "unknown"), {"action": s.get("action", "unknown"), "times": 0, "by": set(), "first": s["@timestamp"], "ref": h["_id"]})
            x["times"] += 1
            x["by"].add(s.get("user"))
            continue
        g = groups.setdefault((kind, s.get("action"), s.get("user"), s.get("cloud_target"), s.get("cloud_key")), {"kind": kind, "action": s.get("action"), "by": s.get("user"), "target": s.get("cloud_target"), "key": s.get("cloud_key"),
                              "made": s.get("cloud_new_key"), "where": s.get("image"), "from": s.get("src_ip") or s.get("cloud_via"), "times": 0, "first": s["@timestamp"], "ref": h["_id"]})
        g["times"], g["last"] = g["times"] + 1, s["@timestamp"]
    for g in groups.values():
        if back := undoes((g["action"] or "").lower()):
            later = [t for x in (g["target"], g["made"]) if x for t in done.get((back, x.lower()), []) if t >= g["last"]]
            g["undone"] = min(later) if later else "not seen"
    rows, kinds = list(groups.values()), dict(collections.Counter(g["kind"] for g in groups.values()))
    if len(rows) > limit:
        order = [k for k, _ in KINDS]
        rows = sorted(rows, key=lambda g: (order.index(g["kind"]) >= order.index("network opened or closed"), g["times"], order.index(g["kind"])))[:limit]
        notes.append(f"Showing {limit} of {len(groups)} kinds of change. Rare ones come first, and network and server work is left out before the rest. by_kind counts them all.")
    rows.sort(key=lambda g: g["first"])
    if plain:
        names = sorted(plain.values(), key=lambda x: (x["times"], x["first"]))
        notes.append(f"{sum(x['times'] for x in names):,} changes of {len(names)} kinds are on no list of calls that matter. They are named in not_sorted, rarest first. Read the names.")
        kinds["not_sorted"] = [{**x, "by": sorted(filter(None, x["by"]))[:3]} for x in names[:40]]
        if len(names) > 40:
            notes.append(f"{len(names) - 40} more names were cut: {', '.join(x['action'] for x in names[40:100])}")
    return [{k: v for k, v in g.items() if v is not None} for g in rows], notes, kinds


# ── who read files, and server credentials used away from the server ─────────

SERVER = re.compile(r"^i-[0-9a-f]{8,17}$")                                             # AWS names a server's session after the server
DESKTOP = re.compile(r"darwin|macos|windows nt|windows/1[01]|kali|parrot", re.I)


def data_reads(find, filters: list, limit: int) -> tuple[list, list]:
    """Who read files, from where. Only what was logged: most clouds don't record this unless it was switched on."""
    f = [*filters, IS_CLOUD, {"terms": {"action": list(FILE_READS)}}, {"bool": {"must_not": [{"exists": {"field": "error_code"}}]}}]
    r = find(f, size=0, track_total_hits=True, aggs={"x": terms("user", "src_ip", size=300, places=terms("cloud_target", size=5), programs=terms("agent_group", size=3))})
    began = stamp(find([IS_CLOUD], size=0, aggs=SPAN)["aggregations"], "first")
    rows, notes = [], []
    for b in r["aggregations"]["x"]["buckets"]:
        ip = b["key"][1]
        seen = stamp(find([{"term": {"src_ip": ip}}], size=0, aggs=SPAN)["aggregations"], "first") if len(rows) < 60 else None
        rows.append({"user": b["key"][0], "address": ip, "reads": b["doc_count"], "from": [x["key"] for x in b["places"]["buckets"]], "programs": [x["key"] for x in b["programs"]["buckets"]],
                     "first": stamp(b, "first"), "last": stamp(b, "last"), **({"new_address": True} if seen and when(seen) - when(began) > timedelta(hours=24) else {})})
    rows.sort(key=lambda x: (not x.get("new_address"), -x["reads"]))
    if more := r["aggregations"]["x"].get("sum_other_doc_count"):
        notes.append(f"{more:,} reads fall outside the 300 busiest pairs of user and address.")
    if hidden := r["hits"]["total"]["value"] - sum(x["reads"] for x in rows) - (more or 0):
        notes.append(f"{hidden:,} reads name no user or no address, so they aren't listed. Look at them with view timeline.")
    if not rows:
        notes.append("No file reads were logged. That does not mean no files were read: check whether recording them was switched on.")
    return rows[:limit], notes


def server_keys(find, filters: list) -> list[dict]:
    """Temporary keys that belong to a server, used in a way a server doesn't."""
    r = find([*filters, {"prefix": {"cloud_session": "i-"}}, {"exists": {"field": "src_ip"}}], size=0, aggs={"x": terms("cloud_session", "cloud_role", size=200, addresses=terms("src_ip", size=20), programs=terms("agent_group", size=10), keys=terms("cloud_key", size=20))})
    out = []
    for b in r["aggregations"]["x"]["buckets"]:
        server, role = b["key"]
        if not SERVER.match(server):
            continue
        ips, why = [x["key"] for x in b["addresses"]["buckets"]], []
        if len(ips) > 1:
            why.append(f"used from {len(ips)} addresses: {', '.join(ips[:5])}. A server normally keeps one")
        shared = find([{"terms": {"src_ip": ips}}, {"exists": {"field": "user"}}, {"bool": {"must_not": [{"exists": {"field": "cloud_role"}}]}}], size=0, aggs={"u": terms("user", "src_ip", size=5)})["aggregations"]["u"]["buckets"]
        if shared:
            why.append(f"used from {shared[0]['key'][1]}, where {', '.join(sorted({x['key'][0] for x in shared}))} also works from. People and servers rarely share an address, except behind one office or VPN address")
        if odd := [x["key"] for x in b["programs"]["buckets"] if DESKTOP.search(x["key"])]:
            why.append(f"used by a program on a desktop system: {odd[0][:120]}")
        if why:
            out.append({"server": server, "role": role, "why": why, "calls": b["doc_count"], "keys": [x["key"] for x in b["keys"]["buckets"]][:5], "first": stamp(b, "first"), "last": stamp(b, "last"),
                        "say": "Consistent with a server's credentials being used elsewhere. Check the server's own address before calling it theft"})
    return out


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
