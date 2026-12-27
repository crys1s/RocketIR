"""Signs of automation and of named attack tools, judged for each actor and never for the whole case.

An actor is a set of signs that share an address or a key. Most companies run automation, so "something here is automated" says nothing.
What helps is which actor, whether it says what it is, and whether it was there before."""
from __future__ import annotations

import collections
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

IS_CLOUD = {"exists": {"field": "cloud_account"}}
DECLARED = re.compile(r"terraform|pulumi|cloudformation|ansible|crossplane|prowler|scoutsuite|steampipe|cloud-?custodian|deployment.?manager", re.I)
MOST = 5000
WANT = ["@timestamp", "user", "cloud_key", "cloud_role", "src_ip", "action", "cloud_target", "error_code", "image", "user_agent", "url"]


def when(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def busiest(rows: list, minutes: int, value):
    """(value, rows) for the stretch of `minutes` where value(rows in it) is highest."""
    rows, best, lo = sorted(rows, key=lambda x: x["t"]), (0, []), 0
    for hi in range(len(rows)):
        while rows[hi]["t"] - rows[lo]["t"] > timedelta(minutes=minutes):
            lo += 1
        v = value(rows[lo:hi + 1])
        if v > best[0]:
            best = (v, rows[lo:hi + 1])
    return best


def by(rows, *keys) -> dict:
    out = collections.defaultdict(list)
    for x in rows:
        out[tuple(x.get(k) for k in keys)].append(x)
    return out


def either(*queries) -> dict:
    return {"bool": {"minimum_should_match": 1, "should": list(queries)}}


def wild(field: str, pattern: str) -> dict:
    return {"wildcard": {field: {"value": pattern, "case_insensitive": True}}}


class Look:
    """One look through the case. Each method adds the signs it finds."""

    def __init__(self, find, marks: dict):
        self.find, self.marks, self.signs, self.cut = find, marks, [], False

    def grab(self, *filters) -> list:
        r = self.find(list(filters), size=MOST, sort=[{"@timestamp": "asc"}], track_total_hits=True, _source=WANT)
        self.cut |= r["hits"]["total"]["value"] > MOST
        return [{**h["_source"], "ref": h["_id"], "t": when(h["_source"]["@timestamp"])} for h in r["hits"]["hits"]]

    def add(self, sign, strength, rows, says, **more):
        some = lambda k, n: sorted({x[k][:120] for x in rows if x.get(k)})[:n]
        kinds = {x["action"] for x in rows if x.get("action")}
        self.signs.append({"sign": sign, "strength": strength, "says": says, "users": some("user", 5), "keys": some("cloud_key", 5), "addresses": some("src_ip", 50), "programs": some("user_agent", 3), "records": len(rows),
                           **({"kinds_of_call": len(kinds)} if kinds else {}), "first": rows[0]["@timestamp"], "last": rows[-1]["@timestamp"], "refs": [x["ref"] for x in rows[:5]], **more})

    # ── marks of named tools ──
    def tool_marks(self):
        for m in self.marks["marks"]:
            text = (m.get("starts") or m.get("has") or m.get("is")).replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")
            pattern = text if "is" in m else text + "*" if "starts" in m else f"*{text}*"
            for _, rows in by(self.grab(either(*(wild(f, pattern) for f in m["fields"]))), "src_ip", "cloud_key").items():       # split, so one stray visitor isn't lumped with another
                self.add("mark of a named tool", "changeable", rows, m["says"], **({"web_only": True} if all(x.get("url") and not x.get("action") for x in rows) else {}), tool=m["tool"], kind=m["kind"], source=m["source"])
        fake = self.marks["placeholder_accounts"]
        rows = self.grab(IS_CLOUD, either(*(wild("cloud_target", f"*{i}*") for i in fake["ids"])), {"bool": {"must_not": [{"terms": {"cloud_account": fake["ids"]}}]}})
        for _, g in by(rows, "cloud_key", "user").items():
            self.add("made-up account number", "medium", g, fake["says"], source=fake["source"])

    # ── patterns published by people who worked real cases ──
    def patterns(self):
        different = lambda k: lambda w: len({x.get(k) for x in w} - {None})
        for _, g in by(self.grab(IS_CLOUD, {"term": {"action": "DescribeInstanceAttribute"}}, {"term": {"log.requestParameters_attribute": "userData"}}), "cloud_key", "user").items():
            n, rows = busiest(g, 10, different("cloud_target"))
            if n > 20:
                self.add("startup scripts read from many servers", "medium", rows, f"One identity read startup scripts from {n} servers within 10 minutes")
        for (ip,), g in by([x for x in self.grab(IS_CLOUD, {"term": {"action": "GetCallerIdentity"}}) if x.get("src_ip") and not x.get("cloud_role")], "src_ip").items():
            n, rows = busiest(g, 10, different("user"))
            if n >= 3:
                self.add("several keys tried from one place", "medium", rows, f"{n} different users asked 'who am I' from {ip} within 10 minutes. A shared office address can do this too")
        refused = self.grab(IS_CLOUD, either(*(wild("error_code", p) for p in ("*DryRun*", "*denied*", "*unauthori*", "*forbidden*", "*authorizationfailed*"))))
        for _, g in by(refused, "cloud_key", "user").items():
            n, rows = busiest(g, 1, lambda w: different("action")(w) if len(w) >= 20 else 0)
            dry, slow = busiest([x for x in g if "dryrun" in str(x.get("error_code")).lower()], 60, lambda w: different("action")(w) if len(w) >= 15 else 0)
            if n >= 3:
                self.add("burst of permission tests", "medium", rows, f"{len(rows)} refused or dry-run calls of {n} kinds within a minute")
            elif dry >= 3:
                self.add("permission tests with dry runs", "medium", slow, f"{len(slow)} dry-run calls of {dry} kinds within an hour. People rarely use these")
        for (ip,), g in by(self.grab(IS_CLOUD, {"terms": {"error_code": ["7000215", "7000222"]}}), "src_ip").items():
            n, rows = busiest(g, 60, different("user"))
            if ip and n >= 3:
                self.add("wrong secrets tried for several apps", "medium", rows, f"{n} apps failed to sign in from {ip} within an hour")

    def moving_keys(self):
        """One key, many addresses, one hour. This is what hiding behind proxies looks like from the inside."""
        r = self.find([IS_CLOUD, {"exists": {"field": "src_ip"}}, {"exists": {"field": "cloud_key"}}], size=0, aggs={"k": {"terms": {"field": "cloud_key", "size": 100, "order": {"ips": "desc"}}, "aggs": {"ips": {"cardinality": {"field": "src_ip"}}}}})
        for key in [b["key"] for b in r["aggregations"]["k"]["buckets"] if b["ips"]["value"] >= 6]:
            n, rows = busiest(self.grab(IS_CLOUD, {"term": {"cloud_key": key}}, {"exists": {"field": "src_ip"}}), 60, lambda w: len({x["src_ip"] for x in w}))
            if n >= 6:
                self.add("one key used from many addresses", "medium", rows, f"{n} addresses within an hour. Proxies do this. So do build services that rent machines, such as GitHub Actions")

    # ── speed alone ──
    def speed(self):
        agents = {"terms": {"field": "agent_group", "size": 5}}
        minutes = lambda least, **aggs: {"date_histogram": {"field": "@timestamp", "fixed_interval": "1m", "min_doc_count": least}, "aggs": aggs}
        r = self.find([IS_CLOUD, {"exists": {"field": "src_ip"}}], size=0, aggs={"who": {"multi_terms": {"terms": [{"field": "user"}, {"field": "src_ip"}], "size": 50}, "aggs": {"agents": agents, "minutes": minutes(60, kinds={"cardinality": {"field": "action"}})}}})
        for b in r["aggregations"]["who"]["buckets"]:
            if mins := [m for m in b["minutes"]["buckets"] if m["doc_count"] >= 60]:
                top = max(mins, key=lambda m: m["doc_count"])
                self.fast("faster than a person", "weak", b, mins, f"{top['doc_count']} calls of {top['kinds']['value']} kinds in one minute, and {len(mins)} minute(s) that busy", [b["key"][0]], b["key"][1])
        r = self.find([{"exists": {"field": "url"}}, {"exists": {"field": "src_ip"}}], size=0, track_total_hits=True, aggs={"who": {"terms": {"field": "src_ip", "size": 200}, "aggs": {
            "agents": agents, "minutes": minutes(100, paths={"cardinality": {"field": "url_group"}}, errors={"filter": {"range": {"status": {"gte": 400, "lt": 500}}}})}}})
        for b in r["aggregations"]["who"]["buckets"]:
            if mins := [m for m in b["minutes"]["buckets"] if m["paths"]["value"] >= 100 and m["errors"]["doc_count"] >= 50]:
                self.fast("web paths guessed at machine speed", "medium", b, mins, f"{mins[0]['paths']['value']} different paths and {mins[0]['errors']['doc_count']} errors in one minute", [], b["key"])
        return r["hits"]["total"]["value"]

    def fast(self, sign, strength, b, mins, says, users, ip):
        self.signs.append({"sign": sign, "strength": strength, "says": says, "users": users, "keys": [], "addresses": [ip], "programs": [x["key"] for x in b["agents"]["buckets"]][:3], "records": sum(m["doc_count"] for m in mins), "first": mins[0]["key_as_string"], "last": mins[-1]["key_as_string"]})


def group(signs: list) -> list[list]:
    """Signs that share a key, or an address, belong to one actor. Users don't join signs: many people can share one name for a role."""
    actors: list[tuple[set, list]] = []
    for s in signs:
        ids = {("address", x) for x in s["addresses"]} | {("key", x) for x in s["keys"]}
        near = [a for a in actors if a[0] & ids]
        actors = [a for a in actors if not a[0] & ids]
        actors.append((ids.union(*(a[0] for a in near)), [x for a in near for x in a[1]] + [s]))
    return [a[1] for a in actors]


def named(signs: list) -> dict:
    """{tool: why}. Only marks count: two kinds of mark, or one mark on three kinds of call. Odd patterns never support a name, because audit tools and scripts make them too."""
    out = {}
    for s in (x for x in signs if x["sign"] == "mark of a named tool"):
        kinds = {x["kind"] for x in signs if x.get("tool") == s["tool"]}
        why = ([f"{len(kinds)} kinds of mark: {', '.join(sorted(kinds))}"] if len(kinds) > 1 else []) + ([f"the mark is on {s['records']} calls of {s['kinds_of_call']} kinds"] if s.get("kinds_of_call", 0) >= 3 else [])
        if why:
            out.setdefault(s["tool"], set()).update(why)
    return {k: sorted(v) for k, v in out.items()}


SAY = {"named_tool": "Say 'consistent with' and name the tool, with the records. Naming it is an attribution conclusion, so ask your investigator first.",
       "automated": "Say this actor was automated. A script, a deployment tool or an AI framework could all look like this, so don't say it was AI.",
       "says_what_it_is": "It names itself as a normal deployment or audit tool. Anyone can claim that, so ask whether it was expected.",
       "only_a_mark": "A mark was found without enough to support it. One mark can be faked or left by a harmless program, so don't name the tool.",
       "cant_tell": "Say these logs show no clear sign either way. That doesn't mean a person did it by hand."}


def habits(find, signs: list, began: str | None) -> dict:
    """Was this actor here before? Something that shows up on many days is more likely part of the furniture."""
    ips, keys = sorted({x for s in signs for x in s["addresses"]})[:50], sorted({x for s in signs for x in s["keys"]})
    if not ips or not began:
        return {}
    r = find([{"terms": {"src_ip": ips}}], size=0, aggs={"first": {"min": {"field": "@timestamp"}}, "days": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1d", "min_doc_count": 1}}})["aggregations"]
    first = r["first"].get("value_as_string")
    return {"addresses_first_seen": first, "days_active": len(r["days"]["buckets"]), "new_here": bool(first and when(first) - when(began) > timedelta(hours=24)), **({"keys": keys[:5]} if keys else {})}


def judge(find, signs: list, began: str | None) -> dict:
    tools, marks = named(signs), [s for s in signs if s["sign"] == "mark of a named tool"]
    acts = [s for s in signs if s not in marks]
    own = [p for s in acts for p in s["programs"]]
    said = sorted({m[0].lower() for p in own if (m := DECLARED.search(p))})
    habit = habits(find, signs, began)
    if tools:
        verdict = "named_tool"
    elif acts and said and all(DECLARED.search(p) for p in own) and not habit.get("new_here"):
        verdict = "says_what_it_is"
    else:
        verdict = "automated" if acts else "only_a_mark"
    ips = sorted({x for s in signs for x in s["addresses"]})
    return {"answer": verdict, "users": sorted({u for s in signs for u in s["users"]})[:8], "addresses": ips[:10], **({"more_addresses": len(ips) - 10} if len(ips) > 10 else {}), **habit,
            **({"tools": tools} if tools else {}), **({"says_it_is": ", ".join(said)} if said else {}), **({"look": "It names itself as a normal tool, but it only appeared after the logs began. Check it."} if said and verdict == "automated" and habit.get("new_here") else {}),
            "signs": [{**s, "addresses": s["addresses"][:5]} for s in sorted(signs, key=lambda s: ({"changeable": 0, "medium": 1, "weak": 2}[s["strength"]], s["first"]))[:12]]}


ORDER = ("named_tool", "automated", "says_what_it_is", "only_a_mark")


def automation(find, marks: dict) -> dict:
    look, notes = Look(find, marks), []
    look.tool_marks()
    look.patterns()
    look.moving_keys()
    web = look.speed()
    span = find([], size=0, track_total_hits=True, aggs={"first": {"min": {"field": "@timestamp"}}, "cloud": {"filter": IS_CLOUD}})["aggregations"]
    actors = [judge(find, g, span["first"].get("value_as_string")) for g in group(look.signs)]
    # A tool behind changing addresses leaves its marks on different actors, close in time. Web visitors alone don't count here: strangers scan every site, and two of them are not one intruder.
    loose = [s for a in actors if "tools" not in a for s in a["signs"] if s["sign"] == "mark of a named tool"]
    tools = {k: v for a in actors for k, v in a.get("tools", {}).items()}
    for t in sorted({s["tool"] for s in loose} - set(tools)):
        mine = sorted((s for s in loose if s["tool"] == t), key=lambda s: s["first"])
        if len({s["kind"] for s in mine}) > 1 and not all(s.get("web_only") for s in mine) and when(mine[-1]["first"]) - when(mine[0]["last"]) <= timedelta(hours=24):
            tools[t] = [f"{len({s['kind'] for s in mine})} kinds of mark within a day, from different addresses: {', '.join(sorted({s['kind'] for s in mine}))}"]
    actors.sort(key=lambda a: (ORDER.index(a["answer"]), not a.get("new_here"), a["signs"][0]["first"]))
    answer = "named_tool" if tools else next((a["answer"] for a in actors if a["answer"] != "only_a_mark"), "cant_tell")
    if missing := ([] if span["cloud"]["doc_count"] else ["cloud logs"]) + ([] if web else ["web server logs"]):
        notes.append(f"Not loaded: {' and '.join(missing)}. ARTEX leaves its clearest marks in web logs.")
    if tools and all(s.get("web_only") for a in actors for s in a["signs"] if s.get("tool") in tools):
        notes.append("Every mark is a web request. That shows the tool visited the site, not that it got in or had anything to do with this incident.")
    if look.cut:
        notes.append("Some checks read only their first 5,000 records, so a later burst could be missed. Narrow the time range.")
    for t in sorted({s["tool"] for s in loose} - set(tools)):
        notes.append(f"A mark of {t} was found without enough to support it, so the tool isn't named.")
    if answer in ("automated", "says_what_it_is"):
        notes.append("Most companies run some automation, so this answer alone means little. Read it actor by actor, and look at new ones first.")
    notes.append("An attacker who changes the tool's marks, goes slowly and changes address leaves nothing to find here. Judge them by what they did: cloud_activity.")
    return {"answer": answer, "you_may_say": SAY[answer], "tools": tools, "actors": actors[:15], **({"more_actors": len(actors) - 15} if len(actors) > 15 else {}), "marks_checked": marks["checked"], "notes": notes}


def load_marks() -> dict:
    return json.loads((Path(__file__).parent / "ai_marks.json").read_text())
