#!/usr/bin/env python3
"""Random AWS and web cases, to see how often the attack tool check is wrong:  python3 lab/cloud_random.py [first seed] [how many]

Harmless: offices, Terraform, audit tools, inventory jobs, build services that change address, and stray marks from strangers. No tool may be named.
Attacks:  an ARTEX-style framework that hides its marks, its speed or its address in turn.
Needs the packages in mcp/requirements.txt. Seeds from 100000 are held back: look at them only to score a finished change, and never tune to them."""
import collections, json, random, sys
from datetime import timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(HERE / x) for x in ("ingest", "ingest/tests", "mcp", "lab")]
import cloud_cases as cc, cloudtrail, cloudwork
from opensearchpy import OpenSearch
from stub import Stub

HELD_BACK = 100_000
MAP = json.loads((HERE / "ingest/mapping.json").read_text())["mappings"]["properties"]


def look(events, web=()):
    s, r = Stub(), cloudtrail.Reading()
    s.mapping = MAP
    for i, e in enumerate(events): s.docs[str(i)] = cloudtrail.finish(r.document(e, "{}", "f", i))
    for j, (t, ip, path, code, ua) in enumerate(web): s.docs[f"w{j}"] = {"@timestamp": t.isoformat(), "src_ip": ip, "url": path, "url_group": path, "status": code, "user_agent": ua, "agent_group": ua.lower(), "source": "other"}
    o = OpenSearch(s.url)
    try: return cloudwork.automation(lambda f, **b: o.search(index="x", body={"query": {"bool": {"filter": f}}, **b}), cloudwork.load_marks())
    finally: s.server.shutdown(); s.server.server_close()


def harmless(seed):
    r, a = random.Random(seed), cc.Aws(seed); a.office(r.choice([2, 4]), r.randrange(60, 160)); t = cc.DAY + timedelta(days=1, hours=r.randrange(24))
    a.terraform(t, r.randrange(100, 700), r.choice([5, 15, 30])); ip = r.choice([cc.CI, cc.OFFICE])
    if r.random() < .7:
        ua, gap = r.choice(["Prowler/5", "Boto3/1.40 python", "aws-cli/2", "ScoutSuite/5.14"]), r.choice([2, 6])
        for i in range(r.randrange(50, 250)): a.call(t + timedelta(seconds=i // gap), None, "ASIAAUD", r.choice(["ListUsers", "GetBucketPolicy", "DescribeTrails", "ListKeys", "GetAccountSummary"]), "iam", ip, ua, "security-audit", "x", error="AccessDenied" if r.random() < .25 else None)
    if r.random() < .6:
        for i in range(r.randrange(25, 60)): a.call(t + timedelta(minutes=5, seconds=i), None, "ASIAINV", "DescribeInstanceAttribute", "ec2", ip, "Boto3/1.38", "inventory", "n", ask={"instanceId": f"i-{i}", "attribute": "userData"})
    if r.random() < .5:
        for u in ("dana", "omar", "priya"): a.call(t + timedelta(minutes=7, seconds=r.randrange(300)), u, f"AKIA{u}", "GetCallerIdentity", "sts", cc.OFFICE)
    if r.random() < .4:                                                                  # a build service with one long-lived key and rented machines
        for i in range(r.randrange(8, 30)): a.call(t + timedelta(minutes=i * 2), "github", "AKIAGITHUB", r.choice(["GetCallerIdentity", "UpdateFunctionCode20150331v2"]), "lambda", f"20.55.{r.randrange(250)}.{r.randrange(1, 250)}", "aws-sdk-js/3")
    if r.random() < .2:                                                                  # someone's planned dry runs
        for i in range(r.randrange(4, 14)): a.call(t + timedelta(minutes=i), "omar", "AKIAOMAR0001", r.choice(["RunInstances", "CreateVolume"]), "ec2", cc.OFFICE, error="Client.DryRunOperation", ask={"dryRun": True})
    web = cc.visitors(r, 150)
    for ua, path in (("norma/0.4", "/"), ("Mozilla/5.0", "/uploads/artex-probe-55555.txt")):                                         # stray marks, from strangers or from the company's own address
        if r.random() < (.6 if path == "/" else .1): web.append((t + timedelta(days=r.choice([0, 2]), minutes=6), r.choice([ip, "203.0.113.9", "192.0.2.77"]), path, 200, ua))
    left = [{x[1] for x in web if x[4].startswith("norma")}, {x[1] for x in web if "artex-probe" in x[2]}]
    return look(a.events, web), bool(left[0] & left[1])                                   # one stranger who left both really is consistent with the tool


def attack(seed, hide):
    a = cc.Aws(seed); a.office(2, 100); r, t, gap, ua = a.r, cc.DAY + timedelta(days=1, hours=r_hour(seed)), 60 if "slow" in hide else 1, "python-requests/2.32"
    ip = lambda: f"185.220.101.{r.randrange(1, 250)}" if "proxies" in hide else cc.BAD
    for i, w in enumerate(["dana", "omar", "priya"]): a.call(t + timedelta(seconds=i * gap * 3), w, f"AKIA{w.upper()}0001", "GetCallerIdentity", "sts", ip(), ua)
    for i in range(27): a.call(t + timedelta(seconds=30 + i * gap), "dana", "AKIADANA0001", ["RunInstances", "CreateSnapshot", "CreateVolume"][i % 3], "ec2", ip(), ua, error="Client.DryRunOperation", ask={"dryRun": True})
    a.call(t + timedelta(minutes=40), "dana", "AKIADANA0001", "CreateUser", "iam", ip(), ua, ask={"userName": "svc-sync-10422" if "renamed" in hide else "ArtexProbe-10422"})
    web = cc.visitors(r, 150) + [(t + timedelta(seconds=i * gap / 4), ip(), f"/x{i}", 404, "Go-http-client/1.1") for i in range(200)]
    return look(a.events, web + [(t - timedelta(minutes=1), ip(), "/", 200, "Mozilla/5.0" if "renamed" in hide else "artex-enrich/1.0"), (t, ip(), "/up/" + ("a.txt" if "renamed" in hide else "artex-probe-10421.txt"), 200, ua)])


def r_hour(seed): return random.Random(seed).randrange(24)


def caught(x) -> bool:
    """Is the attacker on the list as an actor of its own, not mixed with the office or the deployment role?"""
    return any(i.startswith("185.220.") for a in x["actors"] for i in a["addresses"])


HIDING = ((), ("renamed",), ("slow",), ("proxies",), ("renamed", "slow"), ("renamed", "proxies"), ("renamed", "slow", "proxies"))


def main(start=0, count=40):
    said, wrong, mixed = collections.Counter(), [], 0
    for seed in range(start, start + count):
        x, both = harmless(seed); said[x["answer"]] += 1
        if x["tools"]: (wrong.append((seed, x["tools"])) if not both else None); mixed += both and any("web request" in n for n in x["notes"])
    print(f"{count} harmless cases: {len(wrong)} named a tool wrongly {wrong[:3]}; {mixed} had one visitor who left two real marks, which the check must report as web visits only. Answers: {dict(said)}")
    for hide in HIDING:
        c, seen, n = collections.Counter(), 0, max(3, count // 10)
        for seed in range(start, start + n): x = attack(seed, hide); c[x["answer"]] += 1; seen += caught(x)
        print(f"attacker hides {' and '.join(hide) or 'nothing'}: listed as an actor in {seen} of {n}. Answers: {dict(c)}")
    return len(wrong)


if __name__ == "__main__":
    sys.exit(bool(main(*map(int, sys.argv[1:3]))))
