"""Prove the real OpenSearch behaves the way the code expects. Safe to rerun; uses its own index."""
import json, os, sys
from pathlib import Path
from opensearchpy import OpenSearch, helpers
import ownquery

INDEX = "rir-selfcheck"
con = lambda user, var: OpenSearch(os.environ["OPENSEARCH_URL"], http_auth=(user, os.environ[var]), verify_certs=False, ssl_show_warn=False)
load, read = con("rir_ingest", "RIR_INGEST_PASS"), con("rir_read", "RIR_READ_PASS")
load.indices.delete(index=INDEX, ignore_unavailable=True)
load.indices.create(index=INDEX, body=json.loads((Path(__file__).parent / "mapping.json").read_text()))
load.indices.put_mapping(index=INDEX, body={"properties": {"log": {"type": "flat_object"}}})          # what a second load does
docs = [{"@timestamp": "2026-01-01T00:00:00.123456+00:00", "image": "DC01.E01", "image_id": "x", "source": "plaso", "event_id": 4688,
         "channel": "Security", "user": "Admin", "proc_name": "CertUtil.exe", "src_ip": "203.0.113.9", "message": "a process was created",
         "proc_cmd": r"C:\Windows\CertUtil.exe -urlcache *odd* " + "A" * 40000, "proc_group": "certutil.exe", "win": {"LogonType": "10", "Long": "B" * 8000}, "raw": "C" * 50000, "provider": "D" * 40000},
        {"@timestamp": "2026-01-02T00:00:00+00:00", "image": "DC01.E01", "image_id": "x", "source": "plaso", "event_id": 1,
         "key_path": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", "proc_cmd": "notepad", "proc_group": "notepad.exe", "line_no": 7, "log": {"srcip": "10.0.0.5"}}]
ok, failed = helpers.bulk(load, [{"_index": INDEX, "_id": str(i), **d} for i, d in enumerate(docs)], raise_on_error=False, refresh=True)
results = [("records load, including very long values", ok == 2 and not failed, failed)]


def hits(q): return sorted(h["_id"] for h in read.search(index=INDEX, body={"query": q})["hits"]["hits"])
def check(name, q, want):
    try: got = hits(q)
    except Exception as e: got = str(e)[:300]
    results.append((name, got == want, got))


w = lambda f, v: {"wildcard": {f: {"value": v, "case_insensitive": True}}}
check("partial match ignores case", w("proc_cmd", r"*\\windows\\certutil.exe -URLCACHE*"), ["0"])
check("a literal * in evidence is matched as written", w("proc_cmd", r"*\*odd\**"), ["0"])
check("registry path", w("key_path", r"*\\CurrentVersion\\Run*"), ["1"])
check("names ignore case", {"terms": {"channel": ["security"]}}, ["0"])
check("user ignores case", {"term": {"user": "admin"}}, ["0"])
check("IP address", {"term": {"src_ip": "203.0.113.9"}}, ["0"])
check("time range", {"range": {"@timestamp": {"gte": "2026-01-01T12:00:00+00:00"}}}, ["1"])
check("record lookup", {"ids": {"values": ["1", "nope"]}}, ["1"])
check("message words", {"match": {"message": {"query": "created process", "operator": "and"}}}, ["0"])
# What an agent may write in run_query: every query and count type, through the same checks the MCP server uses.
for name, q, want in (
        ("bool with must_not", {"bool": {"filter": [{"exists": {"field": "proc_cmd"}}], "must_not": [{"term": {"event_id": 1}}]}}, ["0"]),
        ("should beside a filter", {"bool": {"filter": [{"exists": {"field": "proc_cmd"}}], "should": [{"term": {"event_id": 1}}]}}, ["1"]),
        ("another log's own field", {"term": {"log.srcip": "10.0.0.5"}}, ["1"]), ("event data under win.", {"term": {"win.LogonType": "10"}}, ["0"]), ("event data exists", {"exists": {"field": "win.LogonType"}}, ["0"]),
        ("whole value on a wildcard field", {"term": {"proc_cmd": "NOTEPAD"}}, ["1"]), ("prefix", {"prefix": {"proc_name": {"value": "certu"}}}, ["0"]),
        ("regexp", {"regexp": {"proc_name": {"value": "cert.*exe", "case_insensitive": True}}}, ["0"]), ("fuzzy", {"fuzzy": {"proc_name": {"value": "certutl.exe"}}}, ["0"]),
        ("phrase", {"match_phrase": {"message": "process was"}}, ["0"]), ("phrase prefix", {"match_phrase_prefix": {"message": "process was cre"}}, ["0"]),
        ("multi_match", {"multi_match": {"query": "created", "fields": ["message"]}}, ["0"]), ("address range", {"term": {"src_ip": "203.0.113.0/24"}}, ["0"]),
        ("list of values", {"terms": {"event_id": [1, 2, 3]}}, ["1"]), ("constant_score", {"constant_score": {"filter": {"term": {"event_id": 1}}}}, ["1"])):
    check("own query: " + name, ownquery.Check().query(q), want)
for name, a in (("terms", {"terms": {"field": "user"}}), ("rare_terms on an address", {"rare_terms": {"field": "src_ip"}}), ("filters on win.", {"filters": {"filters": {"x": {"term": {"win.LogonType": "10"}}}}}),
                ("multi_terms", {"multi_terms": {"terms": [{"field": "user"}, {"field": "event_id"}]}}), ("cardinality", {"cardinality": {"field": "proc_name"}}),
                ("date_histogram", {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h"}}), ("auto_date_histogram", {"auto_date_histogram": {"field": "@timestamp", "buckets": 5}}),
                ("range", {"range": {"field": "event_id", "ranges": [{"from": 1}]}}), ("ip_range", {"ip_range": {"field": "src_ip", "ranges": [{"mask": "203.0.113.0/24"}]}}),
                ("filters", {"filters": {"filters": {"x": {"term": {"event_id": 1}}}}}), ("stats", {"stats": {"field": "event_id"}}), ("percentiles", {"percentiles": {"field": "event_id"}})):
    try:
        r = read.search(index=INDEX, body={"size": 0, "query": {"match_all": {}}, "aggs": ownquery.Check().aggs({"n": a})})["aggregations"]["n"]
        good = bool((sum(b["doc_count"] for b in r["buckets"].values()) if isinstance(r.get("buckets"), dict) else r.get("buckets")) or r.get("value") or r.get("count") or r.get("values"))
    except Exception as e: good, r = False, str(e)[:300]
    results.append((f"own counts: {name}", good, r))
try:
    r = read.search(index=INDEX, body={"size": 0, "aggs": {"values": {"terms": {"field": "proc_group", "size": 1000, "order": [{"hosts": "asc"}, {"_count": "asc"}]}, "aggs": {
        "hosts": {"cardinality": {"field": "image_id"}}, "first": {"min": {"field": "@timestamp"}}, "example": {"top_hits": {"size": 1, "_source": ["proc_cmd"]}}}}}})["aggregations"]["values"]["buckets"]
    good = sorted((b["key"], b["hosts"]["value"], b["first"]["value_as_string"][:4], len(b["example"]["hits"]["hits"])) for b in r) == [("certutil.exe", 1, "2026", 1), ("notepad.exe", 1, "2026", 1)]
except Exception as e: good, r = False, str(e)[:300]
results.append(("rare values across hosts", good, r))
try: n = len(list(helpers.scan(read, index=INDEX, query={"query": {"match_all": {}}}, size=1, clear_scroll=False)))
except Exception as e: n = str(e)[:300]
results.append(("the read account can export", n == 2, n))
for name, act in (("write", lambda: read.index(index=INDEX, id="z", body={"image": "z"})), ("delete an index", lambda: read.indices.delete(index=INDEX)),
                  ("read other indices", lambda: read.search(index=".opendistro_security", body={}))):
    try: act(); refused = False
    except Exception as e: refused = getattr(e, "status_code", 0) == 403
    results.append((f"the read account can't {name}", refused, "it was allowed, or failed for another reason"))
if load.indices.exists(index=INDEX): load.indices.delete(index=INDEX)

# The cloud tools, run for real on a small made-up case: a stolen key, a key made from it, a server's credentials used elsewhere, and a burst of dry runs.
CLOUD, rows = INDEX + "-cloud", []
def call(minute, action, second=0, **k):
    rows.append({"@timestamp": f"2026-12-0{k.pop('day', 9)}T10:{minute:02d}:{second:02d}+00:00", "image": "aws/1", "image_id": "c", "source": "other", "cloud_account": "1", "cloud_event_type": "Management", "read_only": "true", "user": "dana", "cloud_key": "AKIA1", "src_ip": "203.0.113.9", "agent_group": "boto3", "user_agent": "Boto3/1.4", "action": action, **k})
call(0, "ListUsers", day=1)
call(1, "CreateAccessKey", read_only="false", cloud_new_key="AKIA2", cloud_target="svc"); call(2, "DeleteAccessKey", read_only="false", cloud_target="AKIA2", cloud_key="AKIA2"); call(3, "CreateTags", read_only="false"); call(8, "ListSecrets", error_code="AccessDenied")
for i in range(70): call(4, ["RunInstances", "CreateVolume", "CreateSnapshot"][i % 3], i % 60, error_code="Client.DryRunOperation")
for i in range(8): call(5, "GetCallerIdentity", i, cloud_key="AKIA3", user="omar", src_ip=f"198.51.100.{i + 1}")
for ip in ("192.0.2.1", "203.0.113.9"): call(6, "GetObject", cloud_role="web", cloud_session="i-0317f6c6b66ae9c40", cloud_key="ASIA1", user="web", src_ip=ip, cloud_target="bucket")
rows += [{"@timestamp": "2026-12-09T10:07:00+00:00", "image": "logs/web", "image_id": "w", "source": "other", "src_ip": "203.0.113.9", "url": "/a", "url_group": "/a", "status": 200, "user_agent": ua, "agent_group": ua.lower()} for ua in ("artex-enrich/1", "x")]
rows[-1]["url"] = "/artex-probe-1.txt"
try:
    import cloudwork
    load.indices.delete(index=CLOUD, ignore_unavailable=True); load.indices.create(index=CLOUD, body=json.loads((Path(__file__).parent / "mapping.json").read_text()))
    helpers.bulk(load, [{"_index": CLOUD, "_id": f"c{i}", **d} for i, d in enumerate(rows)], refresh=True)
except Exception as e: results.append(("cloud records load", False, str(e)[:300]))
find = lambda f, **b: read.search(index=CLOUD, body={"query": {"bool": {"filter": f}}, **b})
def cloud(name, work, want):
    try: got = work()
    except Exception as e: got = str(e)[:300]
    results.append((f"cloud: {name}", got == want, got))
def auto():
    r = cloudwork.automation(find, cloudwork.load_marks()); return r["answer"], sorted({s["sign"] for a in r["actors"] for s in a["signs"]})
cloud("changes, and whether they were undone", lambda: [(x["action"], x.get("undone") not in (None, "not seen")) for x in cloudwork.changes(find, [], 50)[0]][:1], [("CreateAccessKey", True)])
cloud("changes on no list are named", lambda: [x["action"] for x in cloudwork.changes(find, [], 50)[2]["not_sorted"]], ["CreateTags"])
cloud("refused calls", lambda: sum(x["times"] for x in cloudwork.refused(find, [], 50)[0]), 1)
cloud("what is new", lambda: "192.0.2.1" in [x["value"] for x in cloudwork.first_seen(find, [], "2026-12-05T00:00:00+00:00", 200)[0]], True)
cloud("who read files", lambda: sorted((x["address"], x["reads"]) for x in cloudwork.data_reads(find, [], 50)[0]), [("192.0.2.1", 1), ("203.0.113.9", 1)])
cloud("server credentials used elsewhere", lambda: [(x["server"], len(x["why"])) for x in cloudwork.server_keys(find, [])], [("i-0317f6c6b66ae9c40", 2)])
cloud("where a key came from", lambda: [x["using_key"] for x in cloudwork.follow(find, "AKIA2")["came_from"]], ["AKIA1"])
cloud("signs of automation", auto, ("named_tool", ["burst of permission tests", "faster than a person", "mark of a named tool", "one key used from many addresses"]))
if load.indices.exists(index=CLOUD): load.indices.delete(index=CLOUD)
for name, good, detail in results: print("ok  " if good else "FAIL", name, "" if good else f"-> {detail}")
sys.exit(not all(g for _, g, _ in results))
