"""A small HTTP stand-in for OpenSearch, so the real client library is exercised.
It checks documents against mapping.json and evaluates the few query types used here.
It is not OpenSearch: run `sudo docker compose run --rm check` on a real cluster too."""
import difflib, ipaddress, itertools, json, re, threading
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Stub:
    def __init__(self):
        self.docs, self.mapping, self.busy, self.lose, self.refuse = {}, None, 0, 0, None
        self.down, self.partial, self.pages, self.count = False, False, {}, itertools.count()
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): pass
            def reply(self, code, body=None):
                b = json.dumps(body or {}).encode()
                self.send_response(code); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b))); self.end_headers()
                if self.command != "HEAD": self.wfile.write(b)
            def body(self): return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            def do_HEAD(self): self.reply(200 if outer.mapping else 404)
            def do_GET(self):
                if urlsplit(self.path).path.endswith("_mapping"): self.reply(200, {self.path.split("/")[1]: {"mappings": {"properties": outer.mapping}}})
                else: self.reply(200)
            def do_PUT(self): 
                b = json.loads(self.body()); new = b["mappings"]["properties"] if "mappings" in b else b["properties"]
                if any(k in (outer.mapping or {}) and outer.mapping[k] != v for k, v in new.items()): return self.reply(400, {"error": "Cannot update parameter"})
                outer.mapping = {**(outer.mapping or {}), **new}; self.reply(200)
            def do_POST(self):
                body, path = self.body(), self.path.split("?")[0]
                if path.endswith("_bulk"): self.reply(200, outer.bulk(body))
                elif outer.down: self.reply(503, {"error": "down"})
                elif path.endswith("_count"): self.reply(200, {"count": len(outer.find(body))})
                elif path.endswith("_search"):
                    try: self.reply(200, outer.search(json.loads(body), "scroll" in parse_qs(urlsplit(self.path).query)))
                    except (KeyError, ValueError, TypeError, AssertionError, re.error) as e:                # OpenSearch answers 400; it doesn't hang up
                        why = {"type": "parsing_exception", "reason": f"{type(e).__name__}: {e}"[:200]}
                        self.reply(400, {"error": {"root_cause": [why], **why}, "status": 400})
                elif path.endswith("_search/scroll"): self.reply(200, outer.page(json.loads(body)["scroll_id"] if body else parse_qs(urlsplit(self.path).query)["scroll_id"][0]))
                elif path.endswith("_delete_by_query"):
                    for k in outer.find(body): del outer.docs[k]
                    self.reply(200)
                else: self.reply(200)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def near(self, q): return self.docs.items()          # the lab's stand-in narrows this down first

    def find(self, body):
        q = json.loads(body)["query"]
        return [k for k, d in self.docs.items() if self.match(q, k, d)]

    def value(self, field, d):
        top, _, rest = field.partition(".")
        return (d.get(top) or {}).get(rest) if rest else d.get(field)

    def low(self, field, v):
        t = self.mapping[field.split(".")[0]]                              # KeyError: querying an unmapped field
        return str(v).lower() if t.get("normalizer") else v

    def match(self, q, key, d):
        (kind, b), = q.items()
        if kind == "bool":
            assert set(b) <= {"filter", "must", "must_not", "should", "minimum_should_match"}, b
            return (all(self.match(x, key, d) for x in b.get("filter", []) + b.get("must", []))
                    and not any(self.match(x, key, d) for x in b.get("must_not", []))
                    and sum(self.match(x, key, d) for x in b.get("should", [])) >= b.get("minimum_should_match", 0))
        if kind == "ids": return key in b["values"]
        if kind == "match_all": return True
        if kind == "exists": return self.value(b["field"], d) is not None
        if kind == "match_none": return False
        if kind == "constant_score": return self.match(b["filter"], key, d)
        if kind == "multi_match": return any(self.match({"match": {f: {k: v for k, v in b.items() if k in ("query", "operator")}}}, key, d) for f in b["fields"])
        (field, v), = b.items()
        have, t = self.value(field, d), self.mapping[field.split(".")[0]]["type"]
        if kind == "terms": return have is not None and self.low(field, have) in [self.low(field, x) for x in v]
        if kind == "range":
            known = {"gte", "lte", "gt", "lt", "format", "time_zone", "relation", "boost"}
            assert set(v) <= known, v
            order = datetime.fromisoformat if t == "date" else ipaddress.ip_address if t == "ip" else float if t in ("long", "integer") else str
            ends = {k: order(x) for k, x in v.items() if k in ("gte", "lte", "gt", "lt")}                         # a bad bound fails even if nothing has the field
            return have is not None and all({"gte": order(have) >= x, "lte": order(have) <= x, "gt": order(have) > x, "lt": order(have) < x}[k] for k, x in ends.items())
        o = v if isinstance(v, dict) else {}
        v = o.get("value", o.get("query", o.get("wildcard"))) if o else v
        if have is None: return False
        if kind == "term":
            if t == "ip" and "/" in str(v): return ipaddress.ip_address(have) in ipaddress.ip_network(v, strict=False)
            if o.get("case_insensitive"): return str(have).lower() == str(v).lower()
            return str(self.low(field, have)) == str(self.low(field, v))
        if kind in ("match", "match_phrase"):
            if t != "text": return str(self.low(field, have)) == str(self.low(field, v))
            words = lambda s: re.findall(r"[\w.]+", str(s).lower())
            if kind == "match_phrase": return f" {' '.join(words(v))} " in f" {' '.join(words(have))} "
            return (set(words(v)) <= set(words(have))) if str(o.get("operator", "or")).lower() == "and" else bool(set(words(v)) & set(words(have)))
        loose = re.I if o.get("case_insensitive") or self.mapping[field.split(".")[0]].get("normalizer") else 0
        if t == "text": have, loose = " ".join(re.findall(r"[\w.]+", have.lower())), 0                             # matched word by word, below
        whole = [have] if t != "text" else have.split()
        if kind == "wildcard":
            rx = "".join(".*" if p == "*" else "." if p == "?" else re.escape(p[-1]) for p in re.findall(r"\\.|.", v, re.S))
            return any(re.fullmatch(rx, str(x), loose | re.S) for x in whole)
        if kind == "prefix": return any(re.match(re.escape(v), str(x), loose) for x in whole)
        if kind == "regexp": return any(re.fullmatch(v, str(x), loose | re.S) for x in whole)
        if kind == "fuzzy": return any(difflib.SequenceMatcher(None, str(x).lower(), str(v).lower()).ratio() > 0.8 for x in whole)
        raise AssertionError(kind)

    def search(self, body, scroll=False):
        keys = [k for k, d in self.near(body["query"]) if self.match(body["query"], k, d)]
        for s in reversed(body.get("sort") if isinstance(body.get("sort"), list) else []):
            if s == "_doc": continue
            (f, way), = s.items() if isinstance(s, dict) else [(s, "asc")]
            way = way.get("order", "asc") if isinstance(way, dict) else way
            have = [k for k in keys if self.value(f, self.docs[k]) is not None]
            have.sort(key=lambda k: self.value(f, self.docs[k]), reverse=way == "desc")
            keys = have + [k for k in keys if self.value(f, self.docs[k]) is None]
        src = body.get("_source")
        def show(d):
            if isinstance(src, list):
                out = {k: v for k, v in d.items() if k in src}
                for f in src:                                # a dotted name returns the parent object holding just that key
                    if "." in f and self.value(f, d) is not None: out.setdefault(f.split(".")[0], {})[f.split(".", 1)[1]] = self.value(f, d)
                return out
            if isinstance(src, dict): return {k: v for k, v in d.items() if k not in src["excludes"]}
            return d
        size, me = body.get("size", 10), "none"
        shown = keys if scroll else keys[:size]
        hits = [{"_id": k, "_source": show(self.docs[k])} for k in shown]
        if scroll:                                                                 # several exports can run at once, each with its own pages
            me = f"s{next(self.count)}"
            self.pages[me] = [hits[i:i + size] for i in range(size, len(hits), size)] if size else []
        shards = {"total": 1, "successful": 0 if self.partial else 1, "skipped": 0, "failed": int(self.partial)}
        return {"_scroll_id": me, "timed_out": False, "_shards": shards, "hits": {"total": {"value": len(keys)}, "hits": hits[:size]},
                **({"aggregations": self.aggs(body["aggs"], keys)} if "aggs" in body else {})}

    def aggs(self, given, keys):
        out = {}
        for name, a in given.items():
            (kind, b), = [(k, v) for k, v in a.items() if k != "aggs"]
            inner = lambda v: self.aggs(a["aggs"], v) if "aggs" in a else {}
            if kind == "top_hits":
                out[name] = {"hits": {"hits": [{"_id": k, "_source": {f: v for f, v in self.docs[k].items() if f in b["_source"]}} for k in keys[:b["size"]]]}}; continue
            if kind in ("filter", "filters"):
                one = lambda q: {"doc_count": len(v := [k for k in keys if self.match(q, k, self.docs[k])]), **inner(v)}
                out[name] = one(b) if kind == "filter" else {"buckets": {n: one(q) for n, q in b["filters"].items()}}; continue
            fields = [x["field"] for x in b["terms"]] if kind == "multi_terms" else [b["field"]]
            types = [self.mapping[f.split(".")[0]]["type"] for f in fields]
            assert not {"wildcard", "text"} & set(types), b
            values = lambda k: [self.value(f, self.docs[k]) for f in fields]
            if kind in ("min", "max", "sum", "avg", "stats", "value_count", "missing"):
                have = [v for k in keys if (v := values(k)[0]) is not None]
                if kind == "value_count": out[name] = {"value": len(have)}; continue
                if kind == "missing": out[name] = {"doc_count": len(keys) - len(have)}; continue
                if types == ["date"]: out[name] = {"value_as_string": (min if kind == "min" else max)(have)} if have else {"value": None}; continue
                sums = {"count": len(have), "min": min(have, default=None), "max": max(have, default=None), "sum": sum(have), "avg": sum(have) / len(have) if have else None}
                out[name] = sums if kind == "stats" else {"value": sums[kind]}; continue
            groups = {}
            step = str(b.get("fixed_interval") or b.get("calendar_interval") or b.get("interval") or "1h")
            for k in keys:
                if None in (v := values(k)): continue
                v = [self.low(f, x) for f, x in zip(fields, v)]
                if kind in ("date_histogram", "auto_date_histogram"):
                    n = {"minute": "1m", "hour": "1h", "day": "1d", "week": "7d", "1w": "7d", "month": "30d", "1M": "30d"}.get(step, step)
                    secs = int(n[:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[n[-1]]
                    v = [datetime.fromtimestamp(datetime.fromisoformat(v[0]).timestamp() // secs * secs, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")]
                groups.setdefault(tuple(v), []).append(k)
            if kind == "cardinality": out[name] = {"value": len(groups)}; continue
            if skip := set(b) & {"missing", "offset", "time_zone", "ranges"}: raise ValueError(f"this stand-in doesn't know {skip} on {kind}")
            fits = lambda want, v: v in map(str, want) if isinstance(want, list) else re.fullmatch(want, v) is not None
            if "include" in b: groups = {k: v for k, v in groups.items() if fits(b["include"], str(k[0]))}
            if "exclude" in b: groups = {k: v for k, v in groups.items() if not fits(b["exclude"], str(k[0]))}
            assert kind in ("terms", "rare_terms", "date_histogram", "auto_date_histogram", "multi_terms"), kind
            when = kind.endswith("histogram")
            rows = [{"key": list(k) if len(k) > 1 else k[0], **({"key_as_string": k[0]} if when else {"key_as_string": "|".join(map(str, k))} if len(k) > 1 else {}), "doc_count": len(v), **inner(v)} for k, v in groups.items()]
            rows.sort(key=lambda g: g["key_as_string"]) if when else rows.sort(key=lambda g: (-g["doc_count"], str(g["key"])))
            if kind == "rare_terms": rows = sorted((g for g in rows if g["doc_count"] <= b.get("max_doc_count", 1)), key=lambda g: g["doc_count"])
            rows = [g for g in rows if g["doc_count"] >= b.get("min_doc_count", 1)]
            for o in reversed([o] if isinstance(o := b.get("order", []), dict) else o):
                (by, way), = o.items()
                rows.sort(key=lambda g: g["doc_count"] if by == "_count" else str(g["key"]) if by in ("_key", "_term") else (g[by].get("value") or g[by].get("value_as_string") or 0), reverse=way == "desc")
            top = len(rows) if when or kind == "rare_terms" else b.get("size", 10)
            out[name] = {"buckets": rows[:top], **({} if when else {"sum_other_doc_count": sum(g["doc_count"] for g in rows[top:])})}
        return out

    def page(self, me):
        pages = self.pages.get(me, [])
        return {"_scroll_id": me, "timed_out": False, "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
                "hits": {"hits": pages.pop(0) if pages else []}}

    def check(self, d):
        for k, v in d.items():
            t = self.mapping[k]["type"]                      # KeyError: a field missing from the mapping
            if t == "date": datetime.fromisoformat(v)
            elif t in ("long", "integer"): assert type(v) is int, (k, v)
            elif t == "ip": ipaddress.ip_address(v)
            elif t == "wildcard" and self.mapping[k].get("doc_values", True): assert len(v.encode()) <= 32766, k      # OpenSearch 3.5 refuses the whole record
            elif t == "keyword" and self.mapping[k].get("index", True) and len(v.encode("utf-16-le")) // 2 <= self.mapping[k].get("ignore_above", 1 << 31): assert len(v.encode()) <= 32766, k
            elif t == "flat_object": assert all(type(x) is str and len(f"{k}.{k}.{n}={x}".encode()) <= 32766 for n, x in v.items()), k       # name and value count together
            else: assert type(v) is str, (k, v)

    def bulk(self, body):
        lines, items = body.splitlines(), []
        for a, d in zip(lines[::2], lines[1::2]):
            key, d = json.loads(a)["index"]["_id"], json.loads(d)
            if self.busy:
                self.busy -= 1
                items.append({"index": {"_id": key, "status": 429, "error": {"type": "busy"}}}); continue
            if self.refuse and self.refuse(d):
                items.append({"index": {"_id": key, "status": 400, "error": {"type": "mapper_parsing_exception"}}}); continue
            self.check(d)
            old = key in self.docs
            if self.lose: self.lose -= 1
            else: self.docs[key] = d
            items.append({"index": {"_id": key, "status": 200 if old else 201, "result": "updated" if old else "created"}})
        return {"errors": any(i["index"]["status"] >= 300 for i in items), "items": items}
