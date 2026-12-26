"""A small HTTP stand-in for OpenSearch, so the real client library is exercised.
It checks documents against mapping.json and evaluates the few query types used here.
It is not OpenSearch: run `docker compose run --rm check` on a real cluster too."""
import fnmatch, ipaddress, json, re, threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Stub:
    def __init__(self):
        self.docs, self.mapping, self.busy, self.lose, self.refuse = {}, None, 0, 0, None
        self.down, self.partial, self.pages = False, False, []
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
            def do_PUT(self): 
                b = json.loads(self.body()); new = b["mappings"]["properties"] if "mappings" in b else b["properties"]
                outer.mapping = {**(outer.mapping or {}), **new}; self.reply(200)
            def do_POST(self):
                body, path = self.body(), self.path.split("?")[0]
                if path.endswith("_bulk"): self.reply(200, outer.bulk(body))
                elif outer.down: self.reply(503, {"error": "down"})
                elif path.endswith("_count"): self.reply(200, {"count": len(outer.find(body))})
                elif path.endswith("_search"): self.reply(200, outer.search(json.loads(body)))
                elif path.endswith("_search/scroll"): self.reply(200, outer.page())
                elif path.endswith("_delete_by_query"):
                    for k in outer.find(body): del outer.docs[k]
                    self.reply(200)
                else: self.reply(200)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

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
        (field, v), = b.items()
        have = self.value(field, d)
        if isinstance(v, dict) and "value" in v and kind == "term": v = v["value"]
        if kind == "term": return have is not None and self.low(field, have) == self.low(field, v)
        if kind == "terms": return have is not None and self.low(field, have) in [self.low(field, x) for x in v]
        if kind == "range":
            t = datetime.fromisoformat
            return have is not None and all({"gte": t(have) >= t(x), "lte": t(have) <= t(x), "gt": t(have) > t(x), "lt": t(have) < t(x)}[k] for k, x in v.items())
        if kind == "match":
            assert self.mapping[field]["type"] == "text"
            words = lambda s: set(re.findall(r"[\w.]+", s.lower()))
            return have is not None and words(v["query"]) <= words(have)
        if kind == "wildcard":
            assert self.mapping[field]["type"] in ("wildcard", "keyword"), field
            rx = "".join(".*" if p == "*" else "." if p == "?" else re.escape(p[-1]) for p in re.findall(r"\\.|.", v["value"], re.S))
            return have is not None and re.fullmatch(rx, have, re.I | re.S) is not None
        raise AssertionError(kind)

    def search(self, body):
        keys = [k for k, d in self.docs.items() if self.match(body["query"], k, d)]
        if body.get("sort") and body["sort"] != ["_doc"] and body["sort"] != "_doc":
            keys.sort(key=lambda k: self.docs[k].get("@timestamp", "9"))
        src = body.get("_source")
        def show(d):
            if isinstance(src, list):
                out = {k: v for k, v in d.items() if k in src}
                for f in src:                                # a dotted name returns the parent object holding just that key
                    if "." in f and self.value(f, d) is not None: out.setdefault(f.split(".")[0], {})[f.split(".", 1)[1]] = self.value(f, d)
                return out
            if isinstance(src, dict): return {k: v for k, v in d.items() if k not in src["excludes"]}
            return d
        hits = [{"_id": k, "_source": show(self.docs[k])} for k in keys]
        size = body.get("size", 2000)
        self.pages = [hits[i:i + size] for i in range(size, len(hits), size)] if size else []
        shards = {"total": 1, "successful": 0 if self.partial else 1, "skipped": 0, "failed": int(self.partial)}
        return {"_scroll_id": "s", "timed_out": False, "_shards": shards, "hits": {"total": {"value": len(hits)}, "hits": hits[:size]},
                **({"aggregations": self.aggs(body["aggs"], keys)} if "aggs" in body else {})}

    def aggs(self, given, keys):
        out = {}
        for name, a in given.items():
            (kind, b), = [(k, v) for k, v in a.items() if k != "aggs"]
            if kind == "top_hits":
                out[name] = {"hits": {"hits": [{"_id": k, "_source": {f: v for f, v in self.docs[k].items() if f in b["_source"]}} for k in keys[:b["size"]]]}}; continue
            if kind in ("min", "max"):
                times = [v for k in keys if (v := self.value(b["field"], self.docs[k]))]
                out[name] = {"value_as_string": (min if kind == "min" else max)(times)} if times else {"value": None}; continue
            assert self.mapping[b["field"].split(".")[0]]["type"] not in ("wildcard", "text"), b
            groups = {}
            for k in keys:
                if (v := self.value(b["field"], self.docs[k])) is not None:
                    v = self.low(b["field"], v)
                    groups.setdefault(v[:13] if kind == "date_histogram" else v, []).append(k)
            if kind == "cardinality": out[name] = {"value": len(groups)}; continue
            assert kind in ("terms", "rare_terms", "date_histogram"), kind
            rows = [{"key": k, "doc_count": len(v), **(self.aggs(a["aggs"], v) if "aggs" in a else {})} for k, v in groups.items()]
            rows.sort(key=lambda g: -g["doc_count"])
            if kind == "rare_terms": rows = [g for g in rows if g["doc_count"] <= b.get("max_doc_count", 1)]
            for o in reversed([o] if isinstance(o := b.get("order", []), dict) else o):
                (by, way), = o.items()
                rows.sort(key=lambda g: g["doc_count"] if by == "_count" else g[by]["value"], reverse=way == "desc")
            out[name] = {"buckets": rows[:b.get("size", 10)]}
        return out

    def page(self):
        return {"_scroll_id": "s", "timed_out": False, "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
                "hits": {"hits": self.pages.pop(0) if self.pages else []}}

    def check(self, d):
        for k, v in d.items():
            t = self.mapping[k]["type"]                      # KeyError: a field missing from the mapping
            if t == "date": datetime.fromisoformat(v)
            elif t in ("long", "integer"): assert type(v) is int, (k, v)
            elif t == "ip": ipaddress.ip_address(v)
            elif t == "flat_object": assert all(type(x) is str and len(x.encode()) <= 32766 for x in v.values()), k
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
