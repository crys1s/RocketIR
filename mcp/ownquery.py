"""Check a query an agent wrote before it reaches OpenSearch.

The agent writes ordinary OpenSearch query DSL. Only listed query types, options and
fields pass. That does two jobs: nothing can reach outside the case (scripts, lookups
in other indexes), and a misspelled field is an error instead of a silent "0 results"."""
from __future__ import annotations

import difflib
import json
import re
from pathlib import Path

here = Path(__file__).parent
_file = next(p for p in (here / "mapping.json", here.parent / "ingest/mapping.json") if p.exists())
FIELDS = {k: v["type"] for k, v in json.loads(_file.read_text())["mappings"]["properties"].items() if k not in ("raw", "run_id", "image_id")}
EXACT_CASE = sorted(k for k, v in json.loads(_file.read_text())["mappings"]["properties"].items()
                    if k in FIELDS and v["type"] == "keyword" and not v.get("normalizer"))

MAX_CLAUSES, MAX_DEPTH, MAX_VALUES, MAX_BUCKETS = 200, 12, 1000, 200
MAX_PATTERN, MAX_STARS = 1000, 100               # each * and ? costs OpenSearch memory; a few thousand can crash it
RANGE = {"gt", "gte", "lt", "lte", "format", "time_zone", "boost"}
# Query types that name one field, with the options each may carry.
ONE_FIELD = {
    "term": {"value", "case_insensitive", "boost"},
    "wildcard": {"value", "wildcard", "case_insensitive", "boost"},
    "prefix": {"value", "case_insensitive", "boost"},
    "regexp": {"value", "case_insensitive", "flags", "boost"},
    "fuzzy": {"value", "fuzziness", "prefix_length", "max_expansions", "transpositions", "boost"},
    "range": RANGE,
    "match": {"query", "operator", "fuzziness", "minimum_should_match", "boost"},
    "match_phrase": {"query", "slop", "boost"},
    "match_phrase_prefix": {"query", "slop", "max_expansions", "boost"},
}
BUCKETS = {
    "terms": {"field", "size", "order", "missing", "min_doc_count", "include", "exclude"},
    "rare_terms": {"field", "max_doc_count", "include", "exclude"},
    "multi_terms": {"terms", "size", "order", "min_doc_count"},
    "date_histogram": {"field", "calendar_interval", "fixed_interval", "time_zone", "format", "offset", "min_doc_count", "order"},
    "auto_date_histogram": {"field", "buckets", "time_zone", "format"},
    "histogram": {"field", "interval", "min_doc_count", "offset", "order"},
    "range": {"field", "ranges", "keyed"}, "date_range": {"field", "ranges", "keyed", "format", "time_zone"},
    "ip_range": {"field", "ranges", "keyed"}, "missing": {"field"},
}
NUMBERS = {k: {"field", "missing", "precision_threshold", "percents", "format"}
           for k in ("cardinality", "min", "max", "avg", "sum", "stats", "value_count", "percentiles")}


class BadQuery(Exception):
    pass


class Check:
    def __init__(self):
        self.clauses, self.stars, self.channels = 0, 0, set()

    def field(self, name) -> str:
        if not isinstance(name, str):
            raise BadQuery("A field name must be text")
        if name in FIELDS and FIELDS[name] != "flat_object":
            return name
        top, dot, rest = name.partition(".")
        if dot and rest and FIELDS.get(top) == "flat_object" and "*" not in name:
            return name
        close = difflib.get_close_matches(top if dot else name, FIELDS, 3, 0.5)
        raise BadQuery(f"No searchable field {name!r}." + (f" Close: {', '.join(close)}." if close else "")
                       + " Windows event fields are under win., such as win.LogonType; other logs' own fields are under log. See describe_data.")

    def options(self, where, given, allowed) -> dict:
        if not isinstance(given, dict):
            raise BadQuery(f"{where} needs an object")
        if extra := set(given) - allowed:
            raise BadQuery(f"{where} can't use {', '.join(sorted(map(str, extra)))}. Allowed: {', '.join(sorted(allowed))}")
        for k, v in given.items():
            if isinstance(v, dict) and k != "order":
                raise BadQuery(f"{where}: {k} must be a plain value")
        return given

    def many(self, where, v) -> list:
        return [self.query(x, where + 1) for x in (v if isinstance(v, list) else [v])]

    def query(self, q, depth=0) -> dict:
        """Rebuild the query from checked parts, so nothing unchecked is passed on."""
        self.clauses += 1
        if self.clauses > MAX_CLAUSES or depth > MAX_DEPTH:
            raise BadQuery(f"Too large: at most {MAX_CLAUSES} clauses, {MAX_DEPTH} deep. Use one terms clause for a list of values.")
        if not isinstance(q, dict) or len(q) != 1:
            raise BadQuery('Each clause is an object with one query type, such as {"term": {"event_id": 4624}}. Join several with bool.')
        (kind, body), = q.items()
        if kind in ("match_all", "match_none"):
            return {kind: {}}
        if not isinstance(body, dict):
            raise BadQuery(f"{kind} needs an object")
        if kind == "bool":
            parts = {"must", "filter", "should", "must_not"}
            if extra := set(body) - parts - {"minimum_should_match", "boost"}:
                raise BadQuery(f"bool can't use {', '.join(map(str, extra))}")
            out = {k: self.many(depth, v) for k, v in body.items() if k in parts}
            if "should" in out:                    # otherwise "should" is optional next to a filter, and matches everything
                out["minimum_should_match"] = body.get("minimum_should_match", 1)
                if not isinstance(out["minimum_should_match"], (int, str)):
                    raise BadQuery("minimum_should_match must be a number")
            return {"bool": out}
        if kind == "constant_score":
            return {kind: {"filter": self.query(body.get("filter"), depth + 1)}}
        if kind == "exists":
            return {kind: {"field": self.field(self.options(kind, body, {"field"}).get("field"))}}
        if kind == "ids":
            return {kind: {"values": self.values(kind, body.get("values"))}}
        if kind == "multi_match":
            self.options(kind, body, {"query", "fields", "type", "operator"})
            return {kind: {**body, "fields": [self.field(f) for f in self.values(kind, body.get("fields"))]}}
        if kind == "terms":
            if len(body) != 1:
                raise BadQuery("terms takes one field and a list of values")
            (f, v), = body.items()
            v = self.values(kind, v)
            self.note(f, v)
            return {kind: {self.field(f): v}}
        if kind in ONE_FIELD:
            if len(body) != 1:
                raise BadQuery(f"{kind} takes one field. Join several with bool.")
            (f, v), = body.items()
            if isinstance(v, dict):
                self.options(kind, v, ONE_FIELD[kind])
            elif kind == "range" or isinstance(v, list):
                raise BadQuery(f"{kind} on {f} has the wrong kind of value")
            if kind in ("wildcard", "regexp"):
                self.pattern(kind, [v[k] for k in ("value", "wildcard") if k in v] if isinstance(v, dict) else [v])
            if kind == "term":
                self.note(f, [v.get("value") if isinstance(v, dict) else v])
            return {kind: {self.field(f): v}}
        raise BadQuery(f"Query type {kind!r} isn't available. Use: bool, match_all, exists, ids, terms, multi_match, constant_score, "
                       + ", ".join(ONE_FIELD) + ".")

    def pattern(self, kind, given) -> None:
        for v in map(str, given):
            self.stars += len(re.findall(r"[*?+{]", v))
            if len(v) > MAX_PATTERN or self.stars > MAX_STARS:
                raise BadQuery(f"{kind}: at most {MAX_PATTERN} characters in a pattern, and {MAX_STARS} wildcards in the whole query. Search for the most unusual part of the text.")

    def values(self, where, v) -> list:
        if not isinstance(v, list) or not v or any(isinstance(x, (dict, list)) for x in v):
            raise BadQuery(f"{where} needs a list of plain values")
        if len(v) > MAX_VALUES:
            raise BadQuery(f"{where}: at most {MAX_VALUES} values")
        return v

    def note(self, field, values):
        if field == "channel":
            self.channels |= {str(v).lower() for v in values}

    def aggs(self, given, depth=0) -> dict:
        if not isinstance(given, dict) or not given or len(given) > 10 or depth > 3:
            raise BadQuery("aggs needs 1 to 10 named aggregations, at most 4 levels deep")
        out = {}
        for name, a in given.items():
            if not isinstance(a, dict):
                raise BadQuery(f"Aggregation {name!r} needs an object")
            inner = a.get("aggs", a.get("aggregations"))
            kinds = [k for k in a if k not in ("aggs", "aggregations")]
            if len(kinds) != 1:
                raise BadQuery(f"Aggregation {name!r} needs exactly one type")
            kind, body = kinds[0], a[kinds[0]]
            if kind == "filter":
                made = {kind: self.query(body)}
            elif kind == "filters":
                named = self.options_filters(body)
                made = {kind: {"filters": {k: self.query(q) for k, q in named.items()}}}
            elif kind in BUCKETS or kind in NUMBERS:
                made = {kind: self.agg_body(kind, body)}
            else:
                raise BadQuery(f"Aggregation {kind!r} isn't available. Use: filter, filters, {', '.join([*BUCKETS, *NUMBERS])}.")
            if inner is not None:
                if kind in NUMBERS:
                    raise BadQuery(f"{kind} can't hold other aggregations")
                made["aggs"] = self.aggs(inner, depth + 1)
            out[str(name)] = made
        return out

    def options_filters(self, body) -> dict:
        if not isinstance(body, dict) or set(body) != {"filters"} or not isinstance(body["filters"], dict):
            raise BadQuery('filters looks like {"filters": {"name": <query>}}')
        return body["filters"]

    def countable(self, name) -> str:
        name = self.field(name)
        if "." in name:                              # OpenSearch 3.5 answers with an empty or wrong count, and no error
            raise BadQuery(f"OpenSearch can't count by {name}: the answer would be wrong. For values you know, use filters with a term query for each. "
                           "For all values, use export_dataset and count in a script.")
        if FIELDS.get(name) in ("text", "wildcard"):
            use = {"proc_path": "proc_group", "proc_cmd": "cmd_group", "file_path": "file_group", "service_name": "service_group", "url": "url_group", "user_agent": "agent_group"}.get(name)
            raise BadQuery(f"OpenSearch can't count by {name}. " + (f"Count by {use}." if use else "Use export_dataset and count it in a script."))
        return name

    def agg_body(self, kind, body) -> dict:
        body = dict(self.options(kind, body, (BUCKETS | NUMBERS)[kind])) if kind in NUMBERS or kind in BUCKETS else {}
        if kind == "multi_terms":
            t = body.get("terms")
            if not isinstance(t, list) or any(not isinstance(x, dict) or set(x) != {"field"} for x in t):
                raise BadQuery('multi_terms needs "terms": [{"field": ...}, ...]')
            body["terms"] = [{"field": self.countable(x["field"])} for x in t]
        else:
            body["field"] = self.countable(body.get("field"))
        for k, top in (("size", MAX_BUCKETS), ("buckets", MAX_BUCKETS)):
            if k in body and not (type(body[k]) is int and 1 <= body[k] <= top):
                raise BadQuery(f"{k} must be 1 to {top}")
        # With 0, OpenSearch lists values from records the query didn't match, including hosts that aren't ready.
        if "min_doc_count" in body and not (type(body["min_doc_count"]) is int and body["min_doc_count"] >= 1):
            raise BadQuery("min_doc_count must be 1 or more")
        if kind.endswith("histogram"):
            body.setdefault("min_doc_count", 1) if kind != "auto_date_histogram" else None
        return body


def sorting(c: Check, given) -> list:
    out = []
    for s in given or [{"@timestamp": "asc"}]:
        (f, way), = s.items() if isinstance(s, dict) and len(s) == 1 else [(s, "asc")]
        way = way.get("order") if isinstance(way, dict) else way
        if way not in ("asc", "desc"):
            raise BadQuery('sort looks like [{"@timestamp": "desc"}]')
        if FIELDS.get(c.field(f)) in ("text", "wildcard") or "." in f:
            raise BadQuery(f"OpenSearch can't sort by {f}")
        out.append({f: {"order": way, "missing": "_last"}})
    return out


def guide() -> str:
    by = {}
    for k, t in FIELDS.items():
        by.setdefault(t, []).append(k)
    return "; ".join(f"{t}: {', '.join(v)}" for t, v in by.items())
