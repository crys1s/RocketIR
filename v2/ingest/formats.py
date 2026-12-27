"""Read any text log from a description of its format.

An agent looks at a sample and writes the description once. This code then reads every
line the same way. The description is data, not code: named layouts and RE2 patterns,
which can't hang or run anything, whatever an attacker wrote in the log."""
from __future__ import annotations

import csv
import functools
import gzip
import io
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator
from urllib.parse import unquote_plus
from zoneinfo import ZoneInfo

import ijson
import re2

from groups import add_groups
from ingest import EPOCH, flat, tidy, to_int, to_ip

KINDS = ("jsonl", "json", "csv", "keyvalue", "w3c", "apache", "syslog", "regex", "text")
NUMBERS, ADDRESSES = {"src_port", "dst_port", "event_id", "bytes_in", "bytes_out", "status"}, {"src_ip", "dst_ip"}
TEXTS = {"user", "user_actor", "proc_name", "proc_path", "proc_cmd", "file_path", "sha256", "host_reported", "action", "url", "method", "referrer", "user_agent",
         "service_name", "channel", "provider", "level", "rule_title"}
ALLOWED = {"kind", "log_type", "delimiter", "columns", "pattern", "record_start", "comment", "time", "fields", "explanation"}
LONGEST = 1_000_000
SHORT = {"user", "user_actor", "proc_name", "sha256", "host_reported", "action", "method", "channel", "provider", "level", "rule_title"}
SHORT_MAX = 8000            # OpenSearch refuses a whole record if one of these is longer than 32 KB, and attackers send such things
# Known layouts, so nobody has to write these patterns. Quotes inside a request arrive escaped.
APACHE = (r'^(?:(?P<vhost>[\w.\-]+)(?::(?P<port>\d+))? )?(?P<client>\S+) (?P<ident>\S+) (?P<user>\S+|".*?") \[(?P<when>[^\]]+)\] '
          r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}|-) (?P<bytes>\d+|-)(?: "(?P<referrer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?(?P<rest>.*)$')
SYSLOG = r'^(?:<\d+>)?(?:1 )?(?P<when>\w{3} +\d+ [\d:]{8}|\d{4}-\S+) (?P<host>\S+) (?P<program>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:? (?P<text>.*)$'
PRESETS = {
    "apache": {"pattern": APACHE, "time": {"fields": ["when"], "format": "%d/%b/%Y:%H:%M:%S %z", "timezone": "unknown"},
               "fields": {"src_ip": "client", "user": "user", "method": "method", "url": "url", "status": "status", "bytes_out": "bytes",
                          "referrer": "referrer", "user_agent": "agent", "host_reported": "vhost"}},
    "syslog": {"pattern": SYSLOG, "fields": {"host_reported": "host", "proc_name": "program"}},
    "w3c": {"time": {"fields": ["date", "time"], "format": "%Y-%m-%d %H:%M:%S", "timezone": "UTC"},          # the W3C format is defined as UTC
            "fields": {"src_ip": "c-ip", "dst_ip": "s-ip", "dst_port": "s-port", "user": "cs-username", "method": "cs-method", "url": "url", "status": "sc-status",
                       "bytes_out": "sc-bytes", "bytes_in": "cs-bytes", "user_agent": "cs(User-Agent)", "referrer": "cs(Referer)", "host_reported": "s-computername"}},
}
PAIR = re.compile(r'([A-Za-z_][\w.\-/]*)=("(?:[^"\\]|\\.)*"|[^\s,;]*)')


class BadFormat(Exception):
    pass


DEEPEST, NOT_BRACKETS = 200, bytes(set(range(256)) - set(b'"[]{}'))


class Depth:
    """Refuses JSON nested so deeply that reading it would use up all memory. A few KB of "[[[[" is enough for that."""

    def __init__(self):
        self.depth, self.inside, self.held = 0, False, b""

    def feed(self, b: bytes) -> None:
        b = self.held + b
        self.held = b"\\" if (len(b) - len(b.rstrip(b"\\"))) % 2 else b""           # an escape split between two pieces
        b = (b[:-1] if self.held else b).replace(b"\\\\", b"").replace(b'\\"', b"").translate(None, NOT_BRACKETS)
        parts = b.split(b'"')                                                      # every other part is inside a string
        s, self.inside = b"".join(parts[self.inside::2]).translate(bytes.maketrans(b"{}", b"[]")), self.inside ^ (len(parts) % 2 == 0)
        rounds = 0
        while b"[]" in s and rounds <= DEEPEST:
            s, rounds = s.replace(b"[]", b""), rounds + 1
        if self.depth + rounds + s.count(b"[") > DEEPEST:
            raise BadFormat(f"JSON nested more than {DEEPEST} levels deep. No real log looks like that, so it wasn't read")
        self.depth += s.count(b"[") - s.count(b"]")


def one_json(text):
    """json.loads for one record from a log. ValueError if it can't be read safely."""
    try:
        Depth().feed(text.encode("utf-8", "surrogatepass") if isinstance(text, str) else text)
        return json.loads(text)
    except (BadFormat, RecursionError):
        raise ValueError("nested too deeply")


def compiled(name: str, text):
    if not isinstance(text, str) or len(text) > 4000:
        raise BadFormat(f"{name} must be a pattern of up to 4,000 characters")
    options = re2.Options()
    options.log_errors = False
    options.max_mem = 16 << 20
    try:
        return re2.compile(text, options)
    except re2.error as e:
        raise BadFormat(f"{name} isn't a valid RE2 pattern (no lookaround or back-references): {e}")


@functools.lru_cache(20_000)
def parsed(text: str, layout: str) -> datetime:
    return datetime.strptime(text, layout)


def zone(name: str):
    if name in ("UTC", "Z", "unknown"):
        return timezone.utc
    if m := re.fullmatch(r"([+-])(\d\d):?(\d\d)", name):
        return timezone((1 if m[1] == "+" else -1) * timedelta(hours=int(m[2]), minutes=int(m[3])))
    try:
        return ZoneInfo(name)
    except Exception:
        raise BadFormat(f"Unknown timezone {name!r}. Use UTC, +05:30, a name like America/Chicago, or unknown")


class Format:
    def __init__(self, spec: dict):
        if not isinstance(spec, dict) or (extra := set(spec) - ALLOWED):
            raise BadFormat(f"Unknown settings: {', '.join(sorted(map(str, extra)))}" if isinstance(spec, dict) else "Not a format")
        spec = {k: v for k, v in spec.items() if v is not None}
        self.kind = spec.get("kind")
        if self.kind not in KINDS:
            raise BadFormat(f"kind must be one of {', '.join(KINDS)}")
        preset = PRESETS.get(self.kind, {})
        self.preset_fields = set(preset.get("fields", {})) - set(spec.get("fields") or {})
        spec = {**preset, **spec, "fields": {**preset.get("fields", {}), **(spec.get("fields") or {})} if isinstance(spec.get("fields") or {}, dict) else spec["fields"]}
        self.log_type = str(spec.get("log_type") or "").strip().lower()[:80]
        if not self.log_type:
            raise BadFormat("Say what this is in log_type, such as 'fortigate traffic log'")
        self.delimiter = spec.get("delimiter") or ","
        if not isinstance(self.delimiter, str) or len(self.delimiter) != 1:
            raise BadFormat("delimiter must be one character")
        self.columns, self.comment = spec.get("columns"), spec.get("comment")
        self.pattern = compiled("pattern", spec["pattern"]) if spec.get("pattern") else None
        if self.kind == "regex" and not (self.pattern and self.pattern.groupindex):
            raise BadFormat("regex needs a pattern with named groups, such as (?P<src>\\S+)")
        self.start = compiled("record_start", spec["record_start"]) if spec.get("record_start") else None
        if self.start and self.kind not in ("regex", "keyvalue", "text"):
            raise BadFormat("record_start only works with regex, keyvalue and text")
        self.fields = spec.get("fields") or {}
        known = NUMBERS | ADDRESSES | TEXTS
        if not isinstance(self.fields, dict) or (wrong := set(self.fields) - known):
            raise BadFormat(f"Can't fill {', '.join(sorted(wrong)) if isinstance(self.fields, dict) else 'fields'}. Available: {', '.join(sorted(known))}")
        self.time = spec.get("time")
        if self.time is not None:
            t = self.time
            if not isinstance(t, dict) or not isinstance(t.get("fields"), list) or not t["fields"] or not t.get("format") or not t.get("timezone"):
                raise BadFormat("time needs fields (a list), format and timezone")
            self.zone, self.unknown_zone = zone(t["timezone"]), t["timezone"] == "unknown"
            self.time_format = t["format"]
            self.no_year = "%" in self.time_format and not re.search(r"%[YycxsG]", self.time_format)
            self.year = t.get("year")
            if self.no_year and type(self.year) is not int:
                raise BadFormat("These times have no year. Give time.year, and say in explanation how you know it")
        elif self.kind == "syslog":
            raise BadFormat("syslog needs time: fields [\"when\"], format %b %d %H:%M:%S (with a year) or iso, and a timezone")
        elif self.kind not in ("text",) and not spec.get("explanation"):
            raise BadFormat("No time given. If the records really have none, say so in explanation")

    # ── time ──
    def at(self, row: dict, state: dict) -> tuple[int | None, str | None]:
        text = " ".join(str(row.get(f, "")) for f in self.time["fields"]).strip()
        try:
            if self.time_format in ("epoch_s", "epoch_ms", "epoch_us"):
                us = round(float(text) * {"epoch_s": 1e6, "epoch_ms": 1e3, "epoch_us": 1}[self.time_format])
                return us, "in the log"
            if self.time_format == "iso":
                t = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text))
            elif self.no_year:
                year = state.setdefault("year", self.year)
                t = datetime.strptime(f"{year} {text}", f"%Y {self.time_format}")
                if state.get("last") and t < state["last"] - timedelta(days=180):       # December to January
                    state["year"] += 1
                    t = t.replace(year=state["year"])
                state["last"] = t
            else:
                t = parsed(text, self.time_format)
        except (ValueError, OverflowError):
            return None, None
        basis = "in the log" if t.tzinfo else "assumed UTC" if self.unknown_zone else f"given as {self.time['timezone']}"
        t = t if t.tzinfo else t.replace(tzinfo=self.zone)
        try:
            return (t.astimezone(timezone.utc) - EPOCH) // timedelta(microseconds=1), basis
        except OverflowError:
            return None, None

    # ── records ──
    def records(self, f, tally: dict) -> Iterator[tuple[int, str, dict | None]]:
        """Yield (line number, original text, fields or None if it doesn't fit). Counts every line."""
        def lines():
            for n, line in enumerate(f, 1):
                tally["lines"] += 1
                line = line.rstrip("\r\n")
                if not line.strip():
                    tally["blank"] += 1
                elif self.comment and line.startswith(self.comment) and self.kind != "w3c":
                    tally["comments"] += 1
                else:
                    yield n, line

        if self.kind == "json":
            f.seek(0)
            deep = Depth()
            while piece := f.read(1 << 20):
                deep.feed(piece.encode("utf-8", "surrogatepass"))
            f.seek(0)
            where = None                                  # a list, or {"Records": [...]} and the like; read piece by piece
            try:
                for prefix, event, _ in ijson.parse(f):
                    if event == "start_array" and prefix.count(".") == 0:
                        where = f"{prefix}.item" if prefix else "item"
                        break
                f.seek(0)
                for n, r in enumerate(ijson.items(f, where or "", use_float=True), 1):
                    tally["lines"] += 1
                    yield n, json.dumps(r, ensure_ascii=False), nested(r) if isinstance(r, dict) else None
            except ijson.JSONError as e:
                raise BadFormat(f"The file isn't one JSON document: {str(e)[:200]}")
        elif self.kind == "csv":
            keep: list[str] = []
            def feed():
                for line in f:
                    keep.append(line)
                    yield line
            columns, reader, n = self.columns, csv.reader(feed(), delimiter=self.delimiter), 1
            csv.field_size_limit(LONGEST)
            while True:
                keep.clear()
                try:
                    row = next(reader)
                except StopIteration:
                    return
                except csv.Error:
                    row = None
                text, here, n = "".join(keep).rstrip("\r\n"), n, n + len(keep)
                tally["lines"] += len(keep)
                tally["continued"] += max(0, len(keep) - 1)
                if not text.strip():
                    tally["blank"] += len(keep); tally["continued"] -= max(0, len(keep) - 1)
                elif self.comment and text.startswith(self.comment):
                    tally["comments"] += 1
                elif columns is None:
                    columns = [c.strip() for c in row or []]
                    tally["headers"] += 1
                else:
                    yield here, text, dict(zip(columns, row)) if row is not None and len(row) == len(columns) else None
        elif self.kind == "w3c":
            columns = None
            for n, line in lines():
                if line.startswith("#"):
                    tally["headers"] += 1
                    if line.lower().startswith("#fields:"):
                        columns = line.split(":", 1)[1].split()
                    continue
                cells = line.split("\t") if "\t" in line else line.split(" ")
                yield n, line, web(columns, cells) if columns and len(cells) == len(columns) else None
        else:
            held: list | None = None
            for n, line in lines():
                if self.start and held and not self.start.search(line):
                    if len(held[1]) + len(line) < LONGEST:
                        held[1] += "\n" + line
                        tally["continued"] += 1
                        continue
                if held:
                    yield held[0], held[1], self.one(held[1])
                held = [n, line]
                if not self.start:
                    yield n, line, self.one(line)
                    held = None
            if held:
                yield held[0], held[1], self.one(held[1])

    def one(self, line: str) -> dict | None:
        if self.kind == "text":
            return {}
        if self.kind == "jsonl":
            try:
                r = one_json(line)
            except ValueError:
                return None
            return nested(r) if isinstance(r, dict) else None
        row = {}
        if self.pattern:
            m = self.pattern.search(line)
            if m is None:
                return None
            row = {k: v for k, v in m.groupdict().items() if v is not None}
        if self.kind == "apache":
            parts = row.get("request", "").split(" ")
            if len(parts) >= 2:                                 # scanners send requests that aren't HTTP; those keep only "request"
                row.update(method=parts[0], url=" ".join(parts[1:-1] if len(parts) > 2 and parts[-1].startswith("HTTP/") else parts[1:]))
        if self.kind == "keyvalue":
            pairs = {k: v[1:-1].replace('\\"', '"') if v[:1] == '"' else v for k, v in PAIR.findall(line)}
            if not pairs:
                return None
            row = {**pairs, **row}
        return row

    def documents(self, path: Path, tally: dict) -> Iterator[tuple[int, dict]]:
        state: dict = {}
        with open_log(path) as f:
            for n, text, row in self.records(f, tally):
                tally["records"] += 1
                tally["characters"] += len(text) + 1
                cut = len(text) > LONGEST
                tally["cut"] += cut
                doc = {"source": "other", "log_type": self.log_type, "line_no": n, "message": text[:LONGEST], "raw": text[:LONGEST],
                       "data_type": "other:text" if self.kind == "text" else "other:log"}
                us = None
                if row is not None and self.time:
                    us, basis = self.at(row, state)
                    if us is None:
                        tally["bad_time"] += 1
                    else:
                        tally["assumed"] += basis == "assumed UTC"
                        doc.update({"@timestamp": (EPOCH + timedelta(microseconds=us)).isoformat(), "ts_us": us, "time_desc": "Log time", "time_basis": basis})
                        tally["first"] = min(us, tally["first"]) if tally["first"] is not None else us
                        tally["last"] = max(us, tally["last"]) if tally["last"] is not None else us
                if row is None:
                    tally["unparsed"] += 1
                    doc["data_type"] = "other:unparsed"
                else:
                    doc["log"] = flat(row)
                    for to, name in self.fields.items():
                        v = row.get(name)
                        if v in (None, "", "-"):
                            continue
                        tally["filled"][to] += 1
                        v = to_int(v) if to in NUMBERS else to_ip(v) if to in ADDRESSES else str(v)
                        if v is None:
                            tally["wrong_kind"][to] += 1
                        else:
                            if to in SHORT and len(v) > SHORT_MAX:
                                v = v[:SHORT_MAX]
                                tally["shortened"] += 1
                            doc[to] = v
                    if "url" in doc and "%" in doc["url"]:
                        doc["url_decoded"] = unquote_plus(unquote_plus(doc["url"]))          # twice, because attackers encode twice
                yield n, add_groups(tidy(doc))


def web(columns, cells) -> dict:
    row = {k: v for k, v in zip(columns, cells) if v != "-"}
    if "cs-uri-stem" in row:
        row["url"] = row["cs-uri-stem"] + (f"?{row['cs-uri-query']}" if "cs-uri-query" in row else "")
    return row


class Keep:
    """Which records to load from a file too big to load whole. A record that can't be judged is always kept.

    {"all": [...]}, {"any": [...]}, {"not": {...}}, or {"field": ..., "op": ..., "value": ...}. A field is a shared
    name, one of the log's own (log.x), message, line_no or time."""
    OPS = ("equals", "contains", "matches", "in_network", "at_least", "at_most", "before", "after", "exists")

    def __init__(self, rule: dict):
        self.named, self.seen, self.size = set(), set(), 0
        self.test = self.build(rule, 0)

    def build(self, r, depth):
        self.size += 1
        if not isinstance(r, dict) or depth > 4 or self.size > 100:
            raise BadFormat("keep must be rules, at most 100 of them, 4 deep")
        if set(r) in ({"all"}, {"any"}):
            (how, parts), = r.items()
            if not isinstance(parts, list) or not parts:
                raise BadFormat(f"{how} needs a list of rules")
            tests, join = [self.build(p, depth + 1) for p in parts], all if how == "all" else any
            return lambda d: join(t(d) for t in tests)
        if set(r) == {"not"}:
            inner = self.build(r["not"], depth + 1)
            return lambda d: not inner(d)
        if not {"field", "op"} <= set(r) <= {"field", "op", "value"} or r["op"] not in self.OPS:
            raise BadFormat(f"A keep rule has field, op and value. op is one of {', '.join(self.OPS)}")
        name, op, value = str(r["field"]), r["op"], r.get("value")
        self.named.add(name)
        if (name == "time") != (op in ("before", "after")):
            raise BadFormat("Use before and after with time, and only with time")
        many = value if isinstance(value, list) else [value]
        if op != "exists" and (value is None or not many):
            raise BadFormat(f"{op} needs a value")
        try:
            if op in ("before", "after"):
                t = datetime.fromisoformat(str(value))
                if t.tzinfo is None:
                    raise BadFormat("Give the time with its offset, such as 2026-01-05T10:00:00Z")
                us = (t - EPOCH) // timedelta(microseconds=1)
                check = (lambda v: v < us) if op == "before" else (lambda v: v >= us)
            elif op == "matches":
                p = compiled("keep", value)
                check = lambda v: p.search(str(v)) is not None
            elif op == "in_network":
                nets = [ipaddress.ip_network(str(x), strict=False) for x in many]
                check = lambda v: (ip := to_ip(v)) is not None and any(ipaddress.ip_address(ip) in n for n in nets)
            elif op in ("at_least", "at_most"):
                edge = float(value)
                check = lambda v: (n := number(v)) is not None and (n >= edge if op == "at_least" else n <= edge)
            elif op == "equals":
                wanted = {str(x).lower() for x in many}
                check = lambda v: str(v).lower() in wanted
            elif op == "contains":
                parts = [str(x).lower() for x in many]
                check = lambda v: any(p in str(v).lower() for p in parts)
            else:
                check = lambda v: True
        except (ValueError, TypeError) as e:
            raise BadFormat(f"keep: {op} can't use {value!r} ({e})")

        def leaf(d):
            v = d.get("ts_us") if name == "time" else d.get(name)
            if v is None and "log" in d:
                v = d["log"].get(name.removeprefix("log."))
            if v is None:
                return False
            self.seen.add(name)
            return check(v)
        return leaf

    def wants(self, doc: dict) -> bool:
        if doc["data_type"] == "other:unparsed" or ("time" in self.named and "ts_us" not in doc):
            return True
        return self.test(doc)


def number(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def nested(d: dict, prefix="") -> dict:
    out = {}
    for k, v in d.items():
        k = f"{prefix}{k}".replace(".", "_")
        out.update(nested(v, k + "_") if isinstance(v, dict) and v else {k: v})
    return out


def open_log(path: Path):
    raw = gzip.open(path, "rb") if path.suffix.lower() == ".gz" else open(path, "rb")
    head = raw.read(8192)
    raw.seek(0)
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        encoding = "utf-16"
    elif b"\0" in head:
        raw.close()
        raise BadFormat("This is a binary file. Only text can be read this way; use a tool made for its format")
    else:
        encoding = "utf-8-sig"
    return io.TextIOWrapper(raw, encoding=encoding, errors="replace", newline="")
