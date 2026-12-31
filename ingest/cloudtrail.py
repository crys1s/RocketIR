"""Read AWS CloudTrail files someone shared, and say what is missing from them.

Takes a folder in any layout: S3 log files (.json or .json.gz), output of `aws cloudtrail lookup-events`, and one record
per line. Digest files in the same folder are used to check the logs. Nothing here talks to AWS or needs a key to it."""
from __future__ import annotations

import base64
import collections
import gzip
import hashlib
import io
import json
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import ijson

import exports
from formats import SHORT_MAX, BadFormat, Depth, nested, one_json
from groups import add_groups
from ingest import doc_id, flat, tidy, to_ip

LOG_TYPE = "aws cloudtrail"
LONGEST, BIGGEST = 1_000_000, 2_000_000_000                 # one record; one file, unpacked
SMALL = 64 << 20                                            # digest and key files are read whole, so they must be small
SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")          # marks a SHA-256 hash inside an RSA signature
FIELDS = ("user", "action", "provider", "src_ip", "user_agent", "cloud_account", "cloud_region", "cloud_identity", "cloud_key", "cloud_new_key", "cloud_role",
          "cloud_session", "cloud_via", "cloud_event_id", "cloud_request_id", "cloud_event_type", "error_code", "mfa", "read_only", "cloud_target", "cloud_behind")


class Hashing(io.RawIOBase):
    """Passes bytes through while hashing them, so a file is read once. CloudTrail's digests hash the unpacked bytes."""

    def __init__(self, f, json_text=True):
        self.f, self.sha, self.size, self.deep = f, hashlib.sha256(), 0, Depth() if json_text else None

    def readable(self):
        return True

    def readinto(self, into):
        b = self.read(len(into))
        into[:len(b)] = b
        return len(b)

    def read(self, n=-1):
        if n == 0:                                              # ijson asks for nothing, to see what type it gets
            return b""
        b = self.f.read(n if n and n > 0 else 1 << 20)
        self.sha.update(b)
        if self.deep:
            self.deep.feed(b)
        self.size += len(b)
        if self.size > BIGGEST:
            raise BadFormat("Over 2 GB unpacked, which no CloudTrail file is")
        return b


def is_csv(name: str) -> bool:
    return name.lower().removesuffix(".gz").endswith((".csv", ".tsv"))


def unpacked(path: Path):
    with open(path, "rb") as f:
        packed = f.read(2) == b"\x1f\x8b"
    return gzip.open(path, "rb") if packed else open(path, "rb")


LISTS = ("Records", "Events", "records", "value", "entries", "events", "results", "hits.hits", "")                       # names a list of records goes by; "" is a bare list


def what(path: Path, marks: tuple) -> tuple[str, str | None]:
    """(records, where they are) | (lines, None) | (csv, yaml or stamped, None) | (digest, None) | (keys, None). Judged by content, never by name.
    marks are names that only a record of this kind has at its top level."""
    try:
        with unpacked(path) as f:
            start = f.read(1 << 16).removeprefix(b"\xef\xbb\xbf")
            if not start.strip():
                return "empty", None
            if start.lstrip()[:1] not in b"{[":
                return exports.sniff(start), None
            marks = (*marks, *exports.MARKS)
            line, more = start.split(b"\n", 1) if b"\n" in start else (start, b"")
            try:
                if more.strip() and isinstance(one := one_json(line), dict) and any(k in one for k in marks):
                    return "lines", None
            except ValueError:
                pass
            f.seek(0)
            for prefix, event, value in ijson.parse(Hashing(f)):
                if event == "map_key" and prefix == "" and value == "digestS3Object":
                    return "digest", None
                if event == "map_key" and prefix == "" and value in marks:
                    return "records", ""                                    # a single record, or several one after another
                if event == "start_array" and (prefix in LISTS or "." not in prefix):
                    if prefix == "PublicKeyList":
                        return "keys", None
                    if prefix == "logFiles":
                        return "digest", None
                    if prefix in LISTS:
                        return "records", f"{prefix}.item" if prefix else "item"
    except (ijson.JSONError, OSError, EOFError, zlib.error) as e:
        raise BadFormat(f"Starts like JSON, but breaks off or is damaged: {str(e).splitlines()[0][:120]}")
    raise BadFormat("Sound JSON, but no records of this kind in it")


def raw_records(path: Path, kind: str, where: str | None, seen: dict, open_up) -> Iterator[tuple[int, dict | None]]:
    """(position, record), or None for one that open_up can't use. seen gets the hash of the unpacked file."""
    try:
        with unpacked(path) as f:
            h = Hashing(f, json_text=kind not in exports.ROWS)
            if kind in exports.ROWS:
                for n, r in exports.ROWS[kind](h):
                    yield n, open_up(r)
            elif kind == "records":
                for n, r in enumerate(ijson.items(h, where, use_float=True, multiple_values=where == ""), 1):
                    yield n, open_up(r)
            else:
                for n, line in enumerate(io.BufferedReader(h, 1 << 20), 1):
                    if line.strip():
                        try:
                            yield n, open_up(one_json(line))
                        except ValueError:
                            yield n, None
            while h.read(1 << 20):
                pass
            seen.update(sha=h.sha.hexdigest(), bytes=h.size)
    except (ijson.JSONError, OSError, EOFError, zlib.error) as e:
        raise BadFormat(f"Damaged part way through: {str(e).splitlines()[0][:120]}")


def when(text) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(text))
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)            # cloud log times are UTC
    except ValueError:
        return None


def of(d, *path):
    """A value deep in a record, or None. An attacker can shape parts of a record, so nothing is assumed."""
    for k in path:
        d = d.get(k) if isinstance(d, dict) else None
    return d if isinstance(d, (str, int, bool)) else None


def account(r: dict) -> str:
    a = str(of(r, "recipientAccountId") or of(r, "userIdentity", "accountId") or "")
    return a if a.isdigit() and len(a) == 12 else "unknown"


# What a call acted on, best name first. userName comes before policyArn because the user is who gained something.
TARGETS = ("userName", "roleArn", "roleName", "groupName", "functionName", "trailName", "bucketName", "secretId", "instanceId", "snapshotId", "imageId",
           "dBSnapshotIdentifier", "dBInstanceIdentifier", "logGroupName", "modelId", "name", "policyArn", "keyId")


def target(r: dict) -> str | None:
    ask, action = r.get("requestParameters"), of(r, "eventName")
    if action in ("DeleteAccessKey", "UpdateAccessKey"):
        return of(ask, "accessKeyId")
    found = next((str(v) for k in TARGETS if (v := of(ask, k))), None) or of(r, "responseElements", "accessKey", "userName") \
        or next((str(v) for k in TARGETS if (v := of(r, "responseElements", k))), None)          # CreateSnapshot learns its ID from the answer
    for d in (ask, r.get("responseElements")):                                # servers come as a list
        items = ((d.get("instancesSet") or {}) if isinstance(d, dict) else {})
        items = items.get("items") if isinstance(items, dict) else None
        if not found and isinstance(items, list) and items:
            found = of(items[0], "instanceId")
    return found


def document(r: dict, text: str, path_label: str, n: int) -> dict:
    who, issuer = r.get("userIdentity") or {}, of(r, "userIdentity", "sessionContext", "sessionIssuer", "arn")
    arn = str(of(who, "arn") or "")
    session = arn.rsplit("/", 1)[1] if ":assumed-role/" in arn else None
    source, ip = of(r, "sourceIPAddress"), to_ip(of(r, "sourceIPAddress"))
    new = r.get("responseElements")
    t, mfa, ro = when(r["eventTime"]), of(who, "sessionContext", "attributes", "mfaAuthenticated"), of(r, "readOnly")
    if mfa is None:
        mfa = {"Yes": "true", "No": "false"}.get(of(r, "additionalEventData", "MFAUsed"))
    name = of(who, "userName") or of(who, "sessionContext", "sessionIssuer", "userName") or ("root" if of(who, "type") == "Root" else None) \
        or of(who, "invokedBy") or of(who, "principalId")
    return {**base(t, text, path_label, n, LOG_TYPE, "aws:cloudtrail"), "user": name, "action": of(r, "eventName"), "provider": of(r, "eventSource"), "src_ip": ip, "user_agent": of(r, "userAgent"),
           "cloud_account": account(r), "cloud_region": of(r, "awsRegion"), "cloud_identity": arn or of(who, "principalId"), "cloud_key": of(who, "accessKeyId"),
           "cloud_new_key": of(new, "credentials", "accessKeyId") or of(new, "accessKey", "accessKeyId"),
           "cloud_role": issuer, "cloud_session": session, "cloud_via": of(who, "invokedBy") or (source if source and not ip else None),
           "cloud_target": target(r), "cloud_event_id": of(r, "eventID"), "cloud_request_id": of(r, "requestID"), "cloud_event_type": of(r, "eventCategory") or ("Data" if of(r, "managementEvent") is False else "Management"),
           "error_code": of(r, "errorCode"), "mfa": None if mfa is None else str(mfa).lower(), "read_only": None if ro is None else str(ro).lower(),
           "log": flat(nested(r))}


def base(t: datetime, text: str, path_label: str, n: int, log_type: str, data_type: str) -> dict:
    return {"source": "other", "log_type": log_type, "data_type": data_type, "line_no": n, "source_path": path_label, "message": text[:LONGEST], "raw": text[:LONGEST],
            "@timestamp": t.astimezone(timezone.utc).isoformat(), "ts_us": int(t.timestamp()) * 1_000_000 + t.microsecond, "time_desc": "API call", "time_basis": "in the log"}


def finish(doc: dict) -> dict:
    for k, v in doc.items():
        if k not in ("message", "raw", "log", "line_no", "ts_us") and v is not None:
            doc[k] = str(v)[:SHORT_MAX]
    return add_groups(tidy(doc))


class Reading:
    """One pass over a folder. The same pass is run to measure, and again to load, so both see the same records.
    Written for AWS. clouds.py changes the parts that differ for Azure and Google Cloud."""
    cloud, name, log_type, marks = "aws", "CloudTrail", LOG_TYPE, ("eventID", "eventVersion")

    def __init__(self):
        self.files, self.skipped, self.digests, self.keys, self.known = {}, {}, {}, {}, {}
        self.accounts, self.records, self.repeats, self.conflicts, self.unread, self.text, self.stopped = {}, 0, 0, 0, 0, 0, False
        self.forms, self.twice, self.why = collections.Counter(), 0, collections.Counter()

    def usable(self, r) -> dict | None:
        """The record itself, or None. lookup-events wraps each record in a text field."""
        if isinstance(r, dict) and isinstance(r.get("CloudTrailEvent"), str):
            try:
                r = one_json(r["CloudTrailEvent"])
            except ValueError:
                return None
        if isinstance(r, dict) and "eventTime" not in r and "eventName" in r and when(r.get("@timestamp")):       # Logstash renames the time
            r = {**r, "eventTime": r["@timestamp"]}
        return r if isinstance(r, dict) and when(r.get("eventTime")) and (of(r, "eventID") or of(r, "eventName")) else None

    rewritten = staticmethod(exports.to_aws)

    def take(self, r) -> tuple[dict, str | None, object] | None:
        """(the record under the cloud's own names, which tool rewrote it, the row as that tool wrote it). A record that was only wrapped comes out unchanged."""
        for _ in range(4):                                               # one wrapper can hold another, such as EventBridge inside Splunk
            if good := self.usable(r):
                return good, None, None
            if not (got := exports.unwrap(r)):
                break
            form, r = got
            self.forms[f"in {form}"] += 1
        got = self.rewritten(r) if isinstance(r, dict) else None
        if got and (good := self.usable(got[1])):
            self.forms[got[0]] += 1
            return good, got[0], r
        if isinstance(r, dict) and (reason := exports.why_not(r)):
            self.why[reason] += 1
        return None

    account = staticmethod(account)
    document = staticmethod(document)

    def event_id(self, r: dict) -> str | None:
        return of(r, "eventID")                                          # records from before 2013 have none, so their content decides

    def group(self, d: dict) -> str:
        return d.get("cloud_region", "unknown")

    def label(self, acct: str) -> str:
        return f"{self.cloud}/{acct}"

    def go(self, files: list[tuple[str, Path]], until=None) -> Iterator[tuple[str, dict]]:
        """Yield (account label, document) for each different event."""
        tables, anywhere = any(is_csv(n) for n, _ in files), set()
        for name, path in sorted(files, key=lambda f: is_csv(f[0])):          # the cloud's own files first, so theirs is the version kept
            if until and until():
                self.stopped = True
                return
            try:
                kind, where = what(path, self.marks)
                if kind in ("digest", "keys"):
                    self.side_file(name, path, kind)
                    continue
                info = self.files[name] = {"accounts": set(), "records": 0}
                if kind == "empty":
                    continue
                for n, r in raw_records(path, kind, where, info, self.take):
                    info["records"] += 1
                    self.records += 1
                    if r is None:
                        self.unread += 1
                        info["unread"] = info.get("unread", 0) + 1
                        continue
                    r, form, row = r
                    text = json.dumps(row if form else r, ensure_ascii=False, default=str)              # what the investigator checks is what the file says
                    acct, mark = self.account(r), hashlib.blake2b(json.dumps(r, sort_keys=True, default=str).encode("utf-8", "surrogatepass"), digest_size=8).digest()
                    info["accounts"].add(acct)
                    ident = str(self.event_id(r) or mark.hex())
                    key = hashlib.blake2b(f"{acct} {ident}".encode("utf-8", "surrogatepass"), digest_size=12).digest()
                    if key in self.known and mark in self.known[key]:
                        self.repeats += 1
                        continue
                    alone = hash((self.cloud, ident)) if tables and self.event_id(r) else None
                    if form and (key in self.known or alone in anywhere) and self.event_id(r):       # another tool's version of an event we already have. A console CSV doesn't say which account
                        self.twice += 1
                        continue
                    if alone is not None and not form:
                        anywhere.add(alone)
                    twin = key in self.known                              # same ID, different content: keep both and say so
                    self.known[key] = self.known.get(key, ()) + (mark,)
                    self.conflicts += twin
                    self.text += len(text)
                    try:
                        doc = finish({**self.document(r, text, name, n), **({"cloud_conflict": "true"} if twin else {}), **({"cloud_export": form} if form else {})})
                    except (TypeError, ValueError, KeyError, AttributeError, OverflowError):               # one odd record must not stop the rest; it is counted and reported
                        self.unread, info["unread"] = self.unread + 1, info.get("unread", 0) + 1
                        continue
                    self.note(acct, doc)
                    yield self.label(acct), {**doc, "_id": doc_id(self.cloud, acct, ident, mark.hex())}
                if info["records"] and info.get("unread") == info["records"]:          # another kind of log in the same folder
                    self.records, self.unread = self.records - info["records"], self.unread - info["records"]
                    raise BadFormat(self.why.most_common(1)[0][0] if self.why else f"Sound file, but no {self.name} records in it")
            except BadFormat as e:
                self.files.pop(name, None)
                self.skipped[name] = str(e)

    def export_notes(self) -> list[str]:
        """What to know about records that came through another tool."""
        out = []
        if rough := {k: n for k, n in self.forms.items() if not k.startswith("in ")}:
            out.append("Some records were rewritten by the tool they were exported from: " + ", ".join(f"{n:,} from {k}" for k, n in rough.items()) + ". They hold fewer details than the cloud's own logs, and the raw text is the exported row, not the original. Ask for the original logs before relying on a missing detail.")
        if boxed := {k[3:]: n for k, n in self.forms.items() if k.startswith("in ")}:
            out.append("Records taken out of an export: " + ", ".join(f"{n:,} from {k}" for k, n in boxed.items()) + ". A search tool returns only what its query asked for, so ask which query and time range made this file.")
        if self.twice:
            out.append(f"{self.twice:,} exported records were left out, because the cloud's own version of the same event is here too.")
        if rough and len(self.files) > 1 and self.cloud != "aws":
            out.append("Rewritten records carry no ID that matches the original logs. If the same period was shared in two forms, its events are counted twice.")
        return out

    def side_file(self, name: str, path: Path, kind: str) -> None:
        with unpacked(path) as f:
            data = f.read(SMALL + 1)
        if len(data) > SMALL:
            raise BadFormat("Too large for a digest or key file")
        try:
            d = one_json(data)
        except ValueError:
            raise BadFormat("Damaged digest or key file")
        if kind == "keys":
            for k in d["PublicKeyList"]:
                if isinstance(k, dict) and k.get("Fingerprint") and k.get("Value"):
                    self.keys[str(k["Fingerprint"])] = str(k["Value"])
            self.files[name] = {"accounts": set(), "records": 0, "role": "public keys"}
        else:
            self.digests[name] = (d, hashlib.sha256(data).hexdigest())
            self.files[name] = {"accounts": {str(d.get("awsAccountId", "unknown"))}, "records": 0, "role": "digest"}

    def note(self, acct: str, d: dict) -> None:
        a = self.accounts.setdefault(acct, {"records": 0, "first": d["ts_us"], "last": d["ts_us"], "regions": {}, "types": collections.Counter(), "reads": collections.Counter(), "data": collections.Counter(), "filled": set()})
        g = a["regions"].setdefault(self.group(d), {"records": 0, "first": d["ts_us"], "last": d["ts_us"], "days": set()})
        for x in (a, g):
            x["records"] += 1
            x["first"], x["last"] = min(x["first"], d["ts_us"]), max(x["last"], d["ts_us"])
        g["days"].add(d["ts_us"] // 86_400_000_000)
        a["types"][d["cloud_event_type"]] += 1
        a["reads"][d.get("read_only", "not said")] += 1
        a["filled"].update(k for k in FIELDS if k in d)
        if d["cloud_event_type"] == "Data":
            a["data"][d.get("provider", "unknown")] += 1

    def coverage(self, acct: str, a: dict, regions: dict) -> tuple[list[str], list[str]]:
        """What these logs can't show: (always worth knowing, needs attention)."""
        limits, warn = [f"Regions with records: {', '.join(regions)}. Any other region is either quiet or was never shared; these files can't tell which."], []
        if not a["data"].get("s3.amazonaws.com"):
            warn.append("No S3 file-level events. File reads and downloads would not show, so their absence proves nothing.")
        elif a["types"]["Data"]:
            limits.append("Some data events are present, but a trail may record them for chosen buckets or functions only.")
        if not a["types"]["Management"]:
            warn.append("No management events, so changes to users, keys and settings would not show.")
        if a["reads"]["true"] == 0 and a["reads"]["false"]:
            warn.append("Every record is a change. The trail may have been set to leave out read calls, so looking around would not show.")
        return limits, warn

    # ── what can be proved about the files ──
    def integrity(self) -> dict[str, dict]:
        """For each account: files that match AWS's own list, files changed since, and files on the list that nobody shared."""
        by_name = {Path(n).name.removesuffix(".gz"): n for n, i in self.files.items() if "role" not in i}
        signature = {}                                                 # a digest's signature is written in the next digest
        for d, _ in self.digests.values():
            if d.get("previousDigestS3Object") and d.get("previousDigestSignature"):
                signature[d["previousDigestS3Object"]] = d["previousDigestSignature"]
        out: dict[str, dict] = {}
        for name, (d, sha) in self.digests.items():
            o = out.setdefault(str(d.get("awsAccountId", "unknown")), {"digests": 0, "signed": 0, "bad_signature": [], "matched": 0, "changed": [], "missing": [], "missing_count": 0, "no_logs_hours": 0, "gaps": 0, "listed": set(), "signed_files": 0})
            o["digests"] += 1
            sig, key = signature.get(d.get("digestS3Object")), self.keys.get(str(d.get("digestPublicKeyFingerprint")))
            good = bool(sig and key) and signed(d, sha, sig, key)
            if sig and key and not good:
                o["bad_signature"].append(name)
            o["signed"] += good
            for f in d.get("logFiles") or []:
                want = Path(str(f.get("s3Object", ""))).name
                got = by_name.get(want.removesuffix(".gz"))
                if got is None:
                    o["missing_count"] += 1
                    if len(o["missing"]) < 10:
                        o["missing"].append(want)
                elif self.files[got].get("sha") == f.get("hashValue"):
                    o["matched"] += 1
                    o["signed_files"] += good
                    o["listed"].add(got)
                else:
                    o["changed"].append(got)
                    o["listed"].add(got)
            prev = d.get("previousDigestS3Object")
            if prev and prev not in {x.get("digestS3Object") for x, _ in self.digests.values()}:
                o["gaps"] += 1
        return out

    def report(self) -> dict[str, dict]:
        """Coverage and warnings for each account, in words an investigator can act on."""
        proof, out = self.integrity(), {}
        for acct, a in self.accounts.items():
            mine = [n for n, i in self.files.items() if acct in i["accounts"] and "role" not in i]
            regions = {k: {"records": g["records"], "first": iso(g["first"]), "last": iso(g["last"]), "days_with_records": len(g["days"]),
                           "days_without": (g["last"] // 86_400_000_000 - g["first"] // 86_400_000_000 + 1) - len(g["days"])} for k, g in sorted(a["regions"].items())}
            (limits, warn), p = self.coverage(acct, a, regions), proof.get(acct)
            if self.cloud != "aws":
                check = f"not possible: {self.name} exports come with no hashes to check against"
            elif p is None:
                check = "not checked: no digest files were shared"
                warn.append("No digest files were shared, so nothing shows whether log files were changed, deleted or left out.")
            else:
                outside = [n for n in mine if n not in p["listed"]]
                if p["changed"]:
                    warn.insert(0, f"{len(p['changed'])} log file(s) DON'T match AWS's hash, so they changed after delivery: {', '.join(p['changed'][:5])}")
                if p["missing_count"]:
                    warn.insert(0, f"{p['missing_count']} log file(s) that AWS delivered are missing from the evidence, such as {', '.join(p['missing'][:3])}")
                if p["bad_signature"]:
                    warn.insert(0, f"{len(p['bad_signature'])} digest file(s) have a WRONG signature: {', '.join(p['bad_signature'][:5])}")
                if p["gaps"] > 1:                                       # the oldest digest always points at one before it, in each region
                    warn.append(f"{p['gaps']} digest files point to an earlier one that wasn't shared. One for each region and trail is normal; more means a gap.")
                if outside:
                    warn.append(f"{len(outside)} of {len(mine)} log files aren't on any digest shared, so they couldn't be checked.")
                check = f"{p['matched']} files match AWS's hashes, {p['signed_files']} of them under a digest whose signature was verified"
                if p["matched"] and p["signed_files"] < p["matched"]:
                    warn.append("Some matching hashes come from digests whose own signature couldn't be checked, so someone who changed both would not be caught.")
            if acct == "unknown":
                warn.append("These records don't say which account they belong to.")
            out[acct] = {"records": a["records"], "first": iso(a["first"]), "last": iso(a["last"]), "regions": regions, "event_types": dict(a["types"]), "data_events_from": dict(a["data"].most_common(10)),
                         "files": len(mine), "file_check": check, "warnings": warn, "limits": limits, "fields": sorted(a["filled"])}
        for acct, p in proof.items():
            if acct not in out:                                        # digests for an account whose logs nobody shared
                out[acct] = {"records": 0, "files": 0, "regions": {}, "file_check": "no log files were shared", "warnings": [f"Digest files list {p['missing_count']} log file(s) for this account, but none were shared."], "limits": [], "fields": []}
        return out


def iso(us: int) -> str:
    return datetime.fromtimestamp(us / 1e6, timezone.utc).isoformat()


def number(data: bytes, at: int) -> tuple[int, int]:
    """Read one DER integer: (value, next position)."""
    if data[at] != 2:
        raise ValueError("not an integer")
    size, at = data[at + 1], at + 2
    if size & 0x80:
        n = size & 0x7F
        size, at = int.from_bytes(data[at:at + n], "big"), at + n
    return int.from_bytes(data[at:at + size], "big"), at + size


def signed(d: dict, sha: str, signature: str, key: str) -> bool:
    """Is this digest really from AWS? RSA with SHA-256 over the text AWS documents. The key is DER, PKCS #1."""
    try:
        der = base64.b64decode(key)
        at = 2 + (der[1] & 0x7F if der[1] & 0x80 else 0)
        n, at = number(der, at)
        e, _ = number(der, at)
        text = f"{d['digestEndTime']}\n{d['digestS3Bucket']}/{d['digestS3Object']}\n{sha}\n{d['previousDigestSignature'] or 'null'}"
        size = (n.bit_length() + 7) // 8
        tail = b"\x00" + SHA256_PREFIX + hashlib.sha256(text.encode()).digest()
        sig = bytes.fromhex(signature)
        return n.bit_length() >= 2048 and len(sig) == size and pow(int.from_bytes(sig, "big"), e, n).to_bytes(size, "big") == b"\x00\x01" + b"\xff" * (size - 2 - len(tail)) + tail
    except (ValueError, KeyError, IndexError, TypeError):
        return False
