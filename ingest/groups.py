"""Short, countable versions of paths, commands and service names.

The parts that differ on every machine become placeholders, so the same program on
twelve hosts is one value seen on twelve hosts. The original is always kept beside it."""
import functools
import hashlib
import re

LONGEST = 400
STEPS = [(re.compile(p, re.I), r) for p, r in (
    (r"^\\\?\?\\", ""),
    (r"\\device\\harddiskvolume\d+\\", r"c:\\"), (r"\\volume\{[0-9a-f-]+\}\\", r"c:\\"),
    (r"^%programfiles%(?: \([^)]*\))?\\", r"c:\\program files\\"), (r"^%programfiles\(x86\)%(?: \([^)]*\))?\\", r"c:\\program files (x86)\\"),
    (r"^\\?(%systemroot%|%windir%|\\systemroot|systemroot)\\", r"c:\\windows\\"),
    (r"^(system32|syswow64)\\", r"c:\\windows\\\1\\"),
    (r"(\\(?:users|documents and settings)\\)(?!public\\|default\\|all users\\)[^\\\"]+", r"\1{user}"),
    (r"\bs-1-5-21(?:-\d+){3,}", "{sid}"),
    (r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", "{guid}"),
    # Only inside a path or name, so an address in a command line (http://10.0.0.5/, \\10.0.0.5\c$) is kept.
    (r"(?<=[\\_-])(?<!\\\\)\d+(?:\.\d+){2,}(?![\d.])", "{version}"),
    (r"(?<![0-9a-z])(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}(?![0-9a-z])", "{hex}"),
    (r"(?<![\w.:])\d{4,}(?![\w.])", "{number}"))]


def group(text) -> str | None:
    return grouped(str(text)) if text else None


@functools.lru_cache(50_000)
def grouped(text: str) -> str:
    out = " ".join(text.lower().split())
    for pattern, placeholder in STEPS:
        out = pattern.sub(placeholder, out)
    if len(out) > LONGEST:                    # keep long values distinct after cutting them
        out = out[:LONGEST] + "...#" + hashlib.sha256(out.encode("utf-8", "surrogatepass")).hexdigest()[:8]
    return out


def add_groups(doc: dict) -> dict:
    for field, source in (("proc_group", doc.get("proc_path") or doc.get("proc_name")), ("cmd_group", doc.get("proc_cmd")),
                          ("file_group", doc.get("file_path")), ("service_group", doc.get("service_name")),
                          ("url_group", str(doc.get("url") or "").split("?")[0]), ("agent_group", doc.get("user_agent"))):
        if value := group(source):
            doc[field] = value
    # Kerberos events have a "ServiceName" that is an account, not a Windows service.
    if doc.get("event_id") in (4768, 4769, 4770, 4771):
        doc.pop("service_group", None)
    elif doc.get("service_group"):            # GoogleUpdaterService131.0.6395.67
        doc["service_group"] = re.sub(r"(?<=[a-z])\d+(?:\.\d+){2,}$", "{version}", doc["service_group"])
    return doc
