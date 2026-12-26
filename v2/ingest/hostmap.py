#!/usr/bin/env python3
"""Match every processed output to the disk image it came from.

    python hostmap.py --images /evidence --outputs /processed --out host_map.json

An output belongs to an image when it is named after it (DC01.E01.jsonl.gz,
DC01_hayabusa.csv) or sits in a folder named after it (DC01/hayabusa.csv).
If an output matches no image, or two, nothing is written and the script exits
with status 2. It never guesses.
"""
from __future__ import annotations

import argparse
import collections
import csv
import gzip
import hashlib
import json
import os
import re
import sys
from pathlib import Path

IMAGE_EXT = {".img", ".dd", ".raw", ".iso", ".vmdk", ".e01"}
EVIDENCE_EXT = IMAGE_EXT | {".plaso"}                              # a plaso file can be the evidence itself, with no image
SEGMENT = re.compile(r"\.e(0[2-9]|[1-9]\d|[a-z]{2})$", re.I)      # E02..E99, EAA..
TIMELINE = (".jsonl", ".json_line", ".jsonl.gz", ".json_line.gz", ".json.gz")
HOSTNAME = re.compile(r'"hostname": "((?:[^"\\]|\\.)*)"')


class MapError(Exception):
    pass


def open_text(path: Path):
    if path.name.lower().endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, encoding="utf-8")


def kind_of(path: Path) -> str | None:
    name = path.name.lower()
    if name.endswith(TIMELINE):
        return "plaso_timeline"
    if name.endswith(".plaso"):
        return "plaso_storage"
    if name.endswith(".csv"):
        with open(path, encoding="utf-8-sig", newline="") as f:
            head = next(csv.reader(f), [])
        return "hayabusa" if {"RuleTitle", "Computer"} <= set(head) else None
    return None


def segments(image: Path) -> list[Path]:
    """All files of a split E01 set, in order."""
    if image.suffix.lower() != ".e01":
        return [image]
    more = [p for p in image.parent.iterdir()
            if p.stem.lower() == image.stem.lower() and SEGMENT.search(p.name)]
    return [image] + sorted(more, key=lambda p: (len(p.suffix), p.suffix[2:].isalpha(), p.suffix.lower()))


def sha256(paths: list[Path]) -> str:
    h = hashlib.sha256()
    for p in paths:
        with open(p, "rb") as f:
            while chunk := f.read(8 << 20):
                h.update(chunk)
    return h.hexdigest()


def find_images(root: Path, previous: dict) -> list[dict]:
    old = {i["path"]: i for i in previous.get("images", [])}
    images = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in EVIDENCE_EXT or p.relative_to(root).parts[0] in ("logs", "memory"):
            continue
        parts = segments(p)
        stamp = [[s.name, s.stat().st_size, s.stat().st_mtime_ns] for s in parts]
        known = old.get(str(p))
        digest = known["image_id"] if known and known["files"] == stamp else sha256(parts)
        images.append({"image_id": digest, "label": p.name, "path": str(p), "files": stamp})
    if not images:
        raise MapError(f"No disk images or .plaso files found in {root}")

    problems = []
    for field, what in (("label", "file name"), ("image_id", "content")):
        for value, n in collections.Counter(i[field].lower() for i in images).items():
            if n > 1:
                same = [i["path"] for i in images if i[field].lower() == value]
                problems.append(f"Same {what} used by {n} images: {', '.join(same)}")
    if problems:
        raise MapError("\n".join(problems))
    return images


def named_after(text: str, name: str) -> bool:
    """True for 'DC01' and 'DC01_x', but not for 'DC010'."""
    text, name = text.lower(), name.lower()
    return text.startswith(name) and (len(text) == len(name) or not text[len(name)].isalnum())


def match(output: Path, root: Path, images: list[dict]) -> list[dict]:
    parts = output.relative_to(root).parts
    for full in (True, False):                       # 'DC01.E01' beats 'DC01'
        names = {i["image_id"]: i["label"] if full else Path(i["label"]).stem for i in images}
        for part in reversed(parts):                 # file name beats folder
            hits = [i for i in images if named_after(part, names[i["image_id"]])]
            if hits:                                 # 'DC01-OLD' beats 'DC01'
                best = max(len(names[i["image_id"]]) for i in hits)
                return [i for i in hits if len(names[i["image_id"]]) == best]
    return []


def reported_names(path: Path, kind: str) -> collections.Counter:
    names: collections.Counter = collections.Counter()
    if kind == "hayabusa":
        with open(path, encoding="utf-8-sig", newline="") as f:
            names.update(r["Computer"] for r in csv.DictReader(f) if r.get("Computer"))
    elif kind == "plaso_timeline":
        with open_text(path) as f:
            for line in f:
                if m := HOSTNAME.search(line):
                    names[json.loads(f'"{m.group(1)}"')] += 1
    return names


def build(images_dir: Path, outputs_dir: Path, previous: dict | None = None,
          scan_names: bool = True) -> dict:
    images = find_images(images_dir, previous or {})
    problems, warnings = [], []
    for i in images:
        i["outputs"], i["reported_names"] = [], {}

    for p in sorted(outputs_dir.rglob("*")):
        if not p.is_file() or p.suffix.lower() in IMAGE_EXT or SEGMENT.search(p.name) or p.relative_to(outputs_dir).parts[0] == "memory":
            continue
        kind = kind_of(p)
        if kind is None:
            if p.name != "SHA256SUMS.txt":                   # process.sh wrote it
                warnings.append(f"Ignored (not a timeline or Hayabusa CSV): {p}")
            continue
        hits = match(p, outputs_dir, images)
        if len(hits) != 1:
            found = ", ".join(h["label"] for h in hits) or "none"
            problems.append(f"{p}: matching images: {found}")
            continue
        hits[0]["outputs"].append({"kind": kind, "path": str(p)})
        if scan_names:
            total = collections.Counter(hits[0]["reported_names"]) + reported_names(p, kind)
            hits[0]["reported_names"] = dict(total.most_common())

    for i in images:
        if i["path"].lower().endswith(".plaso") and not any(o["kind"] == "plaso_storage" for o in i["outputs"]):
            i["outputs"].append({"kind": "plaso_storage", "path": i["path"]})     # count the export against the original
        for kind, n in collections.Counter(o["kind"] for o in i["outputs"]).items():
            if n > 1:
                problems.append(f"{i['label']}: {n} {kind} files, expected one")
        if not any(o["kind"] == "plaso_timeline" for o in i["outputs"]):
            warnings.append(f"{i['label']}: no plaso timeline yet")
        if not any(o["kind"] == "hayabusa" for o in i["outputs"]):
            warnings.append(f"{i['label']}: no Hayabusa CSV yet")
    if problems:
        raise MapError("\n".join(problems))

    owners = collections.defaultdict(set)
    for i in images:
        for n in i["reported_names"]:
            owners[n.lower()].add(i["label"])
    for name, labels in sorted(owners.items()):
        if len(labels) > 1:
            warnings.append(f"Computer name {name!r} appears in several images: {', '.join(sorted(labels))} "
                            "(forwarded logs, a clone, or a mix-up)")
    return {"version": 1, "images": images, "warnings": warnings}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--images", type=Path, required=True)
    ap.add_argument("--outputs", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=Path("host_map.json"))
    ap.add_argument("--skip-names", action="store_true", help="don't read outputs to list computer names")
    a = ap.parse_args()
    previous = json.loads(a.out.read_text()) if a.out.exists() else {}
    try:
        result = build(a.images, a.outputs, previous, not a.skip_names)
    except MapError as e:
        print(f"Host map not written:\n{e}", file=sys.stderr)
        return 2
    tmp = a.out.with_suffix(".tmp")
    tmp.write_text(json.dumps(result, indent=2))
    os.replace(tmp, a.out)
    for i in result["images"]:
        print(f"{i['label']}  {i['image_id'][:12]}  {len(i['outputs'])} outputs  "
              f"names: {', '.join(i['reported_names']) or '-'}")
    for w in result["warnings"]:
        print(f"warning: {w}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
