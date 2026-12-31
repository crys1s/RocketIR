#!/usr/bin/env python3
"""Scan a very large text file on several cores without loading it into memory.

Copy this into your workspace, change look(), and run it:
    python3 my_scan.py /evidence/logs/access.log

It prints lines read and lines matched, a count per key, and the first matches with their
line numbers. Load those lines with keep on line_no to be able to cite them."""
import collections, json, multiprocessing, os, re, sys, time

SHOW = 1000                                                   # matches kept in matches.jsonl

# ── change this part ─────────────────────────────────────────────────────────
WANT = re.compile(rb'"POST [^"]*\.(php|aspx?|jsp)', re.I)


def look(line: bytes):
    """Return a key to count this line under, or None to skip it."""
    m = WANT.search(line)
    return line.split(b" ", 1)[0].decode("utf-8", "replace") if m else None
# ─────────────────────────────────────────────────────────────────────────────


def piece(job):
    path, start, end = job
    lines, counts, hits = 0, collections.Counter(), []
    with open(path, "rb") as f:
        f.seek(start)
        while f.tell() < end and (line := f.readline()):
            lines += 1
            if (key := look(line)) is not None:
                counts[key] += 1
                if len(hits) < SHOW: hits.append((lines, line[:2000].decode("utf-8", "replace").rstrip()))
    return lines, counts, hits


def edges(path, parts):
    """Cut the file at line ends."""
    size, cuts = os.path.getsize(path), [0]
    with open(path, "rb") as f:
        for n in range(1, parts):
            f.seek(size * n // parts); f.readline(); cuts.append(max(cuts[-1], f.tell()))
    return list(zip(cuts, cuts[1:] + [size]))


def main(path):
    if path.endswith(".gz"): sys.exit("A .gz can't be split: read it with gzip.open in one pass, or unpack it into your workspace if there is room")
    began, workers = time.time(), max(1, min(4, os.cpu_count() or 1))
    total, counts, matches = 0, collections.Counter(), []
    with multiprocessing.Pool(workers) as pool:
        for lines, c, hits in pool.imap(piece, [(path, a, b) for a, b in edges(path, max(workers, os.path.getsize(path) >> 28)) if b > a]):
            matches += [{"line_no": total + n, "text": t} for n, t in hits][:SHOW - len(matches)]
            counts += c
            total += lines
    with open("matches.jsonl", "w") as f: f.writelines(json.dumps(m) + "\n" for m in matches)
    print(f"Read {total:,} lines, matched {sum(counts.values()):,}, in {time.time() - began:.0f} s")
    for k, n in counts.most_common(25): print(f"  {n:>10,}  {k}")
    print(f"First {len(matches):,} matches are in matches.jsonl with their line numbers")


if __name__ == "__main__":
    main(sys.argv[1])
