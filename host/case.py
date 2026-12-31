#!/usr/bin/env python3
"""Cases, agent identities and findings. Runs on the container host only, as root.

  case.py new       "<what happened, in a few words>" --by NAME [--about TEXT] [--local-only]   open a case; prints its number
  case.py cases                                          list cases
  case.py agent     <case> <name> --vm IP [--hours 72] [--source FOLDER]   give an investigator an agent (keys shown once)
                                                         and share FOLDER with it, read-only. "none" stops sharing it
  case.py agents    <case>                               who is on a case
  case.py shut-off  <case> [name]                        end one agent's access, or everyone's
  case.py logs      <case>                               other logs: how each was read, and by whom
  case.py questions <case>                               what the agents asked, and who answered
  case.py evidence  <case> add --by NAME [--acquired FILE=HASH ...]   record every new file's hash
  case.py evidence  <case> verify --by NAME              hash everything again and compare
  case.py evidence  <case>                               what was recorded, and who checked it when
  case.py briefing  <case> [--by NAME --file TEXT]       show or set what the agents should work on
  case.py go-ahead  <case> [--by NAME --depth DEPTH]     show the evidence list, and let analysis start
  case.py use-index <case> <index> --by NAME            start from an OpenSearch index you already have
  case.py findings  <case>                               the case's findings, then drafts
  case.py usage <case>                                   model, tokens and cost of every run
  case.py compare   <case> <case> ... [--json FILE]      several runs side by side: tokens, cost, time, failures, biggest outputs.
                                                         <case>/<agent> counts only that agent
  case.py new-run   <case> --only plaso|disk --by NAME   a fresh case with only that kind of evidence from <case>, nothing loaded
  case.py method    <case> "how this run works"          a label for compare. The agent isn't shown it
  case.py checklist <case> [--skip ITEM --why "..." --by NAME]     questions and hosts still open
  case.py health                                         disk, certificates, damaged records, refused sign-ins
  case.py crosscheck <case>                              compare the agents' logs with the server's
"""
import argparse, collections, contextlib, fcntl, hashlib, json, os, re, secrets, shutil, subprocess, sys, time
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "ingest"), str(HERE.parent / "mcp")]
sys.dont_write_bytecode = True
import hostmap, records
from records import read_lines as lines

ENV = Path(__file__).resolve().parent.parent / ".env"
CASE, NAME = r"ir-\d{4}-\d{4}", r"[a-z][a-z0-9]{0,15}"
NFS = Path(os.environ.get("RIR_NFS_FILE", "/etc/exports.d/rocketir.exports"))


def data_dir() -> Path:
    if v := os.environ.get("RIR_DATA"):
        return Path(v)
    return Path(next(x.split("=", 1)[1] for x in ENV.read_text().splitlines() if x.startswith("RIR_DATA=")))


def load(path: Path) -> dict:
    return json.loads(path.read_text()) if path.exists() and path.stat().st_size else {}


@contextlib.contextmanager
def change(path: Path):
    """Edit a JSON file with a lock, in place, so its owner and mode stay as they were."""
    path.touch(mode=0o600)
    with open(path, "r+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        value = json.loads(f.read() or "{}")
        yield value
        text = json.dumps(value, indent=1)
        f.seek(0); f.write(text); f.truncate()


def live(tokens: dict) -> dict:
    return {k: v for k, v in tokens.items() if v["expires"] > time.time()}


PRIVATE = ("/etc", "/root", "/boot", "/dev", "/proc", "/sys", "/run", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var")


def source_folder(text: str) -> str:
    """Check a folder before it is shared with an agent's machine. Returns its real path."""
    path, data = Path(text), data_dir().resolve()
    if not path.is_absolute() or not path.is_dir():
        sys.exit(f"--source must be the full path of a folder on this computer: {text}")
    path = path.resolve()                                        # a link must not hide where it really points
    if not re.fullmatch(r"/[A-Za-z0-9._/-]+", str(path)):
        sys.exit(f"Can't share {path}: use only letters, digits, dots, dashes and underscores in the path, no spaces")
    if path == data or data in path.parents or path in data.parents:
        sys.exit(f"Can't share {path}: it holds, or is part of, RocketIR's own data and keys in {data}")
    if len(path.parts) < 3 or any(path == Path(x) or Path(x) in path.parents for x in PRIVATE) or path.parts[1] == "home" and len(path.parts) < 4:
        sys.exit(f"Can't share {path}: it is a system folder, a whole home folder or a top-level folder. Name the evidence folder itself")
    if closed := next((p for p in (path, *path.parents) if not p.stat().st_mode & 0o001), None):
        print(f"Warning: other users can't open {closed}, so the agent may see nothing in the source", file=sys.stderr)
    return str(path)


def shares(tokens: dict) -> list[str]:
    """What should be shared now: each case's own folders and its source, with the machines of its live agents only."""
    who, cases = collections.defaultdict(set), load(data_dir() / "secrets/cases.json")
    for t in live(tokens).values():
        if t["vm"] != "any":
            for path in (f"{data_dir()}/evidence/{t['case']}", f"{data_dir()}/exports/{t['case']}", cases.get(t["case"], {}).get("source")):
                if path:
                    who[path].add(t["vm"])                       # two cases may use one source, so it is listed once
    # subtree_check stops a machine from guessing its way to another case's folder.
    return [f"{path} " + " ".join(f"{ip}(ro,root_squash,subtree_check)" for ip in sorted(ips)) for path, ips in sorted(who.items())]


def share_folders(tokens: dict) -> None:
    """Let each machine mount only the cases its agents work on."""
    if not NFS.exists():
        return
    NFS.write_text("".join(x + "\n" for x in shares(tokens)))
    if shutil.which("exportfs"):
        subprocess.run(["exportfs", "-ra"], check=True)


def open_case(a) -> str:
    year = datetime.now(timezone.utc).year
    with change(data_dir() / "secrets/cases.json") as cases:
        n = max((int(c[-4:]) for c in cases if c.startswith(f"ir-{year}-")), default=0) + 1
        case = f"ir-{year}-{n:04d}"
        cases[case] = {"title": a.title, "about": a.about, "opened_by": a.by, "local_only": a.local_only, "opened": datetime.now(timezone.utc).isoformat()}
        if getattr(a, "method", None):
            cases[case]["method"] = a.method
        for d in ("evidence", "processed", "exports"):
            folder = data_dir() / d / case
            folder.mkdir()
            if d == "evidence":
                (folder / "memory").mkdir()                     # memory captures
                (folder / "logs").mkdir()                       # firewall logs, configs, exports: anything that isn't a disk image
            if d == "exports" and os.geteuid() == 0:            # the MCP server writes here
                os.chown(folder, folder.parent.stat().st_uid, folder.parent.stat().st_gid)
        custody = data_dir() / "custody" / case
        custody.mkdir(parents=True)
        (custody / "case.json").write_text(json.dumps({"case": case, **{k: v for k, v in cases[case].items() if k != "method"}}))
    return case


def new(a):
    print(open_case(a))


def new_run(a):
    """A fresh case for another attempt at the same evidence, holding only one kind of it. Nothing is loaded, so the agent works from the files."""
    was, root = known(a.source_case), data_dir()
    if a.only == "plaso":
        files = {re.sub(r"\.e01$", "", p.stem, flags=re.I) + ".plaso": p for p in sorted((root / "processed" / a.source_case).rglob("*.plaso"))}
    else:
        files = {p.name: p for p in sorted((root / "evidence" / a.source_case).iterdir()) if p.is_file() and (p.suffix.lower() in hostmap.IMAGE_EXT or hostmap.SEGMENT.search(p.name))}
    if not files:
        sys.exit(f"{a.source_case} has no {'.plaso files' if a.only == 'plaso' else 'disk images'}")
    case = open_case(argparse.Namespace(title=f"{was['title']} ({a.only} only)", by=a.by, local_only=was["local_only"], method=f"{a.only} only",
                                        about="\n".join(filter(None, (was.get("about"), "Nothing is loaded in OpenSearch, on purpose. Work from the files in /evidence with your own scripts.")))))
    for name, p in files.items():
        to = root / "evidence" / case / name
        try:
            os.link(p, to)                                       # the same file under a second name: no space used
        except OSError:
            shutil.copy2(p, to)
    old = load(root / "custody" / a.source_case / "evidence.json")
    print(f"{case} is open, with {', '.join(files)}\nHashing them now")
    return evidence(argparse.Namespace(case=case, do="add", by=a.by, acquired=[f"{n}={old[n]['acquired']}" for n in files if old.get(n, {}).get("acquired")]))


def method(a):
    known(a.case)
    with change(data_dir() / "secrets/cases.json") as cases:
        cases[a.case]["method"] = a.text
    print(f"{a.case}: {a.text}")


def known(case: str) -> dict:
    if case not in (cases := load(data_dir() / "secrets/cases.json")):
        sys.exit(f"No case {case}. Open one first: case.py new \"<title>\" --by NAME")
    return cases[case]


def agent(a):
    if not re.fullmatch(NAME, a.name) or a.name == "team":
        sys.exit("Name: 1 to 16 lowercase letters and digits, starting with a letter")
    if a.vm != "any":
        IPv4Address(a.vm)
    case, keys = known(a.case), {"agent": "rir_" + secrets.token_urlsafe(32), "investigator": "rik_" + secrets.token_urlsafe(32)}
    if a.source:
        if a.source != "none" and (a.vm == "any" or not NFS.exists()):
            sys.exit("--source needs the agent machine's own address in --vm" if a.vm == "any" else f"Sharing is off on this computer: {NFS} is missing. Run host/setup-host.sh without --no-nfs")
        folder = None if a.source == "none" else source_folder(a.source)
        with change(data_dir() / "secrets/cases.json") as cases:
            cases[a.case]["source"] = case["source"] = folder
    with change(data_dir() / "secrets/mcp/tokens.json") as tokens:
        for k in [k for k, t in tokens.items() if t["expires"] < time.time() or (t["case"], t["name"]) == (a.case, a.name)]:
            del tokens[k]                                      # one live identity per investigator per case
        for role, key in keys.items():
            tokens[hashlib.sha256(key.encode()).hexdigest()] = {
                "case": a.case, "name": a.name, "role": role, "vm": a.vm, "local_only": case["local_only"],
                "expires": time.time() + a.hours * 3600}
        share_folders(tokens)
    print(f"Agent token:      {keys['agent']}\nInvestigator key: {keys['investigator']}", flush=True)
    source = f" --source {case['source']}" if case.get("source") and a.vm != "any" and NFS.exists() else ""
    print(f"\nOn the agent's machine, with the model you want:\n  sudo rir-case start {a.case} {a.name} --model anthropic{source}", file=sys.stderr)      # apart from the keys, for scripts that read them


def shut_off(a):
    with change(data_dir() / "secrets/mcp/tokens.json") as tokens:
        for k in [k for k, t in tokens.items() if t["case"] == a.case and a.name in (None, t["name"])]:
            del tokens[k]
        share_folders(tokens)
    print(f"{a.name or 'Every agent'} is shut off from {a.case}")


def agents(a):
    known(a.case)
    for t in live(load(data_dir() / "secrets/mcp/tokens.json")).values():
        if t["case"] == a.case and t["role"] == "agent":
            print(f"{t['name']:<16}  machine {t['vm']:<15}  until {datetime.fromtimestamp(t['expires'], timezone.utc):%Y-%m-%d %H:%M} UTC")


def plain(text) -> str:
    """Evidence can hold terminal control codes that rewrite the screen, so drop them."""
    return "".join(c if c.isprintable() or c == "\n" else " " for c in text)


def findings(a, print=lambda text: print(plain(text))):
    records.ROOT = data_dir() / "findings"
    every = records.findings(a.case)
    for f in sorted(every, key=lambda f: f["state"] != "LOGGED"):
        c = f["challenge"]
        print(f"\n{f['id']} v{f['version']}  {f['state']}{' by ' + f['decided_by'] if f['decided_by'] else ''}  {f['title']}  [{f['confidence']}, by {f['agent']}]\n"
              f"  Saw:   {f['observation']}\n  Means: {f['interpretation']}\n  Why {f['confidence']}: {f.get('why_this_confidence', '-')}\n  Unsure: {f.get('unsure_about', '-')}\n"
              f"  Skeptic: {c['outcome'] + '. ' + c['strongest_objection'] if c else 'not challenged yet'}\n  Records: {', '.join(r['ref'] for r in f['records']) or '-'}")
        for r in f["reviews"]:
            print(f"  {r['agent']} {r['verdict']}s v{r['version']}: {r['reason']}")
        for i in f.get("iocs", []):
            print(f"  Indicator: {i['kind']} {i['value']}")
        for x in f["files_not_verified_by_server"]:
            print(f"  File (check it yourself): {x['image']} {x['path']} {x['sha256']}")
        if f.get("runs"):
            print(f"  Scripts: {', '.join(f['runs'])}")
        if f["changed_since"]:
            print("  WARNING: this finding changed after it was decided")
    print(f"\n{sum(f['state'] == 'LOGGED' for f in every)} in the case's findings, {sum(f['state'] in ('DRAFT', 'ASKED') for f in every)} drafts")


E01_LINE = re.compile(r"^(MD5|SHA1|SHA256) hash (stored in file|calculated over data):\s*([0-9a-f]{32,})", re.M)
KINDS = {32: "md5", 40: "sha1", 64: "sha256"}


def check_e01(path: Path, want: str | None) -> tuple[dict | None, str]:
    """An E01 holds the hash of the disk it was made from. Read the whole disk back and compare."""
    if not shutil.which("ewfverify"):
        return None, "the hash inside the E01 wasn't checked: install ewf-tools, or libewf-tools on a host with GIFT packages"
    extra = "sha256" if want and len(want) == 64 else "sha1"          # it does MD5 and one more
    p = subprocess.run(["ewfverify", "-q", "-d", extra, str(path)], capture_output=True, text=True, errors="replace")
    disk = {"stored": {}, "read": {}}
    for algorithm, where, value in E01_LINE.findall(p.stdout):
        disk["stored" if where.startswith("stored") else "read"][algorithm.lower()] = value
    if p.returncode or not disk["read"]:
        return disk, "MISMATCH: ewfverify can't verify this E01, so it is damaged or changed"
    return disk, "the hash inside the E01 matches" if disk["stored"] else "the E01 holds no hash of its own"


def hash_files(paths: list[Path]) -> dict:
    sums = {n: hashlib.new(n) for n in ("sha256", "sha1", "md5")}
    for p in paths:
        with open(p, "rb") as f:
            while chunk := f.read(8 << 20):
                for s in sums.values():
                    s.update(chunk)
    return {n: s.hexdigest() for n, s in sums.items()}


def judge(e: dict, now: dict, disk: dict | None, about_e01: str) -> tuple[bool, str]:
    """Compare what is on disk now with what was registered and with the acquisition hash."""
    if now["sha256"] != e["sha256"]:
        return False, "CHANGED since it was registered"
    if about_e01.startswith("MISMATCH"):
        return False, about_e01
    said = []
    if want := e.get("acquired"):
        n = KINDS[len(want)]
        if want == now[n] or disk and want == disk["read"].get(n):
            said.append(f"matches the acquisition {n.upper()}")
        elif e["path"].lower().endswith(".e01") and disk is None:
            said.append("acquisition hash NOT compared: it covers the disk inside the E01, and ewfverify isn't installed")
        else:
            return False, f"MISMATCH with the acquisition {n.upper()}"
    else:
        said.append("unchanged since it was registered, but no acquisition hash was given")
    return True, "; ".join(said + ([about_e01] if about_e01 else []))


def evidence(a):
    case, root = known(a.case), data_dir() / "evidence" / a.case
    folder = data_dir() / "custody" / a.case
    folder.mkdir(parents=True, exist_ok=True)
    if not (folder / "case.json").exists():
        (folder / "case.json").write_text(json.dumps({"case": a.case, **case}))
    if a.do is None:
        for name, e in load(folder / "evidence.json").items():
            print(f"{name}\n  {e['status']}\n  sha256 {e['sha256']}  registered {e['added'][:16]} by {e['added_by']}, last checked {e['checked'][:16]} by {e['checked_by']}")
        for r in lines(folder / "custody.jsonl"):
            print(plain(f"{r['at'][:16]}  {r['by']}  {r['did']}"))
        return 0
    if not a.by:
        sys.exit("Say who is doing this: --by NAME")
    acquired = {}
    for x in a.acquired:
        name, _, value = x.rpartition("=")
        value = value.strip().lower()
        if not (root / name).is_file() or len(value) not in KINDS or not re.fullmatch("[0-9a-f]+", value):
            sys.exit(f"--acquired needs FILE=HASH, with a file in {root} and its MD5, SHA1 or SHA256: {x}")
        acquired[name] = value
    at, bad = datetime.now(timezone.utc).isoformat(), 0
    with change(folder / "evidence.json") as known_files:
        os.chmod(folder / "evidence.json", 0o644)
        if a.do == "add":
            for p in sorted(root.rglob("*")):
                name = p.relative_to(root).as_posix()
                if not p.is_file() or p.is_symlink() or hostmap.SEGMENT.search(p.name) and p.suffix.lower() != ".e01":
                    continue                                        # E02 and up belong to their E01
                if name in known_files and name not in acquired:
                    continue
                print(f"Hashing {name}", file=sys.stderr)
                parts = hostmap.segments(p)
                was, sums = known_files.get(name), hash_files(parts)
                disk, about = check_e01(p, acquired.get(name)) if p.suffix.lower() == ".e01" else (None, "")
                e = {"path": name, "label": name if name.startswith(("logs/", "memory/")) else p.name, "parts": [x.name for x in parts], "bytes": sum(x.stat().st_size for x in parts),
                     **sums, "disk": disk, "added": at, "added_by": a.by, **({k: was[k] for k in ("sha256", "added", "added_by")} if was else {}), "acquired": acquired.get(name)}
                e["ok"], e["status"] = judge(e, sums, disk, about)
                known_files[name] = {**e, "checked": at, "checked_by": a.by}
                note = f"registered {name}, sha256 {sums['sha256']}: {e['status']}"
                bad += not e["ok"]
                print(f"{'ok      ' if e['ok'] else 'PROBLEM '} {name}: {e['status']}")
                write_custody(folder, at, a.by, note)
        else:
            for name, e in known_files.items():
                p = root / name
                print(f"Hashing {name}", file=sys.stderr)
                if not p.is_file():
                    e["ok"], e["status"] = False, "MISSING"
                else:
                    disk, about = check_e01(p, e.get("acquired")) if p.suffix.lower() == ".e01" else (None, "")
                    e["ok"], e["status"] = judge(e, hash_files(hostmap.segments(p)), disk, about)
                e.update(checked=at, checked_by=a.by)
                bad += not e["ok"]
                print(f"{'ok      ' if e['ok'] else 'PROBLEM '} {name}: {e['status']}")
                write_custody(folder, at, a.by, f"checked {name}: {e['status']}")
            new_files = [p.relative_to(root).as_posix() for p in sorted(root.rglob("*")) if p.is_file() and p.relative_to(root).as_posix() not in known_files
                         and not (hostmap.SEGMENT.search(p.name) and p.suffix.lower() != ".e01")]
            for name in new_files:
                print(f"NEW      {name}: not registered. Run: case.py evidence {a.case} add --by {a.by}")
            bad += len(new_files)
    return 1 if bad else 0


def write_custody(folder: Path, at: str, by: str, did: str) -> None:
    records.append(folder / "custody.jsonl", {"at": at, "by": by, "did": did})
    os.chmod(folder / "custody.jsonl", 0o644)


def decide(case: str, by: str, entry: dict, tell: str) -> None:
    """Save what a person decided on the host, and tell the case's agents."""
    folder, at = records.ROOT / case, datetime.now(timezone.utc).isoformat()
    folder.mkdir(exist_ok=True)
    for name, e in (("texts", {**entry, "by": by, "written_by": by, "at": at}),
                    ("messages", {"id": f"M-{secrets.token_hex(4)}", "at": at, "from": f"investigator {by}", "to": "team", "text": tell, "refs": [], "about": None, "verified_person": True})):
        records.append(folder / f"{name}.jsonl", e)
        if os.geteuid() == 0:                                       # the MCP server adds to these too
            for p in (folder, folder / f"{name}.jsonl"):
                os.chown(p, records.ROOT.stat().st_uid, records.ROOT.stat().st_gid)


def go_ahead(a):
    known(a.case)
    records.ROOT = data_dir() / "findings"
    state = data_dir() / "state" / a.case
    rows = records.evidence_list(load(state / "manifest.json"), load(state / "logs.json"), load(data_dir() / "custody" / a.case / "evidence.json"))
    for r in rows:
        print(plain(f"{r['name']}\n  {r['status']}, {r.get('records') or 0:,} records. {r['integrity']}"))
        if r.get("file_check"):
            print(plain(f"  {r['files']:,} files; {r['file_check']}"))
        elif r.get("files"):
            print(plain(f"  {r['files']:,} files"))
        for k in ("regions", "event_logs", "artifacts", "missing", "problems"):
            if r.get(k):
                print(plain(f"  {k.replace('_', ' ')}: {', '.join(r[k])}"))
    if not rows:
        sys.exit("There is no evidence on this case yet.")
    if a.by:
        decide(a.case, a.by, {"kind": "go_ahead", "depth": a.depth, "evidence": rows, "note": ""}, f"Go ahead, at {a.depth} depth.")
    g = records.approved_text(a.case, "go_ahead")
    print(f"\nGo-ahead: {g['by']}, {g['at'][:16]}, {g['depth']} depth." + (f" Changed since: {', '.join(new)}" if (new := records.new_since(g, rows)) else "") if g else f"\nNo go-ahead yet. To give it: case.py go-ahead {a.case} --by NAME")


def use_index(a):
    """Look at an existing index, show what is in it, and copy it into the case after a yes."""
    known(a.case)
    folder, out = data_dir() / "findings" / a.case, data_dir() / "state" / a.case / "formats"
    request = {"id": f"I-{secrets.token_hex(4)}", "index": a.index, "all_from": a.all_from, "by": a.by}

    def send(mode, wait):
        folder.mkdir(exist_ok=True)
        records.append(folder / "formats.jsonl", {**request, "mode": mode, "approved_by": a.by, "at": datetime.now(timezone.utc).isoformat()})
        if os.geteuid() == 0:
            for p in (folder, folder / "formats.jsonl"):
                os.chown(p, (data_dir() / "findings").stat().st_uid, (data_dir() / "findings").stat().st_gid)
        path, end = out / f"{request['id']}-{mode}.json", time.monotonic() + wait
        while not path.exists():
            if time.monotonic() > end:
                sys.exit("No answer from the loader. Is it running? sudo docker compose ps loader")
            time.sleep(0.3)
        return json.loads(path.read_text())
    got = send("index-look", 120)
    if got["status"] != "fits":
        sys.exit(plain("\n".join(got["problems"])))
    print(plain(f"{got['index']}: {got['records']:,} records, {got['from']} to {got['to']}"))
    for h in got["hosts"]:
        print(plain(f"  {h['evidence']}: {h['records_seen']:,} records, named {', '.join(h['computer_names']) or '-'}" + ("" if h["has_evidence_file"] else "  NO MATCHING EVIDENCE FILE")))
    for w in got["warnings"]:
        print(plain(f"  warning  {w}"))
    if input("Copy it into this case? [y/N] ").strip().lower() != "y":
        return print("Nothing was copied.")
    done = send("index-load", 7 * 86400)
    print(plain(f"{done['status']}: {done.get('records', 0):,} records\n" + "\n".join(f"  {k}: {v}" for k, v in done.get("hosts", {}).items()) + "".join(f"\n  PROBLEM  {p}" for p in done["problems"])))
    return 0 if done["status"] == "loaded" else 1


def briefing(a):
    known(a.case)
    records.ROOT = data_dir() / "findings"
    if a.file:
        if not a.by:
            sys.exit("Say who wrote it: --by NAME")
        decide(a.case, a.by, {"kind": "briefing", "text": Path(a.file).read_text().strip()}, "The briefing changed. Read it in case_status before you go on.")
    b = records.approved_text(a.case, "briefing")
    print(plain(f"{b['text']}\n\nWritten by {b['written_by']}, approved by {b['by']}, {b['at'][:16]}") if b else "No briefing yet.")


def logs(a):
    asked = {r["id"]: r for r in lines(data_dir() / "findings" / a.case / "formats.jsonl")}
    every = load(data_dir() / "state" / a.case / "logs.json")
    if groups := records.unread(every):
        print("\n".join(plain(f"{g['name']}  not read, {g['files']:,} files") for g in groups))
    hidden = {k for g in groups for k in g["parts"]} | {k for k, e in every.items() if e["status"] == "part_of"}
    for name, e in sorted((k, e) for k, e in every.items() if k not in hidden):
        print(f"\n{name}  {e['status']}" + (f"  {e.get('records', '?')} records, read as '{e['log_type']}' by {e['format_by']}'s agent" if "format_by" in e else ""))
        if r := asked.get(e.get("format_id")):
            print(plain(f"  Why:    {r['format'].get('explanation', '-')}\n  Fields: {', '.join(f'{k}={v}' for k, v in r['format'].get('fields', {}).items()) or '-'}\n  Time:   {r['format'].get('time') or 'none'}"))
        if part := e.get("partial"):
            print(plain(f"  PARTIAL {part['loaded']:,} of {part['of']:,} records, approved by {part['approved_by']}\n  Kept:   {json.dumps(part['keep'])}\n  Reason: {part['why']}"))
        if e.get("cloud"):
            print(plain(f"  {e.get('files', 0):,} files; {e.get('file_check')}"))
        for w in e.get("warnings", []) + e.get("limits", []):
            print(plain(f"  warning {w}"))


def questions(a):
    """Everything the agents asked, and who answered."""
    folder = data_dir() / "findings" / a.case
    answers = {x["id"]: x for x in lines(folder / "answers.jsonl")}
    for q in lines(folder / "questions.jsonl"):
        x = answers.get(q["id"])
        print(plain(f"\n{q['at'][:16]}  {q['id']}  {q['agent']}'s agent: {q['question']}\n  Why:    {q['reason']}\n  Answer: "
                    + (f"{x['by']}: {'yes ' if x['ok'] else 'no ' if x['ok'] is False else ''}{x['text']}" if x else "WAITING")))


def usage(a):
    """What each run used, by model. Costs are list prices, so an estimate; your invoice is the real figure."""
    known(a.case)
    rows = records.sift_lines(data_dir() / "audit", a.case)
    every = records.runs(rows)
    if not every:
        return print("Nothing recorded yet.")
    for r in every:
        t = r["tokens"]
        print(plain(f"{r['from'][:16]} to {r['to'][11:16]} UTC  {r['agent']}  {r['model']}  effort {r['effort']}  run {r['session'][:8]}\n"
                    f"  {r['replies']} replies. Tokens: {t['input']:,} new, {t['cache_write_5m'] + t['cache_write_1h']:,} written to cache, {t['cache_read']:,} read from cache, {t['output']:,} out\n"
                    f"  about ${r['usd']:.2f}" + ("" if r["price"] == "list" else f" ({r['price']})")))
    for who in dict.fromkeys(r["agent"] for r in every):
        mine, limit = sum(r["usd"] for r in every if r["agent"] == who), next(r["limit_usd"] for r in reversed(every) if r["agent"] == who)
        print(f"{who}: about ${mine:.2f}" + (f" of ${limit:.2f}" if limit else ", no limit"))
    if refused := sum(1 for r in rows if r.get("refused")):
        print(f"{refused} call(s) refused because of the limit")


def seconds(a: str, b: str) -> float:
    return max(0.0, (datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds())


def measure(case: str, who: str = "") -> dict:
    """What one case's agents did and used, or one agent of it, from the logs on this host."""
    mine = lambda rows: [r for r in rows if who in ("", r["agent"])]
    records.ROOT = data_dir() / "findings"
    rows = sorted(mine(records.sift_lines(data_dir() / "audit", case)), key=lambda r: r["at"])
    every, asked = records.runs(rows), {r["call"]: r for r in rows if r["event"] == "PreToolUse" and r.get("call")}
    ended = [r for r in rows if r["event"] in ("PostToolUse", "PostToolUseFailure")]
    failed = [r for r in ended if r["event"] == "PostToolUseFailure"]
    sized = [r for r in ended if "output_bytes" in r]
    kinds = collections.Counter("shell" if r["tool"] == "Bash" else "rocketir" if r["tool"].startswith("mcp__rocketir__") else "other" for r in rows if r["event"] == "PreToolUse" and not r.get("refused"))
    said = lambda r: {"tool": r["tool"].removeprefix("mcp__rocketir__"), "input": r.get("input", "")[:300], "bytes": r.get("output_bytes"), **({"error": r["error"]} if r.get("error") else {})}
    scripts = mine([json.loads(p.read_text()) for p in sorted((records.ROOT / case / "runs").glob("R-*.json"))])
    answers = {x["id"]: x for x in records.lines(case, "answers")}
    questions = mine(records.lines(case, "questions"))
    return {"case": f"{case}/{who}" if who else case, "method": known(case).get("method") or "not set", "models": sorted({f"{r['model']} ({r['effort']})" for r in every}), "sessions": len({r["session"] for r in every}),
            "from": rows[0]["at"] if rows else None, "to": rows[-1]["at"] if rows else None, "elapsed_seconds": seconds(rows[0]["at"], rows[-1]["at"]) if rows else 0,
            "tool_seconds": sum(seconds(asked[r["call"]]["at"], r["at"]) for r in ended if r.get("call") in asked), "waiting_for_person_seconds": sum(seconds(q["at"], answers[q["id"]]["at"]) for q in questions if q["id"] in answers),
            "replies": sum(r["replies"] for r in every), "tokens": {k: sum(r["tokens"][k] for r in every) for k in records.KINDS}, "usd": round(sum(r["usd"] for r in every), 2),
            "calls": {k: kinds[k] for k in ("shell", "rocketir", "other")}, "refused_for_spending": sum(1 for r in rows if r.get("refused")), "failed_calls": len(failed), "output_bytes": sum(r["output_bytes"] for r in sized) if sized or not ended else None,
            "output_not_measured": len(ended) - len(sized), "scripts_saved": len(scripts), "scripts_failed": sum(x["exit_code"] != 0 for x in scripts), "questions_asked": len(questions),
            "findings": dict(collections.Counter(f["state"] for f in mine(records.findings(case)))), "biggest_outputs": [said(r) for r in sorted(sized, key=lambda r: -r["output_bytes"])[:5]], "failures": [said(r) for r in failed[:10]]}


def compare(a):
    """Runs side by side. It counts what was used and what went wrong; whether the answers are right is for a person to judge."""
    if bad := [c for c in a.cases if not re.fullmatch(CASE + f"(/{NAME})?", c)]:
        sys.exit(f"Write a case as ir-2026-0001, or one agent of it as ir-2026-0001/lionel: {bad[0]}")
    all_of = [measure(*c.split("/")) for c in dict.fromkeys(a.cases)]
    span = lambda s: f"{int(s) // 3600}h {int(s) % 3600 // 60:02}m" if s >= 3600 else f"{int(s) // 60}m {int(s) % 60:02}s"
    size = lambda n: "not recorded" if n is None else f"{n / 1000:,.1f} KB"
    table = [("Method", lambda m: m["method"]), ("Model (effort)", lambda m: ", ".join(m["models"]) or "nothing recorded"), ("Sessions", lambda m: m["sessions"]), ("First to last call", lambda m: span(m["elapsed_seconds"])),
             ("  time in tools", lambda m: span(m["tool_seconds"])), ("  questions waiting on you", lambda m: span(m["waiting_for_person_seconds"])), ("Cost, list price", lambda m: f"${m['usd']:.2f}"), ("Replies", lambda m: f"{m['replies']:,}"),
             ("Tokens in, new", lambda m: f"{m['tokens']['input']:,}"), ("Tokens in, to cache", lambda m: f"{m['tokens']['cache_write_5m'] + m['tokens']['cache_write_1h']:,}"), ("Tokens in, from cache", lambda m: f"{m['tokens']['cache_read']:,}"), ("Tokens out", lambda m: f"{m['tokens']['output']:,}"),
             ("Tool output to the model", lambda m: size(m["output_bytes"]) + (f" ({m['output_not_measured']} calls unmeasured)" if m["output_not_measured"] and m["output_bytes"] is not None else "")), ("Shell commands", lambda m: m["calls"]["shell"]), ("RocketIR calls", lambda m: m["calls"]["rocketir"]), ("Other tool calls", lambda m: m["calls"]["other"]),
             ("Failed calls", lambda m: m["failed_calls"]), ("Refused at the limit", lambda m: m["refused_for_spending"]), ("Scripts kept (rir-run)", lambda m: m["scripts_saved"]), ("  ended in an error", lambda m: m["scripts_failed"]), ("Questions asked", lambda m: m["questions_asked"]),
             ("Findings", lambda m: ", ".join(f"{n} {k.lower()}" for k, n in m["findings"].items()) or "none")]
    rows = [("", *(m["case"] for m in all_of)), *((name, *(plain(str(get(m))) for m in all_of)) for name, get in table)]
    wide = [max(len(r[n]) for r in rows) for n in range(len(all_of) + 1)]
    for r in rows:
        print("  ".join(x.ljust(w) for x, w in zip(r, wide)).rstrip())
    one = lambda text: plain(" ".join(str(text).split()))[:150]
    for m in all_of:
        if m["biggest_outputs"] or m["failures"]:
            print(f"\n{m['case']}, {plain(m['method'])}")
        for x in m["biggest_outputs"]:
            print(f"  big output  {size(x['bytes']):>12}  {x['tool']}: {one(x['input'])}")
        for x in m["failures"]:
            print(f"  failed      {x['tool']}: {one(x['input'])}\n              {one(x.get('error', 'no message recorded'))}")
    if a.json:
        Path(a.json).write_text(json.dumps(all_of, indent=1))
        print(f"\nEverything above, and more, is in {a.json}")


def checklist(a):
    """Questions and hosts, and how each was closed. A person can close one too."""
    known(a.case)
    records.ROOT = data_dir() / "findings"
    state = data_dir() / "state" / a.case
    every = lambda: records.checklist(a.case, load(state / "manifest.json"), load(state / "logs.json"))
    if a.skip:
        it = next((i for i in every() if i["item"] == a.skip), None)
        if not it or not a.by or not a.why:
            sys.exit(f"No item {a.skip}" if not it else "Say who and why: --by NAME --why \"...\"")
        folder = records.ROOT / a.case
        folder.mkdir(exist_ok=True)
        records.append(folder / "closed.jsonl", {"kind": it["kind"], "text": it["text"], "result": "not_possible", "summary": a.why, "findings": [], "searches": [], "by": a.by, "at": datetime.now(timezone.utc).isoformat()})
        if os.geteuid() == 0:                                       # the MCP server adds to it too
            for p in (folder, folder / "closed.jsonl"):
                os.chown(p, records.ROOT.stat().st_uid, records.ROOT.stat().st_gid)
    for i in every():
        c = i["closed"]
        print(plain(f"{'closed' if c else 'OPEN  '}  {i['item']}" + (f": {i['text']}" if i["kind"] == "question" else "") + (f"\n          {c['result'].replace('_', ' ')}, by {c['by']}: {c['summary']}" if c else "")))
    return 1 if records.still_open(every()) else 0


def health(a):
    """What could stop work or lose evidence soon. Exit code 1 if anything needs attention, so a timer can run it."""
    root, bad = data_dir(), []
    disk = shutil.disk_usage(root)
    free = disk.free / disk.total
    print(f"Disk: {disk.free / 1e9:.0f} GB free, {free:.0%}")
    if free < 0.15:
        bad.append(f"Only {free:.0%} of the disk is free. OpenSearch stops placing data at 10% to 15%, and refuses writes at 5%.")
    for what, crt in (("Server certificate", root / "secrets/mcp/tls/mcp.crt"), ("Lab CA", root / "secrets/ca.crt")):
        p = subprocess.run(["openssl", "x509", "-enddate", "-noout", "-in", str(crt)], capture_output=True, text=True)
        if p.returncode:
            bad.append(f"{what}: can't read {crt}")
            continue
        end = datetime.strptime(p.stdout.strip().split("=", 1)[1], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (end - datetime.now(timezone.utc)).days
        print(f"{what}: {days} days left")
        if days < 60:
            bad.append(f"{what} ends in {days} days. " + ("Run host/setup-host.sh again." if "Server" in what else "Every agent machine will need a new one."))
    for path in sorted([*root.glob("audit/ir-*/mcp.jsonl"), *root.glob("findings/ir-*/*.jsonl"), *root.glob("custody/ir-*/*.jsonl")]):
        name = path.relative_to(root)
        try:
            lines(path)
        except ValueError as e:
            bad.append(f"{name} has a damaged line: {e}")
        if n := path.read_bytes().count(records.CUT_OFF):
            bad.append(f"{name}: {n} entr{'y was' if n == 1 else 'ies were'} cut short")
    for path in sorted(root.glob("state/ir-*/logs.json")):
        if any(v.get("status") == "loading" for v in load(path).values()) and time.time() - path.stat().st_mtime > 6 * 3600:
            bad.append(f"{path.parent.name}: a log has been loading for over 6 hours with no news")
    if NFS.exists() and (old := set(NFS.read_text().splitlines()) - set(shares(load(root / "secrets/mcp/tokens.json")))):
        bad += [f"Still shared after its agent's key ran out: {x.split()[0]}. Run case.py shut-off for that case." for x in sorted(old)]
    refused = root / "audit/refused-sign-ins.jsonl"
    day = [r for r in lines(refused) if time.time() - datetime.fromisoformat(r["at"]).timestamp() < 86400]
    print(f"Refused sign-ins, last 24 hours: {len(day)}")
    for (machine, why), n in collections.Counter((r["machine"], r["why"]) for r in day).most_common(5):
        print(f"  {machine}: {why}, {n}x")
    for b in bad:
        print(f"ATTENTION: {b}")
    print("Needs attention" if bad else "All good")
    return 1 if bad else 0


def crosscheck(a):
    """Every tool call is logged twice: by the SIFT machine and by the MCP server. They should match."""
    def count(rows): return collections.Counter((r["agent"], r["tool"], r["args_sha256"]) for r in rows)
    server = count(r for r in lines(data_dir() / "audit" / a.case / "mcp.jsonl") if r.get("event") == "asked")
    sift, own_challenges = [], []
    for r in records.sift_lines(data_dir() / "audit", a.case):
        if r["event"] == "PreToolUse" and r["tool"].startswith("mcp__rocketir__") and not r.get("refused"):
            sift.append({**r, "tool": r["tool"].removeprefix("mcp__rocketir__")})
            if r["tool"].endswith("__challenge_finding") and r.get("subagent") != "finding-skeptic":
                own_challenges.append(r)
    for r in own_challenges:
        print(f"NOT THE SKEPTIC: {r['agent']}'s own agent recorded a challenge at {r['at'][:16]}: {r['input'][:160]}")
    outside, unsent = server - count(sift), count(sift) - server
    for (who, tool, _), n in outside.items():
        print(f"OUTSIDE THE HARNESS: {who} called {tool} {n}x with no matching entry from its machine")
    for (who, tool, _), n in unsent.items():
        print(f"Not received: {who} tried {tool} {n}x but the server has no record (blocked, refused or offline)")
    print(f"{sum(server.values())} server calls, {sum(outside.values())} unexplained")
    return 1 if outside else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("new"); p.add_argument("title"); p.add_argument("--by", required=True)
    p.add_argument("--about", default="", help="anything else you know so far, in your own words")
    p.add_argument("--local-only", action="store_true", help="only your own Ollama models may work on it"); p.set_defaults(run=new)
    sub.add_parser("health").set_defaults(run=health)
    sub.add_parser("cases").set_defaults(run=lambda a: [print(f"{k}  {v['title']}{'  [local only]' if v['local_only'] else ''}") for k, v in load(data_dir() / "secrets/cases.json").items()])
    p = sub.add_parser("new-run"); p.add_argument("source_case", metavar="case"); p.add_argument("--only", choices=("plaso", "disk"), required=True); p.add_argument("--by", required=True); p.set_defaults(run=new_run)
    p = sub.add_parser("method"); p.add_argument("case"); p.add_argument("text"); p.set_defaults(run=method)
    p = sub.add_parser("compare"); p.add_argument("cases", nargs="+", metavar="case"); p.add_argument("--json", metavar="FILE"); p.set_defaults(run=compare)
    p = sub.add_parser("agent"); p.add_argument("case"); p.add_argument("name"); p.add_argument("--vm", required=True, help="the SIFT machine's IP")
    p.add_argument("--hours", type=float, default=72); p.add_argument("--source", metavar="FOLDER"); p.set_defaults(run=agent)
    p = sub.add_parser("shut-off"); p.add_argument("case"); p.add_argument("name", nargs="?"); p.set_defaults(run=shut_off)
    for c, f in (("agents", agents), ("logs", logs), ("questions", questions), ("findings", findings), ("usage", usage), ("crosscheck", crosscheck)):
        p = sub.add_parser(c); p.add_argument("case"); p.set_defaults(run=f)
    p = sub.add_parser("checklist"); p.add_argument("case"); p.add_argument("--skip", metavar="ITEM", help="close it yourself, e.g. Q2 or WS-07.E01"); p.add_argument("--why"); p.add_argument("--by"); p.set_defaults(run=checklist)
    p = sub.add_parser("evidence"); p.add_argument("case"); p.add_argument("do", nargs="?", choices=("add", "verify")); p.add_argument("--by")
    p.add_argument("--acquired", action="append", default=[], metavar="FILE=HASH"); p.set_defaults(run=evidence)
    p = sub.add_parser("briefing"); p.add_argument("case"); p.add_argument("--by"); p.add_argument("--file"); p.set_defaults(run=briefing)
    p = sub.add_parser("use-index"); p.add_argument("case"); p.add_argument("index"); p.add_argument("--by", required=True); p.add_argument("--all-from", metavar="FILE", help="the whole index is this one evidence file"); p.set_defaults(run=use_index)
    p = sub.add_parser("go-ahead"); p.add_argument("case"); p.add_argument("--by"); p.add_argument("--depth", choices=("standard", "comprehensive"), default="standard"); p.set_defaults(run=go_ahead)
    a = ap.parse_args()
    if getattr(a, "case", None) and not re.fullmatch(CASE, a.case):
        sys.exit("Case numbers look like ir-2026-0001")
    r = a.run(a)
    return r if isinstance(r, int) else 0


if __name__ == "__main__":
    sys.exit(main())
