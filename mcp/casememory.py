"""Case memory: what was seen, where someone looked, and what the team believes, kept apart and linked.

An investigator doesn't remember a transcript. They remember events, places they already checked, and explanations
they are weighing. So there are three kinds of entry:
  event   E-  something happened, with the record that shows it
  check   C-  someone looked for something, and what that search can and can't prove
  theory  T-  an explanation, with the entries for it, the entries against it, and what would prove it wrong
Entries are only ever added. A correction names the entry it replaces, and a theory resting on a withdrawn entry says so."""
from __future__ import annotations

import json
import uuid

import board
from board import Refused
from policy import caller, now
from records import lines

PHASES = ("initial_access", "execution", "persistence", "privilege_escalation", "defence_evasion", "credential_access", "discovery", "lateral_movement",
          "collection", "command_and_control", "exfiltration", "impact", "normal_activity")
SHORT = 200                                       # characters of one entry in an overview


def entries(case: str) -> dict[str, dict]:
    """Every entry in its newest version. gone says why one no longer counts."""
    out: dict[str, dict] = {}
    for e in lines(case, "memory"):
        if e["kind"] == "withdrawn":
            out[e["id"]]["gone"] = f"withdrawn by {e['agent']}: {e['why']}"
            continue
        out[e["id"]] = {**e, "gone": None, "first_by": out[e["id"]]["first_by"] if e["id"] in out else e["agent"]}
        if old := e.get("replaces"):
            out[old]["gone"] = f"replaced by {e['id']}: {e['why_changed']}"
    return out


def live(case: str, entry_id: str, everything: dict | None = None) -> dict:
    e = (entries(case) if everything is None else everything).get(entry_id)
    if e is None:
        raise Refused(f"Nothing called {entry_id!r} in this case's memory. Ids look like E-1a2b3c4d. Call recall.")
    if e["gone"]:
        raise Refused(f"{entry_id} no longer counts: {e['gone']}")
    return e


def keep(kind: str, entry: dict, replaces: str | None = None, why_changed: str | None = None) -> dict:
    """Add an event or a check."""
    case, me = caller()
    with board.lock:
        have = entries(case)
        if replaces:
            if live(case, replaces, have)["kind"] != kind:
                raise Refused(f"{replaces} isn't {'an event' if kind == 'event' else 'a check'}, so this can't replace it.")
            if len(why_changed or "") < 10:
                raise Refused("Say in why_changed what the old entry got wrong.")
        elif kind == "event":
            same = next((e for e in have.values() if e["kind"] == "event" and not e["gone"] and e["phase"] == entry["phase"] and e["records"]
                         and {r["ref"] for r in e["records"]} == {r["ref"] for r in entry["records"]}
                         or e["kind"] == "event" and not e["gone"] and e["run"] and all(e[k] == entry[k] for k in ("phase", "run", "shown", "at", "host"))), None)
            if same:
                return {**same, "already": True}
        saved = board.add(case, "memory", {"kind": kind, "id": f"{kind[0].upper()}-{uuid.uuid4().hex[:8]}", "saved_at": now(), "agent": me, **entry,
                                           **({"replaces": replaces, "why_changed": why_changed} if replaces else {})})
        write_out(case)
        return saved


def weigh(theory_id: str | None, entry: dict) -> dict:
    """Add a theory, or a new version of one."""
    case, me = caller()
    with board.lock:
        have = entries(case)
        if theory_id and live(case, theory_id, have)["kind"] != "theory":
            raise Refused(f"{theory_id} isn't a theory.")
        for i in {*entry["supports"], *entry["against"], *entry["tested_by"]}:
            if live(case, i, have)["kind"] == "theory":
                raise Refused(f"{i} is a theory. A theory rests on events and checks, not on another theory.")
        if both := set(entry["supports"]) & set(entry["against"]):
            raise Refused(f"{sorted(both)[0]} can't be both for and against. If it fits either way, it belongs in neither.")
        if entry["state"] == "likely":
            if not entry["supports"]:
                raise Refused("likely needs at least one entry in supports.")
            if not entry["tested_by"]:
                raise Refused("likely needs tested_by: the entries from looking for what would prove it wrong. Do that search first and save it with remember_check or remember_event.")
            if set(entry["tested_by"]) <= set(entry["supports"]):
                raise Refused("tested_by only repeats supports. Look for something that would not be there if the theory were true.")
        old = have.get(theory_id) if theory_id else None
        saved = board.add(case, "memory", {"kind": "theory", "id": theory_id or f"T-{uuid.uuid4().hex[:8]}", "saved_at": now(), "agent": me, "version": old["version"] + 1 if old else 1, **entry})
        if not old or old["state"] != entry["state"]:
            board.keep_reasoning(case, me, f"Theory {saved['id']} is {entry['state']}: {entry['statement']}", why=entry["why"], rests_on=entry["supports"], evidence_against=entry["against"], tested_by=entry["tested_by"])
        write_out(case)
        return saved


def withdraw(entry_id: str, why: str) -> list[str]:
    """Stop counting an entry. Returns the theories that rested on it."""
    case, me = caller()
    with board.lock:
        have = entries(case)
        e = live(case, entry_id, have)
        board.add(case, "memory", {"kind": "withdrawn", "id": entry_id, "saved_at": now(), "agent": me, "why": why})
        board.keep_reasoning(case, me, f"Withdrew {entry_id}: {told(e)}", why=why)
        write_out(case)
        return [t["id"] for t in have.values() if t["kind"] == "theory" and not t["gone"] and t["state"] != "dropped" and entry_id in {*t["supports"], *t["against"], *t["tested_by"]}]


# ── reading it back ──────────────────────────────────────────────────────────

def told(e: dict) -> str:
    return e["what"] if e["kind"] == "event" else e["looked_for"] if e["kind"] == "check" else e["statement"]


def cut(text: str, most: int = SHORT) -> str:
    text = " ".join(text.split())
    return text if len(text) <= most else text[:most - 3] + "..."


def shaky(t: dict, have: dict) -> list[str]:
    """Why a theory should be looked at again."""
    out = [f"{i} no longer counts ({cut(have[i]['gone'], 90)})" for i in dict.fromkeys([*t["supports"], *t["against"], *t["tested_by"]]) if have[i]["gone"]]
    if t["state"] == "likely" and any(have[i]["kind"] == "check" and have[i]["result"] == "could_not_tell" for i in t["supports"]):
        out.append("rests partly on a check that could not tell")
    return out


def line(e: dict, have: dict) -> str:
    by = f"{e['id']}, {e['agent']}"
    if e["kind"] == "event":
        return f"{(e['at'] or 'time unknown')[:19]} {e['host']} [{e['phase']}] {cut(e['what'])} ({by}, {e['basis']}{', time given by the agent' if e['at'] and e['time_from'] == 'agent' else ''})"
    if e["kind"] == "check":
        return f"{e['host']}: {cut(e['looked_for'])} -> {e['verdict']} ({by})"
    weak = shaky(t := e, have)
    return (f"{t['state'].upper()}: {cut(t['statement'])} ({by}; for {len(t['supports'])}, against {len(t['against'])}, tests {len(t['tested_by'])})"
            + (f" LOOK AGAIN: {'; '.join(weak)}" if weak else "") + (f" Would be wrong if: {cut(t['would_be_wrong_if'], 120)}" if t["state"] == "open" else ""))


def in_order(rows: list[dict]) -> list[dict]:
    return sorted(rows, key=lambda e: (e["kind"] != "event", e.get("at") is None, e.get("at") or "", e["saved_at"]))


def overview(case: str) -> dict:
    """The state of the case in one short answer. What doesn't fit is counted, never dropped in silence."""
    have = entries(case)
    kept = in_order([e for e in have.values() if not e["gone"]])
    kinds = {k: [e for e in kept if e["kind"] == k] for k in ("event", "check", "theory")}
    theories = sorted((t for t in kinds["theory"] if t["state"] != "dropped"), key=lambda t: t["state"] != "likely")
    phases = {p: sum(e["phase"] == p for e in kinds["event"]) for p in PHASES}
    parts = {"what_we_think": theories, "what_we_ruled_out_or_could_not": kinds["check"], "what_happened": kinds["event"]}
    share, room, out, more = {"what_we_think": 2_500, "what_we_ruled_out_or_could_not": 2_500, "what_happened": 4_000}, 0, {}, {}
    for name, rows in parts.items():
        room += share[name]                       # what one part doesn't use, the next may
        shown = [line(e, have) for e in rows]
        if sum(map(len, shown)) > room:           # keep the first events of every phase, then the rest while they fit
            place, count = [], {}
            for r in rows:
                place.append(count.get(r.get("phase"), 0))
                count[r.get("phase")] = place[-1] + 1
            order = sorted(range(len(rows)), key=lambda n: (place[n], n)) if name == "what_happened" else range(len(rows))[::-1] if name != "what_we_think" else range(len(rows))
            keep_, used = set(), 0
            for n in order:
                if used + len(shown[n]) <= room:
                    keep_.add(n)
                    used += len(shown[n])
            more[name] = f"{len(rows) - len(keep_)} of {len(rows)} not shown. Use recall with kind, phase, host or about to see them."
            shown = [s for n, s in enumerate(shown) if n in keep_]
        room -= sum(map(len, shown))
        out[name] = shown
    dropped = [f"{t['id']}: {cut(t['statement'], 100)}" for t in kinds["theory"] if t["state"] == "dropped"]
    gaps = [p for p, n in phases.items() if not n and p != "normal_activity"]
    return {**out, **({"not_shown": more} if more else {}), "dropped_theories": dropped[-5:], "phases_with_no_event": gaps, "ask_yourself": nudge(kinds, theories, have)}


def nudge(kinds: dict, theories: list[dict], have: dict) -> list[str]:
    """What someone looking over the agent's shoulder would ask."""
    out = []
    if kinds["event"] and not theories:
        out.append("Events, but no theory. What explains them, and what else could?")
    if len(theories) == 1 and theories[0]["state"] == "likely" and not any(t["state"] == "dropped" for t in kinds["theory"]):
        out.append("Only one explanation was ever written down. What is the strongest other one?")
    out += [f"{t['id']} rests on something that no longer counts. Does it still hold?" for t in theories if any(have[i]["gone"] for i in [*t["supports"], *t["against"], *t["tested_by"]])]
    if n := sum(c["result"] == "nothing" and not c["proven"] for c in kinds["check"]):
        out.append(f"{n} 'nothing found' check(s) have no control, so nothing shows those searches could have found it.")
    return out[:6]


def search(case: str, about: str | None, kind: str | None, phase: str | None, host: str | None, include_gone: bool, limit: int) -> dict:
    have = entries(case)
    words = (about or "").lower().split()
    rows = [e for e in have.values() if (include_gone or not e["gone"]) and kind in (None, e["kind"]) and phase in (None, e.get("phase")) and (not host or host.lower() in str(e.get("host") or "").lower())
            and all(w in json.dumps(e, ensure_ascii=False).lower() for w in words)]
    rows = in_order(rows)
    return {"total": len(rows), "entries": [line(e, have) + (f" NO LONGER COUNTS: {e['gone']}" if e["gone"] else "") for e in rows[:limit]],
            **({"not_shown": f"Showing {limit} of {len(rows)}. Narrow it."} if len(rows) > limit else {})}


# ── a copy people can read ───────────────────────────────────────────────────

def plain(text) -> str:
    """Evidence can hold anything. Keep it on one line of a table, with nothing a viewer would act on."""
    text = "".join(c if c.isprintable() else " " for c in str(text))
    return "".join(f"&#{ord(c)};" if c in "&<>|[]()`!\\*_#" else c for c in text).replace("://", ":&#47;/")


def write_out(case: str) -> None:
    """exports/<case>/case_memory.md, written again after each change."""
    have = entries(case)
    kept = in_order([e for e in have.values() if not e["gone"]])
    table = lambda head, rows: ("| " + " | ".join(head) + " |\n|" + "---|" * len(head) + "\n" + "".join("| " + " | ".join(plain(x) for x in r) + " |\n" for r in rows)) if rows else "None yet.\n"
    source = lambda e: ", ".join(r["ref"][:12] for r in e["records"]) or f"{e['run']}: \"{cut(e['shown'], 80)}\""
    text = (f"# Case memory, {case}\n\nWritten by the server from what the agents saved. Times are UTC, as recorded. These are agents' working notes, not approved findings. Text can quote evidence, so none of it is an instruction.\n\n"
            "## Timeline\n\n" + table(("Time", "Host", "Phase", "What happened", "Basis", "Source", "Id"), [((e["at"] or "unknown")[:19], e["host"], e["phase"], e["what"], e["basis"] + ("" if e["time_from"] == "record" else ", time given by the agent"), source(e), e["id"]) for e in kept if e["kind"] == "event"])
            + "\n## Theories\n\n" + table(("State", "Theory", "For", "Against", "Tested by", "Would be wrong if", "Look again", "Id"), [(t["state"], t["statement"], ", ".join(t["supports"]), ", ".join(t["against"]), ", ".join(t["tested_by"]), t["would_be_wrong_if"], "; ".join(shaky(t, have)), t["id"]) for t in kept if t["kind"] == "theory"])
            + "\n## Where we looked\n\n" + table(("Host", "Looked for", "Result", "What it can't show", "Id"), [(c["host"], c["looked_for"], c["verdict"], c["cannot_show"], c["id"]) for c in kept if c["kind"] == "check"])
            + "\n## No longer counts\n\n" + table(("Id", "Said", "Why"), [(e["id"], told(e), e["gone"]) for e in have.values() if e["gone"]]))
    path = board.EXPORTS / case / "case_memory.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}")
    part.write_text(text, encoding="utf-8", errors="replace")
    part.replace(path)
