"""Find clocks that were wrong. Times in the index are never changed; this only reports.

Within a host: recorded time changes, and event logs whose record numbers go up while the time goes back.
Between hosts: Windows gives one Kerberos logon the same GUID on the domain controller, the
source and the target, so the gap between those records shows how far apart their clocks were."""
import collections
import re
from datetime import datetime, timezone

SECOND = 1_000_000
JUMP, NEEDED, SPREAD = 60 * SECOND, 3, 2 * SECOND
NO_GUID = "{00000000-0000-0000-0000-000000000000}"


def when(text) -> int | None:
    try:
        t = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", str(text).strip()).replace("Z", "+00:00"))
    except ValueError:
        return None
    return round((t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp() * SECOND)


def iso(us: int) -> str:
    return datetime.fromtimestamp(us / SECOND, timezone.utc).isoformat(timespec="seconds")


class Watch:
    """Fed every event log record while a host loads."""

    def __init__(self):
        self.order, self.changes, self.guids = collections.defaultdict(set), {}, set()

    def see(self, doc: dict) -> None:
        us, eid, win = doc.get("ts_us"), doc.get("event_id"), doc.get("win", {})
        if us is None or doc.get("channel") == "ForwardedEvents":
            return
        if doc.get("record_id") is not None:
            self.order[f"{doc.get('source_path')} {doc.get('channel')}"].add((doc["record_id"], us))
        if (eid == 4616 and doc.get("channel") == "Security") or (eid == 1 and "Kernel-General" in str(doc.get("provider"))):
            old, new = when(win.get("PreviousTime") or win.get("OldTime")), when(win.get("NewTime"))
            if old is not None and new is not None and abs(new - old) >= 5 * SECOND:
                self.changes[(old, new)] = {"at": iso(us), "from": iso(old), "to": iso(new), "seconds": round((new - old) / SECOND),
                                            "by": win.get("ProcessName") or win.get("Reason") or "not recorded"}
        role = {4769: "before", 4648: "before", 4624: "after"}.get(eid)
        if role and doc.get("channel") == "Security":
            for k in ("LogonGuid", "TargetLogonGuid"):
                g = str(win.get(k, "")).lower()
                if len(g) == 38 and g != NO_GUID:
                    self.guids.add((g, us, role))

    def report(self) -> dict:
        steps, unsure = [], []
        for log, seen in self.order.items():
            rows = sorted(seen)
            if len({r for r, _ in rows}) < len(rows):      # numbers restart when a log is cleared
                unsure.append(log)
                continue
            for (_, before), (number, after) in zip(rows, rows[1:]):
                if after < before - JUMP:
                    steps.append({"log": log, "record_id": number, "at": iso(after), "went_back_seconds": round((before - after) / SECOND)})
        big = sorted(self.changes.values(), key=lambda c: -abs(c["seconds"]))
        return {"time_changes": big[:20], "time_changes_total": len(big), "went_back": steps[:20], "went_back_total": len(steps),
                "order_not_checked": sorted(unsure)[:20]}


def between(hosts: dict[str, list]) -> dict:
    """hosts: label -> [(guid, time, role)]. Says how far each host ran ahead of another, and when."""
    first = {h: {} for h in hosts}
    for h, rows in hosts.items():
        for g, us, role in rows:
            key = (g, role)
            first[h][key] = min(us, first[h].get(key, us))
    gaps = collections.defaultdict(list)
    for a in hosts:
        for (g, role), us in first[a].items():
            if role == "before":
                for b in hosts:
                    if b != a and (g, "after") in first[b]:
                        gaps[(b, a, iso(us)[:10])].append(first[b][(g, "after")] - us)
    found = []
    for (b, a, day), ds in sorted(gaps.items()):
        ds.sort()
        # Tickets are reused for hours, so most gaps are too long. The shortest group of agreeing gaps is the clock difference.
        best = next((ds[i] for i in range(len(ds) - NEEDED + 1) if ds[i + NEEDED - 1] - ds[i] <= SPREAD), None)
        if best is None:
            continue
        seconds, last = round(best / SECOND), found[-1] if found else None
        if last and (last["host"], last["compared_with"]) == (b, a) and abs(last["ahead_seconds"] - seconds) <= 2:
            last["to"] = day
            last["matches"] += len(ds)
        else:
            found.append({"host": b, "compared_with": a, "from": day, "to": day, "ahead_seconds": seconds, "matches": len(ds)})
    # A workstation may have one domain logon a day. If no day was enough, try all days together.
    paired, days = {(f["host"], f["compared_with"]) for f in found}, collections.defaultdict(list)
    for (b, a, day), ds in gaps.items():
        if (b, a) not in paired:
            days[(b, a)] += [(d, day) for d in ds]
    for (b, a), ds in sorted(days.items()):
        ds.sort()
        if best := next((ds[i:i + NEEDED] for i in range(len(ds) - NEEDED + 1) if ds[i + NEEDED - 1][0] - ds[i][0] <= SPREAD), None):
            used = sorted(day for _, day in best)
            found.append({"host": b, "compared_with": a, "from": used[0], "to": used[-1], "ahead_seconds": round(best[0][0] / SECOND), "matches": len(ds)})
    known = {x for f in found for x in (f["host"], f["compared_with"])}
    return {"measured": found, "unknown": sorted(set(hosts) - known)}
