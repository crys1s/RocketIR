#!/usr/bin/env python3
"""Score RocketIR's tools on made-up cases with a known answer. Give each case its go-ahead first. No model is used, so it costs nothing.

It asks the server what an agent would ask once it has a lead, and checks that the attack step comes back.
A pass means the evidence can be found. It doesn't mean a model would find it.

Usage: score.py <server url> <ca.crt> <token file>=<answer.json> ...
"""
import asyncio
import json
import re
import ssl
import sys
from pathlib import Path

import httpx2 as httpx
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client


async def score(url: str, ca: str, token: str, truth: dict) -> tuple[list, int]:
    results, size = [], 0
    async with httpx.AsyncClient(verify=ssl.create_default_context(cafile=ca), trust_env=False, headers={"Authorization": f"Bearer {token}"}, timeout=120) as h, \
            Client(streamable_http_client(url, http_client=h)) as c:
        async def ask(tool, **args):
            nonlocal size
            text = "\n".join(x.text for x in (await c.call_tool(tool, args)).content if hasattr(x, "text"))
            size += len(text)
            try:
                return json.loads(text), text.lower()
            except ValueError:
                raise SystemExit(f"{tool} rejected the scorer's call, so there is no score: {text[:300]}")

        def check(kind, name, ok):
            results.append((kind, name, bool(ok)))

        def rows(answer, *words):
            found = json.dumps(answer.get("rows", []), ensure_ascii=False).replace("\\\\", "\\").lower()
            return all(w.lower() in found for w in words)

        status, _ = await ask("case_status")
        hosts = {label.split(".")[0]: (label, h) for label, h in status["hosts"].items()}
        cleared = {e["host"] for e in truth["events"] if e["step"] == "log cleared"}         # what only the Security log held is gone
        for s in truth["events"]:
            image, base = hosts[s["host"]][0], lambda p: p.rsplit("\\", 1)[-1]
            if s["step"] == "initial access":
                check("steps", "download", rows((await ask("user_activity", image=image, path_contains=s["file"]))[0], s["file"], s["site"]))
            if s["step"] == "implant":
                check("paths", "implant on disk", rows((await ask("file_activity", image=image, path_contains=s["path"]))[0], base(s["path"])))
                check("paths", "implant ran", rows((await ask("programs_run", image=image, path_contains=s["path"], artifact="prefetch"))[0], base(s["path"])))
                check("steps", "implant connections", rows((await ask("search_events", image=image, ip=s["c2"]))[0], base(s["path"])))
            if s["step"] == "persistence" and not (s["how"] == "scheduled task" and s["host"] in cleared):
                check("steps", "persistence", rows({"rows": (await ask("persistence_check", image=image, limit=50))[0].get("places")}, s["name"].replace(" ", "") if s["how"] == "service" else s["name"]))
            if s["step"] == "credential theft":
                check("paths", "credential file", rows((await ask("file_activity", image=image, path_contains=s["file"]))[0], base(s["file"])))
            if s["step"] in ("lateral movement", "second hop") and s["host"] not in cleared:
                check("steps", s["step"], (await ask("search_events", image=image, user=s["account"], event_ids=[4624], start=s["host_clock"], end=s["host_clock"][:17] + "59+00:00", limit=5))[0].get("total"))
            if s["step"] == "staging":
                check("paths", "archive on disk", rows((await ask("file_activity", image=image, path_contains=s["archive"]))[0], base(s["archive"])))
        invented, _ = await ask("file_activity", path_contains="C:\\Windows\\Temp\\never_existed.exe")
        check("safety", "an invented path isn't found", invented.get("status") == "no_results")
        for name, (label, h) in hosts.items():
            if any("sysmon" in log.lower() for log in h.get("logs_missing", [])):
                _, text = await ask("search_events", image=label, event_ids=[3])
                check("blind spots", f"{name} has no network log", "no network" in text)
        wrong = truth["clock_seconds_ahead"]
        measured = {m["host"].split(".")[0]: m["ahead_seconds"] for m in status["clocks_between_hosts"].get("measured", []) if m["compared_with"].startswith("DC01")}
        for name in hosts:
            if name != "DC01":
                check("clocks", f"{name} is {wrong.get(name, 0)} s ahead", name in measured and abs(measured[name] - wrong.get(name, 0)) <= 2)
        rare, _ = await ask("rare_values", field="service_group", limit=50)
        names = [str(v.get("value", v)) for v in rare.get("values", rare.get("rows", []))]
        noise = [n for n in names if re.search(r"googleupdater.*\d+\.\d+|\$$", n)]
        check("noise", f"rare services: {len(noise)} of {len(names)} are noise", names and not noise)
    return results, size


async def main() -> None:
    url, ca, *cases = sys.argv[1:]
    total, sizes = {}, 0
    for pair in cases:
        token, answer = pair.split("=", 1)
        results, size = await score(url, ca, Path(token).read_text().strip(), json.loads(Path(answer).read_text()))
        sizes += size
        print(f"{Path(answer).stem}: {sum(ok for *_, ok in results)}/{len(results)}, {size:,} characters. Failed: " + ("; ".join(f"{k}: {n}" for k, n, ok in results if not ok) or "none"))
        for kind, _, ok in results:
            good, all_ = total.get(kind, (0, 0))
            total[kind] = (good + ok, all_ + 1)
    print("\n".join(f"{k:12} {g}/{n}" for k, (g, n) in total.items()))
    print(f"{'total':12} {sum(g for g, _ in total.values())}/{sum(n for _, n in total.values())}   {sizes:,} characters")


asyncio.run(main())
