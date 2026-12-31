#!/usr/bin/env python3
"""Run every tool call written in the playbooks, so an agent never copies a broken one.

Usage: check_playbooks.py <server url> <ca.crt> <token file> <image> [playbook folder]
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


async def main() -> int:
    url, ca, token, image, *rest = sys.argv[1:]
    folder = Path(rest[0]) if rest else Path(__file__).resolve().parent.parent / "sift/guides/playbooks"
    put = {"IMAGE": image, "USER": "itadmin", "FILE": "powershell.exe", "ADDRESS": "10.0.0.1", "KEY": "AKIAEXAMPLE", "START": "2026-11-02T00:00:00Z", "END": "2026-11-21T00:00:00Z"}
    bad = done = 0
    async with httpx.AsyncClient(verify=ssl.create_default_context(cafile=ca), trust_env=False, headers={"Authorization": f"Bearer {Path(token).read_text().strip()}"}, timeout=120) as h, \
            Client(streamable_http_client(url, http_client=h)) as c:
        for page in sorted(folder.glob("*.md")):
            for line in "\n".join(re.findall(r"```text\n(.*?)```", page.read_text(), re.S)).splitlines():
                name, _, args = line.partition(" ")
                r = await c.call_tool(name, json.loads(re.sub(r"\b(" + "|".join(put) + r")\b", lambda m: put[m[0]], args)))
                text = "\n".join(x.text for x in r.content if hasattr(x, "text"))
                status = json.loads(text).get("status") if text.startswith("{") else "rejected"
                done += 1
                if status not in ("ok", "no_results", "not_collected"):
                    bad += 1
                    print(f"{page.name}: {line[:120]}\n   {text[:300]}")
                else:
                    print(f"{page.stem:22} {status:13} {json.loads(text).get('total', ''):>6} {line[:90]}")
    print(f"{done - bad} of {done} calls work")
    return bad


sys.exit(1 if asyncio.run(main()) else 0)
