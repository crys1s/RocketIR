#!/usr/bin/env python3
"""Check an agent token and an investigator key with the server before a case opens.

    printf '%s\\n' TOKEN KEY | check-identity.py https://mcp.rir.lab:8443 ir-2026-0001 lionel
Prints "local" if only your own models may work on this case, else "any"."""
import json, ssl, sys, urllib.error, urllib.request

base, case, name = sys.argv[1:4]
web = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile="/etc/rir/ca.crt")))
for role in ("agent", "investigator"):
    try:
        with web.open(urllib.request.Request(base + "/whoami", headers={"Authorization": "Bearer " + sys.stdin.readline().strip()}), timeout=15) as r:
            got = json.load(r)
    except urllib.error.HTTPError as e:
        if e.code != 401:
            sys.exit(f"The server answered {e.code}")
        sys.exit(f"The server refused the {role} key: it is wrong, expired, or not for this machine.\n"
                 f"It sees this machine as {json.load(e).get('machine')}, which must match --vm on the host.")
    except OSError as e:
        sys.exit(f"Can't reach the MCP server: {e}")
    if got["role"] != role:
        sys.exit(f"That is {got['role']} key, where the {role} key belongs")
    if (got["case"], got["name"]) != (case, name):
        sys.exit(f"That key belongs to {got['name']} on {got['case']}")
print("local" if got["local_only"] else "any")
