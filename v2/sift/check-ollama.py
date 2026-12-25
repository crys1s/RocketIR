#!/usr/bin/env python3
"""Check your Ollama server before a case opens. Prints the context size it really gives the model.

    check-ollama.py http://10.0.20.30:11434 qwen3-coder:30b
"""
import json, sys, urllib.error, urllib.request

SMALLEST = 32768   # below this the rules and tool list leave too little room for evidence
base, model = sys.argv[1].rstrip("/"), sys.argv[2]
web = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def ask(path, body=None, wait=15):
    data = None if body is None else json.dumps(body).encode()
    with web.open(urllib.request.Request(base + path, data, {"Content-Type": "application/json"}), timeout=wait) as r:
        return json.load(r)


def full(name): return name if ":" in name.rsplit("/", 1)[-1] else name + ":latest"


try:
    version = ask("/api/version")["version"]
except (OSError, ValueError, KeyError, TypeError) as e:
    sys.exit(f"No Ollama answer from {base} ({e}).\nOn that machine, set OLLAMA_HOST=0.0.0.0:<port> and let this VM through its firewall.")
if tuple(int(x) for x in version.split("-")[0].split(".")[:2]) < (0, 14):
    sys.exit(f"Ollama {version} is too old for Claude Code. Update to 0.14 or later.")
try:
    info = ask("/api/show", {"model": model})
except urllib.error.HTTPError as e:
    if e.code != 404: sys.exit(f"Ollama could not describe {model}: HTTP {e.code}")
    have = ", ".join(m["name"] for m in ask("/api/tags").get("models", [])) or "none"
    sys.exit(f"{model} isn't on that server. It has: {have}")
if info.get("remote_host") or info.get("remote_model"):
    sys.exit(f"{model} runs on {info.get('remote_host') or 'a remote server'}, so evidence would leave your lab")
if "tools" not in info.get("capabilities", []):
    sys.exit(f"{model} can't call tools, so it can't investigate. Pick a model marked 'tools'.")
print(f"Loading {model}; the first time can take a few minutes", file=sys.stderr)
try:
    ask("/api/generate", {"model": model}, wait=900)
    loaded = {full(m["name"]): m for m in ask("/api/ps").get("models", [])}.get(full(model), {})
except (OSError, ValueError) as e:
    sys.exit(f"{model} would not load: {e}")
context = loaded.get("context_length") or 0
if context < SMALLEST:
    sys.exit(f"Ollama gives {model} a context of {context or 'unknown'} tokens; the agent needs at least {SMALLEST}.\n"
             "On that machine, set OLLAMA_CONTEXT_LENGTH=65536 and restart Ollama.")
if context < 65536: print(f"Context is only {context}; 65536 or more is better", file=sys.stderr)
size, gpu = loaded.get("size") or 0, loaded.get("size_vram") or 0
if gpu < size: print(f"Only {100 * gpu // size}% of the model fits on the GPU, so it will be slow", file=sys.stderr)
print(context)
