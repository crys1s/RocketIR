"""Count what each agent has used, from the session files Claude Code writes in the agent's own home.

Runs inside call-log.py, as root. The agent owns those files, so every reply that was counted is also kept in
root's own file: deleting a session file doesn't bring the total down. Costs are list prices, so an estimate."""
import json, os, stat
from pathlib import Path

WRAP_UP = 0.9                                 # from here on, only writing up; the rest of the money is for that
WRITING = {"case_status", "record_finding", "revise_finding", "challenge_finding", "list_findings", "log_reasoning", "ask_investigator", "ask_approval", "ask_to_log",
           "close_item", "draft_text", "recall", "remember_event", "remember_check", "remember_theory", "withdraw_memory", "read_messages", "send_message", "update_lead", "list_leads"}
KINDS = ("input", "write_5m", "write_1h", "read", "output")


class Prices:
    def __init__(self, path):
        self.models = json.loads(Path(path).read_text())["models"]

    def dollars(self, model: str, tokens: list[int]) -> tuple[float, bool]:
        """Cost, and whether the price is known. An unknown Claude model counts at the highest price here."""
        known = next((p for m, p in self.models.items() if model == m or model.startswith(m + "-2")), None)      # a dated name, e.g. claude-haiku-4-5-20251001
        price = known or [max(p[n] for p in self.models.values()) for n in range(5)]
        return sum(t * p for t, p in zip(tokens, price)) / 1e6, known is not None


class Meter:
    """One agent's replies. Each has an id, and is written several times as it streams in, so the largest count wins."""
    def __init__(self, home, uid: int, kept, prices: Prices | None):
        self.root, self.uid, self.kept, self.prices = Path(home) / ".claude" / "projects", uid, Path(kept), prices
        self.replies, self.at = {}, {}
        if self.kept.exists():
            for line in self.kept.read_text().splitlines():
                r = json.loads(line)
                self.replies[r["id"]] = r

    def read(self) -> None:
        new = []
        for folder, _, names in os.walk(self.root):                                    # doesn't follow links
            for name in names:
                if name.endswith(".jsonl"):
                    new += self.one(os.path.join(folder, name))
        if new:
            with open(self.kept, "a") as f:
                f.writelines(json.dumps(r) + "\n" for r in new)

    def one(self, path: str) -> list[dict]:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return []
        with open(fd, "rb") as f:
            s = os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_uid != self.uid:
                return []
            start = self.at.get(path, 0)
            f.seek(start if start <= s.st_size else 0)
            data = f.read()
            end = data.rfind(b"\n") + 1                                                # the last line may still be half written
            self.at[path] = f.tell() - len(data) + end
        parts, changed = os.path.relpath(path, self.root).split(os.sep), {}             # <project>/<session>.jsonl, or <project>/<session>/subagents/...
        session = parts[min(1, len(parts) - 1)].removesuffix(".jsonl")
        for line in data[:end].splitlines():
            if b'"usage"' not in line:
                continue
            try:
                m = json.loads(line)["message"]
                u, made = m["usage"], m.get("usage", {}).get("cache_creation") or {}
                writes = u.get("cache_creation_input_tokens") or 0
                hour = made.get("ephemeral_1h_input_tokens") or 0
                tokens = [int(x or 0) for x in (u.get("input_tokens"), max(writes - hour, 0), hour, u.get("cache_read_input_tokens"), u.get("output_tokens"))]
                key, model = str(m["id"])[:100], str(m["model"])[:100]
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            if model == "<synthetic>":                                                 # Claude Code's own messages, not a model's
                continue
            old = self.replies.get(key)
            best = [max(a, b) for a, b in zip(tokens, old["tokens"])] if old else tokens
            if not old or best != old["tokens"]:
                changed[key] = self.replies[key] = {"id": key, "session": old["session"] if old else session, "model": model, "tokens": best}
        return list(changed.values())

    def totals(self, session: str | None = None) -> dict:
        """{model: {"tokens": [...], "usd": x}}, for one run or for everything this agent did on the case."""
        out = {}
        for r in self.replies.values():
            if session in (None, r["session"]):
                m = out.setdefault(r["model"], {"replies": 0, "tokens": [0] * 5})
                m["replies"] += 1
                m["tokens"] = [a + b for a, b in zip(m["tokens"], r["tokens"])]
        for model, m in out.items():
            usd, known = self.prices.dollars(model, m["tokens"]) if self.prices else (0.0, True)       # your own Ollama server costs nothing here
            m["usd"] = round(usd, 4)
            if not known:
                m["price"] = "unknown, counted at the highest"
        return out

    def spent(self) -> float:
        return sum(m["usd"] for m in self.totals().values())


def over(spent: float, env: dict) -> bool:
    return 0 < float(env.get("RIR_LIMIT_USD") or 0) <= spent


def verdict(event: dict, spent: float, limit: float) -> str | None:
    """Why this call can't go ahead, or None. A limit of 0 means none."""
    if not limit or event.get("hook_event_name") not in ("PreToolUse", "UserPromptSubmit"):
        return None
    if spent >= limit:
        return f"Spending limit reached: ${spent:.2f} of ${limit:.2f}. Stop, and tell your investigator. Only an administrator can raise it, with: sudo rir-case limit NAME DOLLARS"
    tool = event.get("tool_name", "")
    if spent >= limit * WRAP_UP and event["hook_event_name"] == "PreToolUse" and tool != "ToolSearch" and tool.removeprefix("mcp__rocketir__") not in WRITING:
        return (f"${spent:.2f} of ${limit:.2f} is spent, so searching and scripts have stopped and the rest is for writing up. Record what you have, close the open items with what you didn't get to, "
                "and tell your investigator what is unfinished.")
    return None
