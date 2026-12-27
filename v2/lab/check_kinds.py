#!/usr/bin/env python3
"""How many of the cloud actions that public detection rules watch does cloud_activity sort?

  python3 lab/check_kinds.py SIGMA_REPO ELASTIC_RULES_REPO       needs pyyaml

Get the rules from github.com/SigmaHQ/sigma and github.com/elastic/detection-rules. Counted: names of calls that change something.
Not counted: reads, sign-ins, Google Workspace settings, alerts, wildcards, and scraps of names or JSON that rules match on."""
import collections, glob, re, sys, tomllib
from pathlib import Path
import yaml
sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "mcp")]
import cloudkinds

READ = re.compile(r"^(Get|List|Describe|Head|BatchGet|Search|Lookup|Query)|/read$|\.(get|list|listChannels|aggregatedList)$|\.(Get|List)\w*$|^(Secret|Key|Certificate|Vault)\w*(Get|List)", re.I)
SIGN_IN = re.compile(r"^sign-?in|^AssumeRole$|^ConsoleLogin$|^ROPC$|risk|legacy auth", re.I)
NAME = re.compile(r"eventName|operationName|properties\.message|gcp\.audit\.method_name|data\.protoPayload\.methodName|ActivityDisplayName", re.I)
SCRAP = re.compile(r'^\W|[{}"\\]|^[a-z]{1,8}$|^\w+/$|^[\w.]+\.\w*$(?<![a-z*])|/$')


def from_sigma(x):
    if isinstance(x, dict):
        for k, v in x.items():
            if NAME.match(k): yield from (str(i) for i in (v if isinstance(v, list) else [v]))
            else: yield from from_sigma(v)
    elif isinstance(x, list):
        for i in x: yield from from_sigma(i)


def main(sigma, elastic):
    found = collections.defaultdict(dict)
    for f in glob.glob(f"{sigma}/rules/cloud/**/*.yml", recursive=True):
        cloud = Path(f).relative_to(sigma).parts[2]
        for d in yaml.safe_load_all(open(f)) if cloud in ("aws", "azure", "gcp") else ():
            for a in from_sigma(d.get("detection", {})): found["Sigma", cloud].setdefault(a, d.get("title"))
    for f in glob.glob(f"{elastic}/rules/integrations/*/*.toml"):
        cloud, rule = Path(f).parent.name, tomllib.load(open(f, "rb")).get("rule", {})
        for m in re.finditer(r'event\.action\s*(?::|==|in~?|like~?)\s*(\([^)]*\)|"[^"]*"|[\w.*\-/]+)', rule.get("query", ""), re.I) if cloud in ("aws", "azure", "gcp") else ():
            for a, b in re.findall(r'"([^"]+)"|([\w.*/\-]{4,})', m[1]):
                if (a or b).lower() not in ("and", "not", "where"): found["Elastic", cloud].setdefault(a or b, rule["name"])
    bad = 0
    for (who, cloud), acts in sorted(found.items()):
        names = [a for a in acts if not (READ.search(a) or SIGN_IN.search(a) or SCRAP.search(a) or ".*." in a or a.endswith((".*", "*")) or re.fullmatch(r"[A-Z_]+", a) and "/" not in a)]
        missed = sorted(a for a in names if not cloudkinds.kind_of(a.replace("*", "1")))
        bad += len(missed) > len(names) * .1
        print(f"{who} {cloud}: {len(names) - len(missed)} of {len(names)} sorted" + (f". Not sorted: {', '.join(missed)}" if missed else ""))
    return bad


if __name__ == "__main__":
    if len(sys.argv) != 3: sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
