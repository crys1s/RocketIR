#!/usr/bin/env bash
# Run Volatility 3 on a Windows memory capture:
#   host/memory.sh <case> <file name> [--host DC01] [--fetch-symbols] [--plugins "windows.pslist ..."]
# Put the capture in /srv/rir/evidence/<case>/memory/ first.
# Volatility needs Microsoft's symbols for that exact Windows build. --fetch-symbols lets it download them, and
# they are kept for next time. Without it, the container has no network at all.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
case_name=${1:?case}; file=${2:?file name}; shift 2
host='' net=none offline=--offline
plugins="windows.info windows.pslist windows.psscan windows.pstree windows.cmdline windows.netscan windows.svcscan windows.dlllist
 windows.malware.malfind windows.malware.ldrmodules windows.malware.psxview windows.modules windows.sessions
 windows.registry.userassist windows.registry.scheduled_tasks"
while [ $# -gt 0 ]; do case $1 in
  --host) host=$2; shift 2;; --fetch-symbols) net=bridge offline=''; shift;; --plugins) plugins=$2; shift 2;;
  *) echo "Unknown option: $1" >&2; exit 2;; esac; done
[[ $case_name =~ ^ir-[0-9]{4}-[0-9]{4}$ ]] || { echo "Case numbers look like ir-2026-0001" >&2; exit 2; }
[[ $file =~ ^[A-Za-z0-9_][A-Za-z0-9._\ -]*$ ]] || { echo "Give the file name only, not a path" >&2; exit 2; }
[[ $host =~ ^[A-Za-z0-9._-]*$ ]] || { echo "Bad host name" >&2; exit 2; }
# shellcheck disable=SC1091
. ./.env
evidence=${RIR_DATA:?}/evidence/$case_name/memory
out=${RIR_DATA:?}/processed/$case_name/memory/$file
[ -f "$evidence/$file" ] || { echo "Not found: $evidence/$file" >&2; exit 2; }
docker image inspect rocketir/volatility >/dev/null 2>&1 ||
  docker build -t rocketir/volatility --build-arg "RIR_UID=$RIR_UID" -f images/volatility.Dockerfile .
install -d -m 755 "$out"
install -d -o "$RIR_UID" -g "$RIR_UID" -m 755 "$RIR_DATA/volatility"
rm -f -- "${out:?}"/*.jsonl "${out:?}"/*.log "${out:?}/capture.json"
failed=()
for p in $plugins; do
  name=${p##*.}
  echo "$p"
  # shellcheck disable=SC2086
  if docker run --rm --network "$net" --memory 8g --cap-drop ALL --security-opt no-new-privileges \
      -v "$evidence:/evidence:ro" -v "$RIR_DATA/volatility:/home/rir/.cache/volatility3" rocketir/volatility \
      -q $offline -r jsonl -f "/evidence/$file" "$p" 2> "$out/$name.log" < /dev/null | { grep -v '^[[:space:]]*$' || true; } > "$out/$name.part"
  then mv "$out/$name.part" "$out/$name.jsonl"
  else failed+=("$name"); mv "$out/$name.part" "$out/$name.incomplete"; tail -n 2 "$out/$name.log" >&2; fi
done
python3 - "$evidence/$file" "$out" "$host" "${failed[@]}" <<'PY'
import hashlib, json, sys
path, out, host, *failed = sys.argv[1:]
h = hashlib.sha256()
with open(path, "rb") as f:
    while chunk := f.read(8 << 20): h.update(chunk)
why = {n: (open(f"{out}/{n}.log", errors="replace").read().strip().splitlines() or ["no message"])[-1][:300] for n in failed}
json.dump({"sha256": h.hexdigest(), "host": host or None, "failed": why}, open(f"{out}/capture.json", "w"), indent=1)
PY
if [ -s "$out/info.jsonl" ]; then echo "Next: sudo docker compose run --rm ingest-memory $case_name"
else echo "Volatility couldn't identify this capture. If the log mentions symbols, run again with --fetch-symbols." >&2; exit 1; fi
