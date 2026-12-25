#!/bin/sh
# Usage: ingest-case.sh <case> [extra ingest.py options]
set -eu
case_name=${1:?usage: ingest <case> [--only LABEL] [--replace]}
shift
case $case_name in ir-[0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]) ;; *) echo "Case numbers look like ir-2026-0001" >&2; exit 2;; esac
state=/state/$case_name
mkdir -p "$state"
python hostmap.py --images "/evidence/$case_name" --outputs "/processed/$case_name" --out "$state/host_map.json"
exec python ingest.py --case "$case_name" --map "$state/host_map.json" --manifest "$state/manifest.json" "$@"
