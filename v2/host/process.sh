#!/usr/bin/env bash
# Process one image without OpenRelik, with shadow copies and an exact export:
#   host/process.sh <case> <image file name>
# The evidence can also be a .plaso file somebody already made. Then only the export runs, and you add the Hayabusa CSV.
# Hayabusa runs too if its binary is at $HAYABUSA (default /opt/hayabusa/hayabusa).
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
case_name=${1:?case}; image=${2:?image file name}
# shellcheck disable=SC1091
. ./.env
evidence=$RIR_DATA/evidence/$case_name; out=$RIR_DATA/processed/$case_name/$image
[ -f "$evidence/$image" ] || { echo "Not found: $evidence/$image" >&2; exit 2; }
mkdir -p "$out"
plaso() { docker run --rm --network none -v "$evidence:/evidence:ro" -v "$out:/out" "log2timeline/plaso:${PLASO_VERSION:-latest}" "$@"; }
store=$image.plaso
if [[ ${image,,} == *.plaso ]]; then
  store=work.plaso; cp -- "$evidence/$image" "$out/$store"          # psort opens its file for writing, so give it a copy
else
  plaso log2timeline --unattended --status_view none --partitions all --volumes all --vss_stores all \
    --storage-file "/out/$store" "/evidence/$image"
fi
plaso psort --unattended --status_view none -a -o json_line -w "/out/$image.jsonl" "/out/$store"
gzip -f "$out/$image.jsonl"
if [[ ${image,,} == *.plaso ]]; then
  rm -f -- "${out:?}/work.plaso"
  sha256sum "$out"/* > "$out/SHA256SUMS.txt"
  echo "Exported. Add ${image}_hayabusa.csv to $out if you have one, then: sudo docker compose run --rm ingest $case_name"
  exit 0
fi
hayabusa=${HAYABUSA:-/opt/hayabusa/hayabusa}
if [ -x "$hayabusa" ]; then
  logs=$(mktemp -d); trap 'rm -rf "$logs"' EXIT
  docker run --rm --network none -v "$evidence:/evidence:ro" -v "$logs:/logs" "log2timeline/plaso:${PLASO_VERSION:-latest}" \
    image_export --unattended --partitions all --volumes all --vss_stores none --extensions evtx -w /logs "/evidence/$image"
  "$hayabusa" csv-timeline --no-wizard -d "$logs" -o "$out/${image}_hayabusa.csv" --UTC
else
  echo "No Hayabusa at $hayabusa; add ${image}_hayabusa.csv to $out yourself" >&2
fi
sha256sum "$out"/* > "$out/SHA256SUMS.txt"
echo "Next: sudo docker compose run --rm ingest $case_name"
