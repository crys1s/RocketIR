#!/usr/bin/env bash
# Process one image without OpenRelik, with shadow copies and an exact export:
#   host/process.sh <case> <image file name>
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
plaso log2timeline --unattended --status_view none --partitions all --volumes all --vss_stores all \
  --storage-file "/out/$image.plaso" "/evidence/$image"
plaso psort --unattended --status_view none -a -o json_line -w "/out/$image.jsonl" "/out/$image.plaso"
gzip -f "$out/$image.jsonl"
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
echo "Next: docker compose run --rm ingest $case_name"
