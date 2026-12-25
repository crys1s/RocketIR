# RocketIR ingest

Two steps between OpenRelik and the agent:

1. `hostmap.py` matches each output file to the disk image it came from.
2. `ingest.py` loads plaso and Hayabusa output into OpenSearch, then checks that nothing was lost.

Needs Python 3.10+ and OpenSearch 2.15+ (for `wildcard` fields).

## Use

```bash
pip install -r requirements.txt

# 1. Produce the inputs (or use the OpenRelik workers)
log2timeline.py --storage-file out/DC01.plaso --partitions all --volumes all --vss_stores all DC01.E01
psort.py -a -o json_line -w out/DC01.jsonl out/DC01.plaso
gzip out/DC01.jsonl
# plus Hayabusa csv-timeline, saved as out/DC01_hayabusa.csv

# 2. Map outputs to images
python hostmap.py --images /evidence --outputs out --out host_map.json

# 3. Load
export OPENSEARCH_URL=https://localhost:9200 OPENSEARCH_USER=ingest OPENSEARCH_PASS=...
python ingest.py --case ir-2026-0001 --map host_map.json --manifest manifest.json
```

Use `-a` with psort. Without it, psort drops events it considers duplicates, so the
count can't be checked exactly. OpenRelik's psort worker doesn't pass `-a`; you'll get a
warning, and the host fails if more than 2% are missing (`--max-missing`).

## Naming

An output must be named after its image (`DC01.E01.jsonl.gz`, `DC01_hayabusa.csv`) or sit in
a folder with that name. Anything unmatched or ambiguous stops the script. OpenRelik's
default Hayabusa file name has no host in it, so set the output name or use a folder.

Image IDs are the SHA-256 of the image file or files. That's a hash of the container, so for
E01 it won't match the acquisition hash stored inside it.

## Host status in `manifest.json`

| Status | Meaning |
|---|---|
| `ready` | Every count agrees |
| `ready_with_warnings` | Loaded, but read the warnings before trusting an empty result |
| `failed` | Something was lost, damaged or rejected |
| `ingesting` | Running, or it crashed |
| `not_ingested` | In the host map, not loaded yet |

The MCP server should refuse `failed`, `ingesting` and `not_ingested` hosts.
Unreadable and rejected records are kept in `rejects-<run>.jsonl.gz`.

A family count of 0 means no records were seen. It can't tell "none existed" from "wasn't extracted".

## Fields

- `image`, `image_id`: which image it came from. Always filter on these.
- `host_reported`: the computer name in the record. It can differ, e.g. after a rename.
- `proc_name`, `proc_path`, `proc_cmd`, `user`, `logon_type`, `src_ip` ...: common names across event types.
  `proc_cmd` also holds a service's `ImagePath` (7045).
- `win`: every original event field. `attrs`: other plaso or Hayabusa fields. Both are cut at 8,000 characters.
- `raw`: the untouched original line. Stored, not searchable.

Partial matching works on paths and commands: `{"wildcard": {"proc_cmd": "*-urlcache*"}}`.

## Tests

```bash
python -m unittest discover -s tests
RIR_REAL=/folder/with/REAL.jsonl python -m unittest tests.test_ingest.Real
```

Tests use a stand-in for OpenSearch. It checks documents against `mapping.json`, but it isn't
OpenSearch: confirm the index is created and wildcard searches work on your own cluster.

## Known limits

- Plaso's newest pip dependencies (`dtfabric` and `acstore` 20261220) broke plaso 20261027 here.
  Versions 20260506 and 20260411 worked. The Docker image or PPA avoids this.
- Hayabusa input is CSV only.
- Don't run two ingests against the same manifest at once.
