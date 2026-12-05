#!/bin/bash
# Runs the two brief-mandated speclint invocations under the hash-pinned py3.12 venv and records timings.
set -u
R=/home/agent/seallink-spec-d21-cold-66
S=/tmp/claude-1001/s/447856876254/scratchpad/runs
PY=/tmp/claude-1001/s/447856876254/scratchpad/venv312/bin/python
cd "$R"
echo "probe seed1: $(PYTHONHASHSEED=1 $PY -P -s -c 'print(hash("seallink-seed-probe"))')" > $S/seed_probe.txt
echo "probe seed42: $(PYTHONHASHSEED=42 $PY -P -s -c 'print(hash("seallink-seed-probe"))')" >> $S/seed_probe.txt
( /usr/bin/time -v env PYTHONHASHSEED=1 $PY -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson $S/full.ndjson > $S/full.stdout 2> $S/full.stderr; echo "exit=$?" > $S/full.exit ) &
( /usr/bin/time -v env PYTHONHASHSEED=42 $PY -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson $S/vo.ndjson > $S/vo.stdout 2> $S/vo.stderr; echo "exit=$?" > $S/vo.exit ) &
wait
sha256sum $S/full.ndjson $S/vo.ndjson > $S/ndjson.sha256
wc -l $S/full.ndjson $S/vo.ndjson >> $S/ndjson.sha256
cmp $S/full.ndjson $S/vo.ndjson && echo "BYTE-IDENTICAL" >> $S/ndjson.sha256 || echo "DIFFER" >> $S/ndjson.sha256
git -C "$R" status --porcelain > $S/git_status_after_speclint.txt
