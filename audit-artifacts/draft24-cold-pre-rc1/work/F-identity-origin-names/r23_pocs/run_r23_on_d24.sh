#!/usr/bin/env bash
# Re-run the draft.23 red-team (R23-3) PoCs for slice F against the draft.24 tree (read-only; copies patched only for REPO_ROOT).
# A PoC that reported an exploit on draft.23 is expected to FAIL its exploit assertion (non-zero exit) once fixed.
cd "$(dirname "$0")/../../../../.." || exit 2
P=/tmp/claude-1001/s/511564478008/scratchpad/venv312/bin/python
D=audit-artifacts/draft24-cold-pre-rc1/work/F-identity-origin-names/r23_pocs
for f in "$D"/poc_*.py; do
  n=$(basename "$f" .py)
  timeout 900 $P -P -s "$f" > "$D/$n.log" 2>&1
  echo "$n exit=$?"
done
