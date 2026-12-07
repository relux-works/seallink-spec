#!/usr/bin/env bash
# Materialize the draft.23 (945e99c) tools/schemas/registry/profiles/spec READ-ONLY via `git show` into a scratch dir.
# Usage (repo root): bash materialize_d23_tree.sh [/tmp/claude-1001/s/511564478008/scratchpad/c-slice/d23tree]
set -euo pipefail
D=${1:-/tmp/claude-1001/s/511564478008/scratchpad/c-slice/d23tree}
rm -rf "$D"; mkdir -p "$D"
for f in $(git ls-tree -r --name-only 945e99c -- tools schemas registry conformance/schemas profiles spec | grep -E '\.(py|json|md)$'); do
  mkdir -p "$D/$(dirname "$f")"; git show "945e99c:$f" > "$D/$f"
done
echo "materialized $(find "$D" -type f | wc -l) files into $D"
