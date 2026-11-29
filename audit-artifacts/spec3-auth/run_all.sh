#!/bin/sh
# Run every PoC / verification battery of the spec3-auth audit against the reference verifier and
# capture stdout+stderr into audit-artifacts/spec3-auth/repro/<script>.txt.
#
# Usage (from the repository root):
#   python3 -m venv .temp/venv && .temp/venv/bin/python -m pip install --quiet "jsonschema>=4.23"
#   sh audit-artifacts/spec3-auth/run_all.sh .temp/venv/bin/python
#
# Exit code convention of each script: 0 = the documented defect reproduces (poc_*) or every row
# behaves as expected (checks_*). This runner exits 0 iff every script exited 0.
set -u
PY="${1:-python3}"
DIR="$(cd "$(dirname "$0")" && pwd -P)"
ROOT="$(cd "$DIR/../.." && pwd -P)"
OUT="$DIR/repro"
mkdir -p "$OUT"
cd "$ROOT" || exit 2
fail=0
: > "$OUT/SUMMARY.txt"
for f in "$DIR"/poc_*.py "$DIR"/checks_*.py; do
    [ -f "$f" ] || continue
    name="$(basename "$f" .py)"
    PYTHONDONTWRITEBYTECODE=1 "$PY" "$f" > "$OUT/$name.txt" 2>&1
    rc=$?
    printf '%s exit=%s\n' "$name" "$rc" >> "$OUT/SUMMARY.txt"
    printf '%-72s exit=%s\n' "$name" "$rc"
    [ "$rc" -eq 0 ] || fail=1
done
exit "$fail"
