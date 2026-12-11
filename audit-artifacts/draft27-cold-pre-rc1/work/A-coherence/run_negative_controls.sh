#!/usr/bin/env bash
# Slice-A negative controls for the six D27-FIX-01 speclint invariants (+ scope-gap probes E*).
# Sequential: for each control, restore vectors/, inject ONE single-line edit, run speclint exactly as the brief
# prescribes, record exit code + D27-FIX-01 error lines, restore vectors/.
set -u
WT="${SEALLINK_WT:-/home/agent/seallink-spec-d27-cold-ced2a8-a}"
PY="${PY:-/home/agent/seallink-spec-d27-cold-ced2a8-env/v312/bin/python}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/out/negctl"
mkdir -p "$OUT"
restore() { git -C "$WT" checkout -- vectors/ ; }
trap restore EXIT
CONTROLS="${*:-B0 C1 C2 C3 C4 C5 C6 E1 E6 E4b}"
SUMMARY="$OUT/SUMMARY.txt"
: > "$SUMMARY"
for C in $CONTROLS; do
  restore
  if [ "$C" != "B0" ]; then
    PYTHONHASHSEED=1 "$PY" -I "$HERE/negctl_inject.py" --apply "$C" > "$OUT/$C.inject.txt" 2>&1 || { echo "$C inject FAILED" >> "$SUMMARY"; continue; }
  else
    echo "pristine baseline (no injection)" > "$OUT/$C.inject.txt"
  fi
  git -C "$WT" diff --stat -- vectors/ > "$OUT/$C.diffstat.txt"
  git -C "$WT" diff -U0 -- vectors/ | cut -c1-400 > "$OUT/$C.diff.txt"
  start=$(date +%s)
  ( cd "$WT" && PYTHONHASHSEED=1 "$PY" -P -s tools/speclint.py --strict --require-jsonschema --vectors-only ) > "$OUT/$C.speclint.log" 2>&1
  rc=$?
  end=$(date +%s)
  d27=$(grep -c "D27-FIX-01" "$OUT/$C.speclint.log")
  {
    echo "=== $C rc=$rc secs=$((end-start)) D27-FIX-01-lines=$d27"
    sed -n 1p "$OUT/$C.inject.txt"
    tail -n 1 "$OUT/$C.diffstat.txt"
    grep -m 6 "D27-FIX-01" "$OUT/$C.speclint.log" | cut -c1-300
    grep -m 3 -E "expected \(|verifier computed|got \(" "$OUT/$C.speclint.log" | cut -c1-300
    tail -n 2 "$OUT/$C.speclint.log" | cut -c1-300
  } >> "$SUMMARY"
done
restore
git -C "$WT" status --short -- vectors/ >> "$SUMMARY"
echo "DONE" >> "$SUMMARY"
