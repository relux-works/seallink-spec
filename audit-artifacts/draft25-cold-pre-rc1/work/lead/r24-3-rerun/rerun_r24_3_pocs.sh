#!/usr/bin/env bash
# Re-run the 17 R24-3 (audit/draft24-cold-redteam @85229d5) PoCs against an unmodified draft.25 checkout.
# usage: rerun_r24_3_pocs.sh <draft25-checkout-with-audit-artifacts/draft24-cold-redteam-copied-in> <python>
# A draft.24 PoC asserts the exploit; on draft.25 exit!=0 (AssertionError) means the exploit no longer reproduces.
set -u
WT=$1; PY=$2
for p in "$WT"/audit-artifacts/draft24-cold-redteam/poc_*.py; do
  t0=$(date +%s)
  out=$(cd "$WT" && PYTHONDONTWRITEBYTECODE=1 timeout 1800 "$PY" -P -s "$p" 2>&1); rc=$?
  last=$(printf '%s\n' "$out" | grep -v '^\s*$' | tail -n 2 | tr '\n' ' ' | cut -c1-300)
  printf '%-58s rc=%-3s %4ss | %s\n' "$(basename "$p")" "$rc" "$(( $(date +%s) - t0 ))" "$last"
  printf '%s\n' "$out" > "$(dirname "$0")/$(basename "$p" .py).out"
done
