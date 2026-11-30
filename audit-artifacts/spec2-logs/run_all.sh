#!/usr/bin/env bash
# Reproduce every PoC of the spec2-logs audit and capture outputs under audit-artifacts/spec2-logs/outputs/.
#   PYTHON=/path/to/python3 ./audit-artifacts/spec2-logs/run_all.sh
# Requires git (the audited base 7b52364 is materialised read-only from git into the system temp dir) and
# Python >= 3.10 with jsonschema >= 4.23 (same as .github CI). Every PoC runs twice:
#   S2L_TARGET=base   -> the audited draft16-audit-unsigned tree: exploits reproduce
#   S2L_TARGET=fixed  -> this branch's fixed tools/: exploit expectations are gone, controls still hold
# Nothing outside outputs/ (and the temp cache) is written; PYTHONDONTWRITEBYTECODE keeps tools/ free of __pycache__.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd -P)"
PY="${PYTHON:-python3}"
OUT="$HERE/outputs"
mkdir -p "$OUT"
export PYTHONDONTWRITEBYTECODE=1
cd "$HERE"
"$PY" -c 'import jsonschema' 2>/dev/null || { echo "jsonschema missing for $PY (pip install 'jsonschema>=4.23')" >&2; exit 2; }

rc=0
run() {  # run <log-name> <script> [env...]
  local name="$1" script="$2"; shift 2
  if env "$@" "$PY" "$script" >"$OUT/$name.txt" 2>&1; then
    echo "PASS  $name: $(tail -1 "$OUT/$name.txt")"
  else
    echo "FAIL  $name (see outputs/$name.txt)"; rc=1
  fi
}

rm -f "$OUT"/*.txt
for s in poc_01_hotkey_offchain_anchor_killswitch poc_02_keyless_false_fraud_absent_slot \
         poc_03_operator_hides_revocation_evades_all_modes poc_04_gatekeeper_eternal_act_bypasses_target_veto \
         poc_05_cold_walk_budget_not_cumulative poc_07_rbf_cascade_false_log_compromised \
         poc_08_low_spec_code_mismatches poc_09_verified_probes; do
  run "$s" "$s.py" S2L_TARGET=base
  run "$s.fixed" "$s.py" S2L_TARGET=fixed
done
run poc_06_fix_regression poc_06_fix_regression.py
exit $rc
