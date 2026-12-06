#!/usr/bin/env bash
# Slice C (draft.23) - run every check and PoC sequentially from the repo root; logs in logs/.
set -u
REPO="$(cd "$(dirname "$0")/../../../.." && pwd)"
W="$(cd "$(dirname "$0")" && pwd)"
PY=/tmp/claude-1001/s/276296953222/scratchpad/venv312/bin/python
cd "$REPO" || exit 2
mkdir -p "$W/logs"
: > "$W/logs/run_all.log"
run() {
  local s="$1"; shift
  local t0=$(date +%s)
  "$PY" -P -s "$W/$s" "$@" > "$W/logs/${s%.py}.log" 2>&1
  local rc=$?
  printf '%-44s exit=%d  %3ds  %s\n' "$s" "$rc" "$(( $(date +%s) - t0 ))" "$(grep -E '^(RESULT|SUMMARY)' "$W/logs/${s%.py}.log" | tail -1 | cut -c1-150)" | tee -a "$W/logs/run_all.log"
}
run extract_log_cases.py
run run_rfc9162_d23.py
run derive_tea_cases_d23.py
run eval_catchup_proofs.py
run inventory_catchup_sites.py
run inventory_tea_logctx.py
run inventory_tea_coverage_d23.py
run inventory_mode4_vout1.py
run measure_budgets_d23.py
run poc_tea_inclusion_checkpoint_scope.py
run poc_warm_interior_ancestor_bypass.py
run poc_log_root_height_07b.py
run poc_blk6_tea_variants_d23.py
run poc_catchup_binding_d23.py
run poc_coverage_residues_d23.py
run poc_superfluous_proof_d23.py
run poc_editorial_d23.py
run poc_contract_32party_cap_d23.py
