#!/usr/bin/env bash
# Slice C (C-logs-tea-budgets) -- reproduce every check and PoC sequentially from the repo root.
# Usage (from repo root): bash audit-artifacts/draft22-cold-pre-rc1/work/C-logs-tea-budgets/run_all.sh [python]
set -u
export PYTHONDONTWRITEBYTECODE=1
PY=${1:-/tmp/claude-1001/s/461165892664/scratchpad/venv312/bin/python}
D=audit-artifacts/draft22-cold-pre-rc1/work/C-logs-tea-budgets
mkdir -p "$D/logs"
run() {  # name [args...]
  local n=$1; shift
  local t0=$(date +%s)
  "$PY" "$D/$n.py" "$@" > "$D/logs/$n$( [ $# -gt 0 ] && echo _all_cold ).log" 2>&1
  local rc=$?
  printf '%-40s exit=%s %4ss  %s\n' "$n $*" "$rc" "$(( $(date +%s) - t0 ))" \
    "$(grep -E '^(RESULT|SUMMARY|RESULT-LINE)' "$D/logs/$n$( [ $# -gt 0 ] && echo _all_cold ).log" | tail -1 | cut -c1-150)"
}
mkdir -p /tmp/claude-1001/s/461165892664/scratchpad/c-slice
run extract_log_cases
run run_rfc9162_primitives
run inventory_catchup_sites
run inventory_tea_cases
run eval_catchup_proofs
run derive_reorg_cases
run derive_tea_cases
run derive_tea_cases --all
run check_runner_input_parity
run inventory_mode4_vout1
run poc_compact_tea_interior_bypass
run poc_tea_prefix_semantics
run poc_rfc9162_rule_v_inverted
run poc_catchup_negative_coverage
run poc_wire_budgets_d22
run poc_superfluous_proof_ambiguity
run poc_tea_coverage_gaps
run poc_mode4_vout1_unpinned
run poc_editorial_residuals
