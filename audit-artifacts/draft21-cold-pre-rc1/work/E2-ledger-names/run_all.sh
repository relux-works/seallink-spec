#!/usr/bin/env bash
# Re-runs the E2 clean-room implementation, verified-clean checks and every PoC sequentially (max 1 heavy process).
# Usage (from repo root): bash audit-artifacts/draft21-cold-pre-rc1/work/E2-ledger-names/run_all.sh
set -u
PY=${PY:-/tmp/claude-1001/s/447856876254/scratchpad/venv312/bin/python}
WD=audit-artifacts/draft21-cold-pre-rc1/work/E2-ledger-names
LOG=$WD/run_all.log
: > "$LOG"
for s in cleanroom_ledger.py check_consensus_constants.py spotcheck_cases.py \
         poc_t2_empty_tail_code.py poc_x13_offer_vs_b2_existence.py poc_cnamescript_core_divergence.py \
         poc_cnamescript_runner_coverage.py poc_either_of_2_2of2_isolation.py poc_x13_check_coverage.py \
         poc_fixture_lineage_vs_txs.py poc_tvv_semantics.py poc_0x0c_unspent_target_abort_conflict.py poc_decoded_keys_undefined.py \
         poc_direct_suite_mutations.py poc_editorial_drift.py; do
  out=$("$PY" -I -B "$WD/$s" 2>&1); rc=$?
  last=$(printf '%s\n' "$out" | grep -E '^(RESULT|SUMMARY)' | tail -1)
  printf '%-40s exit=%s  %s\n' "$s" "$rc" "$last" | tee -a "$LOG"
done
