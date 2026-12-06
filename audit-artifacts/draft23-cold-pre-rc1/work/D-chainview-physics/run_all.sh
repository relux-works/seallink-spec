#!/usr/bin/env bash
# Slice D (draft.23, clean-room): re-run every script/PoC from the repo root. Usage: bash <this dir>/run_all.sh [python]
# At most one heavy python process at a time (each parses security-conformance.json once).
set -u
export PYTHONDONTWRITEBYTECODE=1
PY="${1:-/tmp/claude-1001/s/276296953222/scratchpad/venv312/bin/python}"
D="audit-artifacts/draft23-cold-pre-rc1/work/D-chainview-physics"
cd "$(dirname "$0")/../../../.." || exit 2
run() { "$PY" -P -s "$D/$1" "${@:2}"; }
echo "### survey_chainviews.py";      run survey_chainviews.py > "$D/survey_chainviews.log" 2>&1; echo "exit=$?"
echo "### prims_golden_check.py";     run prims_golden_check.py > "$D/prims_golden_check.log" 2>&1; echo "exit=$?"
echo "### physical_checker.py";       run physical_checker.py --json "$D/physical_checker_results.json" > "$D/physical_checker.log" 2>&1; echo "exit=$?"; gzip -nf "$D/physical_checker_results.json"
echo "### timeline_checker.py";       run timeline_checker.py > "$D/timeline_checker.log" 2>&1; echo "exit=$?"
echo "### global_consistency.py";     run global_consistency.py > "$D/global_consistency.log" 2>&1; echo "exit=$?"
echo "### tier2_txid_check.py";       run tier2_txid_check.py > "$D/tier2_txid_check.log" 2>&1; echo "exit=$?"
echo "### sighash_lineage_vs_witness.py"; run sighash_lineage_vs_witness.py > "$D/sighash_lineage_vs_witness.log" 2>&1; echo "exit=$?"
echo "### scan_0x13_b2reg_presence.py";   run scan_0x13_b2reg_presence.py > "$D/scan_0x13_b2reg_presence.log" 2>&1; echo "exit=$?"
echo "### coverage_stats.py";         run coverage_stats.py > "$D/coverage_stats.log" 2>&1; echo "exit=$?"
echo "### run_r22_7_checker.py";      run run_r22_7_checker.py > "$D/run_r22_7_checker.log" 2>&1; echo "exit=$?"
for s in checker_selftest.py poc_lineage_sighash_vs_witness.py poc_positive_consensus_impossible_name_txs.py \
         poc_unflagged_malformed_negatives.py poc_step_timeline_rewrite_d23.py poc_d23_fix10_claim_scope.py \
         poc_cnamescript_dropform_direct_vs_runner.py poc_regress_d04_cnamescript_nop_only.py \
         regress_d22_poc_coherence_claim_false.py regress_d22_poc_fix03_vector_isolation.py \
         regress_d22_poc_opreturns_vs_outputs_authority.py regress_d22_poc_malformed_flag_positive_misuse.py \
         regress_d22_poc_fix06_minimal_push_runner_coverage.py; do
  echo "### $s"; run "$s" 2>&1 | grep -E "^RESULT:"; echo "exit=${PIPESTATUS[0]}"
done
