#!/usr/bin/env bash
# Re-run slice D (draft.24) checks and PoCs sequentially from the repo root. Usage: bash <this> [python]
set -u
PY=${1:-/tmp/claude-1001/s/511564478008/scratchpad/venv312/bin/python}
D=audit-artifacts/draft24-cold-pre-rc1/work/D-chainview-physics
cd "$(git rev-parse --show-toplevel)" || exit 2
{
for s in prims_golden_check.py check_chainview_physics.py checker_selftest.py lead_request_scan.py size_compactness_check.py tier2_raw_check.py \
         witness_template_coverage.py absent_from_utxo_scan.py health_fields_scan.py log_root_scoping_coverage.py fix06_same_block_0x0b_scan.py \
         regress_m15_consensus_name_txs.py regress_d23_h5_sighash_vs_witness.py regress_d23_l11_flags.py regress_d23_m2_parse_mode.py regress_d23_l12_l13_scope_notes.py \
         poc_d01_slnk_value_sat_missing_nonisolating.py poc_d02_tier2_forged_header_vector_nondiscriminating.py poc_d03_fix06_same_block_0x0b_no_vector.py \
         poc_d04_fix07_log_root_scoping_vacuous.py poc_d05_absent_from_utxo_simple_seal_no_vector.py poc_d06_shadow_branch_vout2_unbound_witness.py \
         poc_d07_positive_lineage_slnk_not_materialized.py poc_d08_positive_unbound_witnesses.py poc_d09_exemption_flag_without_invariant_violation.py; do
  echo "### $s"; "$PY" -P -s "$D/$s" 2>&1 | grep -E '^RESULT:|^NON-EXEMPT|golden checks|size_bytes|positive pages failing|^\(b\) non-exempt|tier2 cases' ; echo "exit=${PIPESTATUS[0]}"
done
} | tee "$D/poc_run.log"
