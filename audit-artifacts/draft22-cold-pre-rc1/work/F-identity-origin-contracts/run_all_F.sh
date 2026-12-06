#!/usr/bin/env bash
# Slice F: run every PoC / check from the repo root with the pinned venv python; writes run_all_F.log
set -u
PY=${PY:-/tmp/claude-1001/s/461165892664/scratchpad/venv312/bin/python}
cd "$(dirname "$0")/../../../.."
D=audit-artifacts/draft22-cold-pre-rc1/work/F-identity-origin-contracts
for s in check_member_entry_budget.py check_clean_and_prior_fixes.py \
         poc_unknown_spk_promotion_underdetermined.py poc_contract_seal_code_mapping.py poc_awaiting_activation_row2051.py \
         poc_nonward_guardian_approvals_code.py poc_spec04_negative_coverage.py poc_seal_mtp_after_assent_claim.py \
         poc_m6_unmineable_positive.py poc_init_verifier_codes.py poc_origin_assertion_vocab.py poc_runners_summary_drift.py; do
  echo "=== $s"
  "$PY" "$D/$s" 2>&1 | grep -E '^(RESULT|CLEAN|CHECK)'
  echo "exit=${PIPESTATUS[0]}"
done
