#!/usr/bin/env bash
# Runs every E3 PoC sequentially (one 75 MB parse at a time) from the repository root and records the outputs.
# Usage (from repo root): bash audit-artifacts/draft21-cold-pre-rc1/work/E3-identity-grants-journal/run_all.sh
set -u
export PYTHONDONTWRITEBYTECODE=1
PY=${PY:-/tmp/claude-1001/s/447856876254/scratchpad/venv312/bin/python}
D=audit-artifacts/draft21-cold-pre-rc1/work/E3-identity-grants-journal
LOG=$D/poc_run.log
: > "$LOG"
for f in verify_clean_checks.py \
         poc_extend_token_rotation.py poc_root_cancel_without_local_context.py poc_journalseed_contract_drift.py \
         poc_migration_watermark_nondiscriminating.py poc_extend_opener_seal_nondiscriminating.py \
         poc_fragment_ban_vector.py poc_framework_fallback_nondiscriminating.py \
         poc_auth_nonce_replay_order.py poc_witness_ahead_code.py poc_statement_order_underdetermined.py \
         poc_statement_trust_root_pin_code.py poc_runner_input_drift.py poc_policy_apply_equalities.py \
         poc_preauth_sites_enumeration.py poc_misleading_vector_notes.py; do
  echo "=== $f" | tee -a "$LOG"
  "$PY" "$D/$f" >> "$LOG" 2>&1
  rc=$?
  tail -n 1 "$LOG"
  echo "exit=$rc" | tee -a "$LOG"
done
