#!/usr/bin/env bash
# Slice E (grants / sessions / journal) — runs every PoC sequentially (one 74 MB parse at a time) from the repository root.
# Usage (from repo root): bash audit-artifacts/draft22-cold-pre-rc1/work/E-grants-sessions-journal/run_all.sh
# Exit codes per PoC: 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.  Log: poc_run.log in this directory.
set -u
export PYTHONDONTWRITEBYTECODE=1 PYTHONHASHSEED=1
PY=${PY:-/tmp/claude-1001/s/461165892664/scratchpad/venv312/bin/python}
D=audit-artifacts/draft22-cold-pre-rc1/work/E-grants-sessions-journal
LOG=$D/poc_run.log
: > "$LOG"
for f in \
  poc_journalseed_chain_scope_default.py poc_recovery_boundary_clearing.py poc_replay_tamper_codes.py \
  poc_bearer_chain_mismatch_collapse.py poc_pending_override_shape.py poc_preauth_rule_scope_and_coverage.py \
  poc_peruse_opener_closure_durability.py poc_quota_rules_coverage.py poc_r21_undiscriminated_rules.py \
  poc_r21_statement_order.py poc_open_token_adoption_implicit.py \
  poc_r21_extend_token_rotation.py poc_r21_root_cancel_local_context.py poc_r21_auth_nonce_replay_order.py \
  poc_r21_witness_ahead_code.py poc_r21_statement_trust_root_pin_code.py poc_r21_extend_opener_seal_order.py \
  poc_r21_migration_watermark.py poc_r21_journalseed_contract.py \
  poc_stopcoin_notary_control.py verify_clean_checks.py; do
  echo "=== $f" | tee -a "$LOG"
  "$PY" "$D/$f" >> "$LOG" 2>&1
  rc=$?
  tail -n 1 "$LOG"
  echo "exit=$rc" | tee -a "$LOG"
done
