#!/usr/bin/env bash
# SealLink v1.0.0-draft.20 Targeted Security Re-Audit — Master PoC Runner
# Target: v1.0.0-draft.20 @ e28f381ac290cb6ac3a0d2368449585fa0393f85
#         (tree a8a424f6f69c564cd4e9e0e4abc1fa869be6ca64)
# Exits 0 iff all 25 PoCs (covering 24 findings: 7 BLOCKER, 8 HIGH, 6 MEDIUM, 3 LOW)
# reproduce cleanly with both positive exploit assertions and negative controls
# against unmodified e28f381 under strict Draft 2020-12 JSON Schema validation.
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
TARGET_COMMIT="e28f381ac290cb6ac3a0d2368449585fa0393f85"
TARGET_TREE="a8a424f6f69c564cd4e9e0e4abc1fa869be6ca64"

echo "========================================================================"
echo "SealLink v1.0.0-draft.20 Targeted Security Re-Audit — PoC Suite"
echo "========================================================================"
echo "Repo root:     $REPO_ROOT"
echo "Target commit: $TARGET_COMMIT"
echo "Target tree:   $TARGET_TREE"

# 1. Verify runtime environment (Python 3.11+ & strict Draft 2020-12 jsonschema)
python3 - <<'PY'
import importlib.metadata, sys, jsonschema
assert sys.version_info >= (3, 11), f"Python 3.11+ required, got {sys.version}"
assert hasattr(jsonschema, "Draft202012Validator"), "Draft202012Validator missing"
ver = importlib.metadata.version("jsonschema")
print(f"Runtime:       Python {sys.version.split()[0]}, jsonschema {ver} (Draft 2020-12 strict)")
PY

# 2. Verify zero modifications outside audit-artifacts/ relative to unmodified e28f381
ACTUAL_TREE="$(git -C "$REPO_ROOT" rev-parse "${TARGET_COMMIT}^{tree}")"
if [[ "$ACTUAL_TREE" != "$TARGET_TREE" ]]; then
  echo "FATAL: Target tree mismatch: got $ACTUAL_TREE, expected $TARGET_TREE" >&2
  exit 1
fi
if ! git -C "$REPO_ROOT" diff --quiet "$TARGET_COMMIT" -- ':!audit-artifacts'; then
  echo "FATAL: Uncommitted or committed diffs exist outside audit-artifacts/ relative to $TARGET_COMMIT" >&2
  exit 1
fi
echo "Integrity:     VERIFIED unmodified $TARGET_COMMIT outside audit-artifacts/"
echo "========================================================================"

POCS=(
  # BLOCKER (7 findings, 8 PoC scripts)
  "poc_b01_0x14_jump_history_rewrite_and_peaks_wipe.py"
  "poc_b02a_hostile_b1_2tx_unspent_brick.py"
  "poc_b02b_nonutf8_0x13_0x0c_brick.py"
  "poc_b03_tea_multihop_lineage_freeze_bypass_and_root_corruption.py"
  "poc_b04_mode4_schema_valid_evasion_dead_zone.py"
  "poc_b05_tier2_empty_tail_pagination_bypass.py"
  "poc_b06_b2_awaiting_activation_and_ended_bypass.py"
  "poc_b07_0x0c_unspent_self_funded_b2_recovery_bypass_and_brick.py"
  # HIGH (8 findings, 8 PoC scripts)
  "poc_h01_preauth_journal_and_cas_mutation.py"
  "poc_h02_0x0f_retain_active_reorg_guardian_resurrection.py"
  "poc_h03_0x0c_truncation_split_brain.py"
  "poc_h04_missing_blocks_bh_origin_name_spines.py"
  "poc_h05_reorg_prev_tea_deadlock_and_equivocation_evasion.py"
  "poc_h06_journal_monotonicity_closure_weakening_and_session_state.py"
  "poc_h07_bearer_session_missing_raw_payload_binding.py"
  "poc_h08_adapter_stateful_0x14_brick_cutoff_and_reorg_hints.py"
  # MEDIUM (6 findings, 6 PoC scripts)
  "poc_m01_gatekeeper_tea_without_log_id_veto_bypass.py"
  "poc_m02_gatekeeper_veto_and_log_compromised_masking.py"
  "poc_m03_tier2_nonutf8_non_owner_update_brick.py"
  "poc_m04_build_site_hist_tag_exec_and_symlink_leak.py"
  "poc_m05_bearer_contract_seal_journal_swallow.py"
  "poc_m06_unconfirmed_slot_vacant_utxo_silenced.py"
  # LOW (3 findings, 3 PoC scripts)
  "poc_l01_adapter_txindex0_minus5_and_boundary.py"
  "poc_l02_workflows_persist_credentials_and_rc1_drift.py"
  "poc_l03_spec_compliance_defects.py"
)

PASS_COUNT=0
TOTAL_COUNT="${#POCS[@]}"

for poc in "${POCS[@]}"; do
  echo ""
  echo "------------------------------------------------------------------------"
  echo ">>> [$((PASS_COUNT + 1))/${TOTAL_COUNT}] RUNNING: $poc"
  echo "------------------------------------------------------------------------"
  python3 "$SCRIPT_DIR/$poc"
  PASS_COUNT=$((PASS_COUNT + 1))
done

echo ""
echo "========================================================================"
echo "SUMMARY: ${PASS_COUNT}/${TOTAL_COUNT} PoCs REPRODUCED CLEANLY (exit 0)"
echo "========================================================================"
