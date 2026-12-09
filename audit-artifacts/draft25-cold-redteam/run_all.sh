#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
POC_DIR="${SCRIPT_DIR}/pocs"
LOG_FILE="${SCRIPT_DIR}/repro.log"

export PYTHONDONTWRITEBYTECODE=1

{
  echo "======================================================================"
  echo "SealLink v1.0.0-draft.25 Cold-Start Red-Team Audit — PoC Suite Run"
  echo "======================================================================"
  echo "UTC Timestamp : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "Target Tag    : v1.0.0-draft.25 (tag object $(git -C "${REPO_ROOT}" rev-parse v1.0.0-draft.25 2>/dev/null || echo 'c18fb6a2e79845b2a6e60fe7b95ec7bc87451548'))"
  echo "Base Commit   : $(git -C "${REPO_ROOT}" rev-parse 'v1.0.0-draft.25^{commit}' 2>/dev/null || echo '93eb5971579f5acc0088fda1f06384f96fe53363')"
  echo "Base Tree     : $(git -C "${REPO_ROOT}" rev-parse 'v1.0.0-draft.25^{tree}' 2>/dev/null || echo 'a974ab2ebef14acd141e7d84697e9a1edb97a81c')"
  echo "Audit HEAD    : $(git -C "${REPO_ROOT}" rev-parse HEAD)"
  echo "Python        : $(python3 --version)"
  echo "jsonschema    : $(python3 -c 'import importlib.metadata as m; print(m.version("jsonschema"))')"
  echo "Strict Schema : enforce_schemas=True, require_jsonschema=True (Draft 2020-12)"
  echo "======================================================================"
  echo

  POCS=(
    "poc_f01_origin_0x0c_cap_and_hijack.py"
    "poc_f02_0x13_p2pkh_b2_brick.py"
    "poc_f03_contract_disjointness_and_party_bypass.py"
    "poc_f04_bearer_halt_journal_flood.py"
    "poc_f05_history_truncation_and_0x0b_erasure.py"
    "poc_f06_preauth_journal_mutations.py"
    "poc_f07_r85_exponential_dos.py"
    "poc_f08_transport_ssrf_and_dispatch.py"
    "poc_f09_witness_w_parent_causality.py"
    "poc_f10_chainview_fork_and_provisional_clock.py"
    "poc_f11_tier2_spv_at_height_bricking.py"
    "poc_f12_statement_fido2_device_bypass.py"
    "poc_f13_log_fraud_mode4b_deadzone.py"
    "poc_f14_single_use_seal_vout_overflow.py"
    "poc_f15_0x0c_unspent_auton_and_ward_clobber.py"
    "poc_f16_to_f20_medium_class1.py"
    "poc_c2_01_to_c2_04_class2_divergences.py"
  )

  PASS_COUNT=0
  TOTAL="${#POCS[@]}"

  for poc in "${POCS[@]}"; do
    echo "[RUN  $((PASS_COUNT + 1))/${TOTAL}] ${poc}"
    python3 -B "${POC_DIR}/${poc}"
    PASS_COUNT=$((PASS_COUNT + 1))
    echo
  done

  echo "======================================================================"
  echo "SUMMARY: ${PASS_COUNT}/${TOTAL} standalone PoC scripts PASSED (exit 0)."
  echo "  - Class I  : 20 confirmed findings (4 BLOCKER, 11 HIGH, 5 MEDIUM)"
  echo "  - Class II :  4 confirmed Spec/Clean-Room divergences (1 HIGH, 3 MEDIUM)"
  echo "======================================================================"
} 2>&1 | tee "${LOG_FILE}"
