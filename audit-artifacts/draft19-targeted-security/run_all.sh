#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

EXPECTED_COMMIT="fe8cc226fa1f4105bb15206e7299936c70227b0c"
EXPECTED_TREE="efbe61b3b3217a58894163782efe01b04629dc6e"

# Verify base commit ancestry / exact unmodified repository tree (outside audit-artifacts/)
ACTUAL_TREE="$(git rev-parse "${EXPECTED_COMMIT}^{tree}" 2>/dev/null || true)"
if [[ "${ACTUAL_TREE}" != "${EXPECTED_TREE}" ]]; then
  echo "ERROR: Expected tree ${EXPECTED_TREE} for ${EXPECTED_COMMIT}, got '${ACTUAL_TREE}'" >&2
  exit 1
fi
if ! git diff --quiet "${EXPECTED_COMMIT}" -- ':!audit-artifacts'; then
  echo "ERROR: Non-audit repository files differ from base commit ${EXPECTED_COMMIT}!" >&2
  git diff --stat "${EXPECTED_COMMIT}" -- ':!audit-artifacts' >&2
  exit 1
fi

# Auto-detect Python >= 3.11 with jsonschema >= 4.23
PYTHON_BIN="${PYTHON:-}"
if [[ -z "${PYTHON_BIN}" ]]; then
  for cand in /opt/homebrew/bin/python3.11 /opt/homebrew/bin/python3.12 /usr/local/bin/python3.11 python3.11 python3.12 python3; do
    if command -v "${cand}" >/dev/null 2>&1; then
      if "${cand}" -c 'import sys, importlib.metadata; assert sys.version_info >= (3, 11); v = tuple(int(x) for x in importlib.metadata.version("jsonschema").split(".")[:2]); assert v >= (4, 23)' 2>/dev/null; then
        PYTHON_BIN="${cand}"
        break
      fi
    fi
  done
fi
if [[ -z "${PYTHON_BIN}" ]]; then
  echo "ERROR: Could not find Python >= 3.11 with jsonschema >= 4.23 installed." >&2
  exit 1
fi

PY_VER="$("${PYTHON_BIN}" -c 'import sys, importlib.metadata; jv = importlib.metadata.version("jsonschema"); print(f"Python {sys.version.split()[0]}, jsonschema {jv}")')"
echo "========================================================================"
echo "SealLink v1.0.0-draft.19 Targeted Security Re-Audit — PoC Suite Runner"
echo "Base Commit : ${EXPECTED_COMMIT} (tree ${EXPECTED_TREE})"
echo "Runtime     : ${PY_VER} (${PYTHON_BIN})"
echo "Repo Clean  : Verified zero diffs vs ${EXPECTED_COMMIT} outside audit-artifacts/"
echo "========================================================================"

export PYTHONDONTWRITEBYTECODE=1

POCS=(
  "poc_01_0x14_mode4_killswitch_and_forged_anchor.py"
  "poc_02_0x14_jump_history_rewrite_and_gatekeeper_deadlock.py"
  "poc_03_0x14_anchor_zombie_ancestor_kill_and_log_seal_erasure.py"
  "poc_04_release_yml_rc_gate_catch22_and_bypass.py"
  "poc_05_adapter_handover_bypass_and_tier2_transfer_brick.py"
  "poc_06_0x14_fraud_blindspots_and_guardian_slot_resurrection.py"
  "poc_07_origin_state4_splitbrain_and_failopen_spines.py"
  "poc_08_origin_recursion_org_auth_and_fed_preauth_cas.py"
  "poc_09_bearer_opener_seal_framework_and_ht_funding.py"
  "poc_10_refusal_codes_journal_clock_and_fido2_cfg.py"
  "poc_11_uri_hist_role_csv_logseal_and_raw_origin.py"
  "poc_12_adapter_site_mutation_speclint_mig_and_lows.py"
)

PASS_COUNT=0
TOTAL="${#POCS[@]}"
for poc in "${POCS[@]}"; do
  echo ""
  echo "------------------------------------------------------------------------"
  echo ">>> Running ${poc}"
  echo "------------------------------------------------------------------------"
  "${PYTHON_BIN}" "${SCRIPT_DIR}/${poc}"
  PASS_COUNT=$((PASS_COUNT + 1))
done

echo ""
echo "========================================================================"
echo "SUMMARY: ${PASS_COUNT}/${TOTAL} PoCs REPRODUCED AND PASSED (exit 0)"
echo "========================================================================"
