#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
BASE_COMMIT="4522c4baa63ca309034258e32f49db1fb4e2ef15"
BASE_TREE="7260dc8dedfaf51be26ec0f0271694d54d74f7ee"

cd "${REPO_ROOT}"

echo "========================================================================"
echo "SealLink v1.0.0-draft.18 Targeted Security Re-Audit PoC Harness"
echo "========================================================================"

# Verify base commit exists and ZERO tracked repo files outside audit-artifacts/ differ from base commit
if ! git rev-parse --verify "${BASE_COMMIT}^{commit}" >/dev/null 2>&1; then
  echo "ERROR: Expected base commit ${BASE_COMMIT} not found in git object store." >&2
  exit 1
fi
ACTUAL_BASE_TREE="$(git rev-parse "${BASE_COMMIT}^{tree}")"
if [[ "${ACTUAL_BASE_TREE}" != "${BASE_TREE}" ]]; then
  echo "ERROR: Base commit tree mismatch: got ${ACTUAL_BASE_TREE}, expected ${BASE_TREE}." >&2
  exit 1
fi
if ! git diff --quiet "${BASE_COMMIT}" -- ':!audit-artifacts'; then
  echo "ERROR: Working tree differs from unmodified base commit ${BASE_COMMIT} outside audit-artifacts/." >&2
  git diff --stat "${BASE_COMMIT}" -- ':!audit-artifacts' >&2
  exit 1
fi
echo "Base Commit Verified: ${BASE_COMMIT} (tree ${BASE_TREE})"
echo "HEAD:                 $(git rev-parse HEAD) ($(git rev-parse --abbrev-ref HEAD))"
echo "Non-audit tree diff:  CLEAN (byte-identical to unmodified draft.18)"

# Select Python >= 3.11 with jsonschema >= 4.23
PYTHON_BIN=""
for cand in "${PYTHON:-}" /opt/homebrew/bin/python3.11 python3.12 python3.11 python3; do
  [[ -n "${cand}" ]] || continue
  if command -v "${cand}" >/dev/null 2>&1; then
    if "${cand}" -c "import sys, importlib.metadata; v = tuple(int(x) for x in importlib.metadata.version('jsonschema').split('.')[:2]); assert sys.version_info >= (3, 11) and v >= (4, 23)" >/dev/null 2>&1; then
      PYTHON_BIN="${cand}"
      break
    fi
  fi
done

if [[ -z "${PYTHON_BIN}" ]]; then
  echo "ERROR: Could not find Python >= 3.11 with jsonschema >= 4.23." >&2
  echo "Hint: set PYTHON=/path/to/python3.11 (e.g. /opt/homebrew/bin/python3.11)." >&2
  exit 1
fi

PY_VER="$("${PYTHON_BIN}" -c "import sys, importlib.metadata; print(f'Python {sys.version.split()[0]}, jsonschema {importlib.metadata.version(\"jsonschema\")}')")"
echo "Runtime:              ${PYTHON_BIN} (${PY_VER})"
echo "------------------------------------------------------------------------"

POCS=(
  "poc_01_0x13_splitbrain_and_adapter_truncation.py"
  "poc_02_0x14_dummy_hop_revocation_erasure.py"
  "poc_03_0x14_cross_handover_reorg_equivocation.py"
  "poc_04_origin_seller_impersonation_and_state3_hijack.py"
  "poc_05_guardian_halt_pending_and_origin_failopen.py"
  "poc_06_0x14_peaks_rbf_handover_deadlock_and_fraud.py"
  "poc_07_journal_preauth_assent_qkey_and_migration.py"
  "poc_08_witness_w_dec4_fido2_and_ssrf.py"
  "poc_09_adapter_spv_ci_and_mutation_audit.py"
  "poc_10_medium_and_low_regressions.py"
)

PASSED=0
TOTAL="${#POCS[@]}"

for poc in "${POCS[@]}"; do
  echo ""
  echo ">>> Running ${poc} ..."
  PYTHONDONTWRITEBYTECODE=1 "${PYTHON_BIN}" "${SCRIPT_DIR}/${poc}"
  PASSED=$((PASSED + 1))
done

echo ""
echo "========================================================================"
echo "SUMMARY: ${PASSED}/${TOTAL} PoCs REPRODUCED AND PASSED (exit 0)"
echo "========================================================================"
