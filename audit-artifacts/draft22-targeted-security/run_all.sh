#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

PYTHON="${PYTHON:-python3}"
if ! "${PYTHON}" -c 'import sys, jsonschema; assert sys.version_info >= (3, 11)' >/dev/null 2>&1; then
  echo "ERROR: ${PYTHON} must be Python 3.11+ with jsonschema installed (override with PYTHON=/path/to/python)." >&2
  exit 1
fi

echo "================================================================================"
echo "SealLink v1.0.0-draft.22 Targeted Security Re-Audit — Standalone PoC Suite"
echo "Repo:   $(git rev-parse --show-toplevel)"
echo "Commit: $(git rev-parse HEAD)"
echo "Tree:   $(git rev-parse HEAD^{tree})"
echo "Python: $("${PYTHON}" --version) | jsonschema $("${PYTHON}" -c 'import importlib.metadata; print(importlib.metadata.version("jsonschema"))')"
echo "================================================================================"

POCS=(
  "poc_b01_0x13_self_change_and_decoy_observer_brick.py"
  "poc_b02_mode4_origin_bundle_error_smuggling_log_kill.py"
  "poc_b03_op_nop_cnamescript_regression_observer_brick.py"
  "poc_h01_preauth_journal_cas_mutation_bypasses.py"
  "poc_m01_rc1_gate_glob_skew_and_wildcard_key_bypass.py"
)

PASS_COUNT=0
for poc in "${POCS[@]}"; do
  echo ""
  echo "--------------------------------------------------------------------------------"
  echo "RUNNING: ${poc}"
  echo "--------------------------------------------------------------------------------"
  "${PYTHON}" "${SCRIPT_DIR}/${poc}"
  PASS_COUNT=$((PASS_COUNT + 1))
done

echo ""
echo "================================================================================"
echo "ALL ${PASS_COUNT}/${#POCS[@]} STANDALONE PoCs REPRODUCED CLEANLY (EXIT 0)."
echo "================================================================================"
