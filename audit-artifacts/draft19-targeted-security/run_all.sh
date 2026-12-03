#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
LOG_FILE="${SCRIPT_DIR}/run_all.log"

pick_python() {
  if [[ -n "${PYTHON:-}" ]] && "${PYTHON}" -c "import jsonschema" >/dev/null 2>&1; then
    echo "${PYTHON}"
    return 0
  fi
  for cand in python3 python3.12 python3.11 /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.11; do
    if command -v "${cand}" >/dev/null 2>&1 && "${cand}" -c "import jsonschema" >/dev/null 2>&1; then
      command -v "${cand}"
      return 0
    fi
  done
  echo "ERROR: No Python 3 interpreter with 'jsonschema' installed was found." >&2
  return 1
}

PY_BIN="$(pick_python)"

{
  echo "======================================================================"
  echo "SealLink v1.0.0-draft.19 Targeted Adversarial Security Audit — PoC Suite"
  echo "Base commit : $(git -C "${REPO_ROOT}" rev-parse HEAD)"
  echo "Target ref  : v1.0.0-draft.19 ($(git -C "${REPO_ROOT}" rev-parse v1.0.0-draft.19^{commit}))"
  echo "Python      : ${PY_BIN} ($("${PY_BIN}" --version 2>&1))"
  echo "UTC time    : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "======================================================================"
  echo ""
} | tee "${LOG_FILE}"

POCS=(
  "${SCRIPT_DIR}"/poc_b*.py
  "${SCRIPT_DIR}"/poc_h*.py
  "${SCRIPT_DIR}"/poc_m*.py
  "${SCRIPT_DIR}"/poc_l*.py
)

PASSED=0
FAILED=0
FAILED_LIST=()

for poc in "${POCS[@]}"; do
  base="$(basename "${poc}")"
  echo ">>> Running ${base}" | tee -a "${LOG_FILE}"
  if (cd "${REPO_ROOT}" && "${PY_BIN}" "${poc}") >> "${LOG_FILE}" 2>&1; then
    echo "    [OK] ${base} (exit 0)" | tee -a "${LOG_FILE}"
    PASSED=$((PASSED + 1))
  else
    rc=$?
    echo "    [FAIL] ${base} (exit ${rc})" | tee -a "${LOG_FILE}"
    FAILED=$((FAILED + 1))
    FAILED_LIST+=("${base}(rc=${rc})")
  fi
done

{
  echo ""
  echo "======================================================================"
  echo "SUMMARY: ${PASSED} PASSED / ${FAILED} FAILED (total $((PASSED + FAILED)) PoCs)"
  if [[ ${FAILED} -gt 0 ]]; then
    echo "FAILED: ${FAILED_LIST[*]}"
  fi
  echo "======================================================================"
} | tee -a "${LOG_FILE}"

[[ ${FAILED} -eq 0 ]]
