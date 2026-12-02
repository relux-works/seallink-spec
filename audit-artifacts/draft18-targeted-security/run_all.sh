#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
LOG_DIR="${SCRIPT_DIR}/logs"
mkdir -p "${LOG_DIR}"

cd "${REPO_ROOT}"

echo "=== SealLink v1.0.0-draft.18 Targeted Security Audit PoC Harness ==="
echo "Repo root: ${REPO_ROOT}"
echo "Base HEAD: $(git rev-parse HEAD)"
echo "Python:    $(python3 --version)"
echo

PASSED=0
FAILED=0

for poc in "${SCRIPT_DIR}"/poc_*.py; do
    base="$(basename "${poc}" .py)"
    log_file="${LOG_DIR}/${base}.log"
    echo "--- Running ${base} ---"
    if python3 "${poc}" >"${log_file}" 2>&1; then
        cat "${log_file}"
        PASSED=$((PASSED + 1))
    else
        rc=$?
        cat "${log_file}"
        echo "FAILED (${base}, exit=${rc})"
        FAILED=$((FAILED + 1))
    fi
    echo
done

echo "=== Summary: ${PASSED} passed, ${FAILED} failed ==="
if [[ "${FAILED}" -ne 0 ]]; then
    exit 1
fi
exit 0
