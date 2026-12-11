#!/usr/bin/env bash
# Reproducible runner for all SealLink v1.0.0-draft.27 cold red-team PoCs.
# Executes every audit-artifacts/draft27-cold-redteam/pocs/poc_*.py script
# under the CI-pinned Python 3.12 + jsonschema runtime with zero repo mutations.

set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
POC_DIR="${SCRIPT_DIR}/pocs"

cd "${REPO_ROOT}"

export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="${REPO_ROOT}/tools${PYTHONPATH:+:${PYTHONPATH}}"
export LC_ALL=C

if [[ -n "${PYTHON_BIN:-}" ]]; then
  :
elif [[ -x "/home/agent/.cache/seallink-py312/bin/python3" ]]; then
  PYTHON_BIN="/home/agent/.cache/seallink-py312/bin/python3"
else
  PYTHON_BIN="$(command -v python3)"
fi

if [[ ! -x "${PYTHON_BIN}" ]]; then
  echo "FATAL: Python interpreter not executable: ${PYTHON_BIN}" >&2
  exit 1
fi

echo "========================================================================"
echo "SealLink v1.0.0-draft.27 Cold Red-Team PoC Suite"
echo "========================================================================"
echo "Timestamp (UTC): $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "Repo Root:       ${REPO_ROOT}"
echo "Git HEAD:        $(git rev-parse HEAD 2>/dev/null || echo unknown)"
echo "Git Branch:      $(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
echo "Python Bin:      ${PYTHON_BIN}"

"${PYTHON_BIN}" - <<'PY'
import importlib.metadata, sys, seallink_verifier
assert seallink_verifier.jsonschema_available() is True, (
    "FATAL: seallink_verifier.jsonschema_available() is False"
)
print(f"Python Version:  {sys.version.splitlines()[0]}")
print(f"jsonschema:      {importlib.metadata.version('jsonschema')}")
print("Schema Guard:    seallink_verifier.jsonschema_available() == True")
PY
PREFLIGHT_RC=$?
if [[ ${PREFLIGHT_RC} -ne 0 ]]; then
  echo "FATAL: Runtime preflight failed (rc=${PREFLIGHT_RC})" >&2
  exit 1
fi

mapfile -t POCS < <(LC_ALL=C find "${POC_DIR}" -maxdepth 1 -type f -name 'poc_*.py' | LC_ALL=C sort)
TOTAL=${#POCS[@]}
if [[ ${TOTAL} -eq 0 ]]; then
  echo "FATAL: No PoC scripts found in ${POC_DIR}" >&2
  exit 1
fi

echo "Discovered PoCs: ${TOTAL}"
echo ""

now_ms() {
  "${PYTHON_BIN}" -c 'import time; print(time.monotonic_ns() // 1_000_000)'
}

PASSED=0
FAILED=0
FAILED_LIST=()
SUITE_START_MS="$(now_ms)"

for idx in "${!POCS[@]}"; do
  poc="${POCS[$idx]}"
  rel_path="${poc#${REPO_ROOT}/}"
  num=$((idx + 1))
  echo "------------------------------------------------------------------------"
  echo "[RUN ${num}/${TOTAL}] ${rel_path}"
  t0_ms="$(now_ms)"
  "${PYTHON_BIN}" "${poc}" 2>&1
  rc=$?
  t1_ms="$(now_ms)"
  elapsed_ms=$(( 10#${t1_ms} - 10#${t0_ms} ))
  if [[ ${rc} -eq 0 ]]; then
    PASSED=$((PASSED + 1))
    echo "[PASS] ${rel_path} (${elapsed_ms}ms)"
  else
    FAILED=$((FAILED + 1))
    FAILED_LIST+=("${rel_path} (rc=${rc})")
    echo "[FAIL rc=${rc}] ${rel_path} (${elapsed_ms}ms)"
  fi
done

SUITE_END_MS="$(now_ms)"
SUITE_ELAPSED_MS=$(( 10#${SUITE_END_MS} - 10#${SUITE_START_MS} ))
SUITE_ELAPSED_S="$(awk "BEGIN {printf \"%.2f\", ${SUITE_ELAPSED_MS}/1000}")"

PYCACHE_COUNT="$(find "${REPO_ROOT}/tools" -name '__pycache__' 2>/dev/null | wc -l | tr -d ' ')"

echo "========================================================================"
echo "SUMMARY: ${PASSED}/${TOTAL} passed, ${FAILED} failed (${SUITE_ELAPSED_S}s)"
echo "tools/__pycache__ count: ${PYCACHE_COUNT}"
if [[ ${FAILED} -gt 0 ]]; then
  echo "FAILED PoCs:"
  for item in "${FAILED_LIST[@]}"; do
    echo "  - ${item}"
  done
  echo "========================================================================"
  exit 1
fi
if [[ "${PYCACHE_COUNT}" != "0" ]]; then
  echo "WARNING: __pycache__ detected under tools/" >&2
  exit 1
fi
echo "========================================================================"
exit 0
