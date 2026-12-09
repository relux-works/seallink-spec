#!/usr/bin/env bash
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

export PYTHONDONTWRITEBYTECODE=1
PYTHON_BIN="${PYTHON_BIN:-python3}"

POC_DIR="audit-artifacts/draft25-cold-redteam/pocs"
mapfile -t POCS < <(LC_ALL=C ls -1 "${POC_DIR}"/poc_*.py)

TOTAL="${#POCS[@]}"
PASSED=0
FAILED=0
FAILED_LIST=()

PY_VER="$("$PYTHON_BIN" -c 'import sys; print(sys.version.split()[0])')"
JS_VER="$("$PYTHON_BIN" -c 'import jsonschema; print(jsonschema.__version__)')"
HEAD_SHA="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
START_EPOCH="$(date +%s)"

echo "========================================================================"
echo "SealLink v1.0.0-draft.25 Cold-Start Adversarial Audit — Full PoC Suite"
echo "========================================================================"
echo "Target Commit   : 93eb5971579f5acc0088fda1f06384f96fe53363"
echo "Phase-1 Commit  : dff38e67992fffef19fed3a143aac7ec368b9baa"
echo "Current HEAD    : ${HEAD_SHA}"
echo "Python Runtime  : ${PYTHON_BIN} (${PY_VER})"
echo "JSON Schema     : jsonschema ${JS_VER} (Draft 2020-12 strict ON)"
echo "Total PoCs      : ${TOTAL}"
echo "UTC Start       : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "========================================================================"
echo ""

IDX=0
for poc in "${POCS[@]}"; do
  IDX=$((IDX + 1))
  base="$(basename "$poc")"
  t0="$("$PYTHON_BIN" -c 'import time; print(f"{time.monotonic():.6f}")')"
  out="$("$PYTHON_BIN" "$poc" 2>&1)"
  rc=$?
  t1="$("$PYTHON_BIN" -c 'import time; print(f"{time.monotonic():.6f}")')"
  elapsed="$("$PYTHON_BIN" -c "print(f'{float(${t1}) - float(${t0}):.2f}')")"
  if [[ "$rc" -eq 0 ]]; then
    PASSED=$((PASSED + 1))
    printf "[%02d/%02d] PASS (%6ss)  %s\n" "$IDX" "$TOTAL" "$elapsed" "$base"
  else
    FAILED=$((FAILED + 1))
    FAILED_LIST+=("${base} (exit ${rc})")
    printf "[%02d/%02d] FAIL (%6ss)  %s [exit %d]\n" "$IDX" "$TOTAL" "$elapsed" "$base" "$rc"
  fi
  if [[ -n "$out" ]]; then
    while IFS= read -r line; do
      echo "    | ${line}"
    done <<< "$out"
  fi
done

END_EPOCH="$(date +%s)"
TOTAL_SEC=$((END_EPOCH - START_EPOCH))

echo ""
echo "========================================================================"
echo "Summary: ${PASSED}/${TOTAL} PASSED, ${FAILED} FAILED (elapsed ${TOTAL_SEC}s)"
echo "UTC End: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "========================================================================"

if [[ "$FAILED" -ne 0 ]]; then
  echo "Failed PoCs:"
  for item in "${FAILED_LIST[@]}"; do
    echo "  - ${item}"
  done
  exit 1
fi

exit 0
