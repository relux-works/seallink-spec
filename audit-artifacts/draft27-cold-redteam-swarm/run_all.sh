#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BASE_COMMIT="bff37882bcfdc0c13a3f72920d9c4699480a575b"

echo "================================================================================"
echo "SealLink v1.0.0-draft.27 — Cold Two-Round Swarm Audit Reproduction Runner"
echo "================================================================================"
echo "REPO_ROOT : $REPO_ROOT"
echo "HEAD      : $(git -C "$REPO_ROOT" rev-parse HEAD)"
echo "TREE      : $(git -C "$REPO_ROOT" rev-parse 'HEAD^{tree}')"
echo "BASE_REF  : $BASE_COMMIT"
python3 - <<'PY'
import sys
from importlib import metadata
print(f"PYTHON    : {sys.version.splitlines()[0]}")
print(f"JSONSCHEMA: {metadata.version('jsonschema')}")
print(f"CRYPTO    : {metadata.version('cryptography')}")
PY

echo "Checking target specification & tools integrity against $BASE_COMMIT..."
git -C "$REPO_ROOT" diff --quiet "$BASE_COMMIT" -- \
  spec profiles schemas registry conformance tools CONFORMANCE.md OPEN-QUESTIONS.md
echo "INTEGRITY : CLEAN (zero modifications to spec/profiles/schemas/registry/conformance/tools/CONFORMANCE.md/OPEN-QUESTIONS.md)"
echo "================================================================================"

PASS=0
FAIL=0
TOTAL=0
FAILED_SCRIPTS=()

mapfile -t SCRIPTS < <(LC_ALL=C ls -1 "$SCRIPT_DIR"/tests/test_*.py)

for script in "${SCRIPTS[@]}"; do
  TOTAL=$((TOTAL + 1))
  base="$(basename "$script")"
  echo ""
  echo "[$TOTAL/${#SCRIPTS[@]}] Running: $base --expect-gap"
  echo "--------------------------------------------------------------------------------"
  set +e
  SEALLINK_REPO_ROOT="$REPO_ROOT" python3 "$script" --expect-gap
  rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    echo "RESULT [$TOTAL/${#SCRIPTS[@]}]: PASS (exit 0 — regression control passed & gap reproduced) :: $base"
    PASS=$((PASS + 1))
  else
    echo "RESULT [$TOTAL/${#SCRIPTS[@]}]: FAIL (exit $rc) :: $base"
    FAIL=$((FAIL + 1))
    FAILED_SCRIPTS+=("$base (rc=$rc)")
  fi
done

echo ""
echo "================================================================================"
echo "SUMMARY: $PASS/$TOTAL passed (--expect-gap), $FAIL failed"
if [ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 70 ]; then
  echo "70/70 confirmed gaps reproduced | 48 Badge I, 22 Badge II | 15 tier-1, 53 tier-2, 2 tier-3 | VERDICT: HOLD"
  echo "================================================================================"
  exit 0
else
  echo "ERROR: Expected 70/70 passed with 0 failures (got PASS=$PASS, FAIL=$FAIL, TOTAL=$TOTAL)"
  if [ "${#FAILED_SCRIPTS[@]}" -gt 0 ]; then
    printf 'FAILED: %s\n' "${FAILED_SCRIPTS[@]}"
  fi
  echo "================================================================================"
  exit 1
fi
