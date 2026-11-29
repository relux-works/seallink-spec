#!/bin/sh
# Re-run every PoC and verification harness of the SPEC-01 crypto/auth audit and refresh outputs/*.txt.
#
#   PYTHON=python3.12 sh audit-artifacts/spec1-crypto/run_all.sh
#
# Requirements (identical to .github/workflows/ci.yml): Python >= 3.9 with `jsonschema>=4.23`.
# Exit status: 0 when every poc_*.py reproduces its finding AND every harness_*.py verifies clean.
set -u
PYTHON="${PYTHON:-python3}"
HERE="$(cd "$(dirname "$0")" && pwd -P)"
OUT="$HERE/outputs"
mkdir -p "$OUT"
export PYTHONDONTWRITEBYTECODE=1
status=0
cd "$HERE" || exit 2
for script in poc_*.py harness_*.py; do
    name="${script%.py}"
    "$PYTHON" "$script" > "$OUT/$name.txt" 2>&1
    rc=$?
    result="$(grep '^RESULT:' "$OUT/$name.txt" | tail -n 1)"
    printf '%-46s exit=%s  %s\n' "$script" "$rc" "$result"
    if [ "$rc" -ne 0 ]; then
        status=1
    fi
done
exit "$status"
