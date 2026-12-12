#!/usr/bin/env bash
# Reproduce every PoC of the draft28-premerge-redteam-a audit against the UNMODIFIED audited tree.
#
# Usage (from anywhere):
#   PYTHON=/path/to/python3 bash audit-artifacts/draft28-premerge-redteam-a/run_all.sh [--baseline]
#
# Requirements: Python 3.11 / 3.12+ with the hash-pinned tools/requirements-ci.txt installed
# (python3 -m pip install --require-hashes -r tools/requirements-ci.txt); strict Draft 2020-12
# jsonschema validation is asserted below. --baseline additionally re-runs the full speclint
# conformance corpus and checks the pinned canonical NDJSON digest (about 2.5 minutes).
set -u -o pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
PY="${PYTHON:-python3}"
AUDITED="a44447f97031510dd9544755fee681aa3a399fed"
PINNED_NDJSON="3a42474a893058bd87a7cc1458fff6cf7617586d8c76a7c3d791ef3ce733352e"

echo "== draft28-premerge-redteam-a PoC reproduction =="
echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "root: ${ROOT}"
echo "python: $(${PY} -c 'import sys; print(sys.version.split()[0])')"
${PY} -I - <<'PYEOF' || { echo "FATAL: strict Draft 2020-12 jsonschema stack missing"; exit 2; }
from importlib.metadata import version
import jsonschema
assert hasattr(jsonschema, "Draft202012Validator")
print("deps: jsonschema=%s referencing=%s rpds-py=%s attrs=%s jsonschema-specifications=%s" % tuple(
    version(p) for p in ("jsonschema", "referencing", "rpds-py", "attrs", "jsonschema-specifications")))
PYEOF

cd "${ROOT}" || exit 2
if git rev-parse --git-dir >/dev/null 2>&1; then
  echo "git HEAD: $(git rev-parse HEAD)"
  if git cat-file -e "${AUDITED}^{commit}" 2>/dev/null; then
    if git diff --quiet "${AUDITED}" -- . ':(exclude)audit-artifacts' && \
       [ -z "$(git status --porcelain -- . ':(exclude)audit-artifacts')" ]; then
      echo "tree check: OK (zero diff vs ${AUDITED} outside audit-artifacts/)"
    else
      echo "FATAL: working tree differs from ${AUDITED} outside audit-artifacts/"; exit 2
    fi
  else
    echo "WARN: audited commit ${AUDITED} not present locally; tree check skipped"
  fi
fi

if [ "${1:-}" = "--baseline" ]; then
  echo "== baseline: tools/speclint.py --strict --require-jsonschema --emit-ndjson =="
  TMPN="$(mktemp)"
  ${PY} -I tools/speclint.py --strict --require-jsonschema --emit-ndjson "${TMPN}" 2>&1 | tail -2
  GOT="$(sha256sum "${TMPN}" | cut -d' ' -f1)"; ROWS="$(wc -l < "${TMPN}")"; rm -f "${TMPN}"
  echo "baseline rows=${ROWS} canonical_ndjson_sha256=${GOT}"
  if [ "${GOT}" != "${PINNED_NDJSON}" ] || [ "${ROWS}" != "4870" ]; then
    echo "FATAL: baseline mismatch (expected 4870 rows / ${PINNED_NDJSON})"; exit 2
  fi
  echo "baseline: OK"
fi

pass=0; fail=0; failed=()
for poc in "${HERE}"/pocs/*.py; do
  name="$(basename "${poc}")"
  echo
  echo "---- ${name} ----"
  start=$(date +%s)
  out="$(cd /tmp && timeout 300 ${PY} -I -B "${poc}" 2>&1)"; rc=$?
  dur=$(( $(date +%s) - start ))
  printf '%s\n' "${out}" | tail -n 25
  if [ ${rc} -eq 0 ] && printf '%s\n' "${out}" | grep -q '^RESULT: CONFIRMED '; then
    echo "[PASS] ${name} (${dur}s)"; pass=$((pass+1))
  else
    echo "[FAIL] ${name} rc=${rc} (${dur}s)"; fail=$((fail+1)); failed+=("${name}")
  fi
done

echo
echo "== SUMMARY: ${pass} confirmed, ${fail} failed, $((pass+fail)) total =="
if [ ${fail} -ne 0 ]; then printf 'FAILED: %s\n' "${failed[@]}"; exit 1; fi
exit 0
