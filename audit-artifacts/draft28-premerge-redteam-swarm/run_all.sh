#!/usr/bin/env bash
# Reproduce every confirmed draft.28 pre-merge red-team finding on the pinned commit.
#
# Usage:  PYTHON=/path/to/venv/bin/python ./run_all.sh [--log repro.log]
# PYTHON must have tools/requirements-ci.txt installed (hash-pinned, strict
# Draft 2020-12 jsonschema). Each test is standalone and is run with -I -B.
# Exit status is 0 only if every test prints "RESULT: CONFIRMED" and exits 0.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PY="${PYTHON:-python3}"
LOG="$HERE/repro.log"
if [ "${1:-}" = "--log" ] && [ -n "${2:-}" ]; then LOG="$2"; fi

PINNED=59b1cd426a31261d7477f2fe73a1afec7c4ec3bb
{
  echo "# draft28-premerge-redteam-swarm repro log"
  echo "# pinned commit: $PINNED (tree $(git -C "$ROOT" rev-parse "$PINNED^{tree}"))"
  echo "# HEAD:          $(git -C "$ROOT" rev-parse HEAD)"
  echo "# python:        $("$PY" -I -B -c 'import sys; print(sys.version.split()[0])')"
  echo "# jsonschema:    $("$PY" -I -B -c 'import jsonschema, importlib.metadata as m; print(m.version("jsonschema"))')"
  echo
} > "$LOG"

pass=0; fail=0; failed=()
for t in "$HERE"/tests/test_*.py; do
  name="$(basename "$t")"
  echo "=== $name" >> "$LOG"
  if out="$("$PY" -I -B "$t" 2>&1)" && grep -q '^RESULT: CONFIRMED' <<<"$out"; then
    pass=$((pass+1)); status=PASS
  else
    fail=$((fail+1)); failed+=("$name"); status=FAIL
  fi
  printf '%s\n--- %s\n\n' "$out" "$status" >> "$LOG"
  printf '%-70s %s\n' "$name" "$status"
done

summary="SUMMARY: $pass confirmed, $fail failed (of $((pass+fail)) tests)"
echo "$summary" | tee -a "$LOG"
if [ "$fail" -ne 0 ]; then printf 'FAILED: %s\n' "${failed[@]}" | tee -a "$LOG"; exit 1; fi
exit 0
