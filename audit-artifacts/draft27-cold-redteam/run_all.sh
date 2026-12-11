#!/usr/bin/env bash
# Reproduce every Phase-2 PoC of the draft.27 cold red-team audit against the
# UNMODIFIED reference implementation in tools/ (strict Draft 2020-12 jsonschema).
#
# Usage:  PY=/path/to/python3.12 ./run_all.sh            (writes repro.log next to this script)
# The interpreter MUST have the hash-pinned deps:  python -m pip install --require-hashes -r tools/requirements-ci.txt
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
PY="${PY:-python3}"
LOG="$HERE/repro.log"
cd "$HERE/pocs" || exit 2
{
  echo "# draft.27 cold red-team PoC reproduction log"
  echo "# date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# repo_head: $(git -C "$REPO" rev-parse HEAD 2>/dev/null)"
  echo "# target_commit: bff37882bcfdc0c13a3f72920d9c4699480a575b"
  echo "# tools_tree_sha: $(git -C "$REPO" rev-parse bff37882bcfdc0c13a3f72920d9c4699480a575b:tools 2>/dev/null)"
  echo "# tools_modified_vs_target: $(git -C "$REPO" diff --quiet bff37882bcfdc0c13a3f72920d9c4699480a575b -- tools vectors spec schemas registry && echo no || echo YES)"
  echo "# python: $("$PY" -c 'import sys,importlib.metadata as m;print(sys.version.split()[0],"jsonschema",m.version("jsonschema"))')"
  echo
} > "$LOG"
pass=0; fail=0; total=0
# poc_*.py: exit 0 iff the Class I/II claim reproduces.
# check_*.py: Class III defence checks; exit 0 iff confirmed, EXCEPT surface D whose checks exit 1 when the defence is confirmed.
for f in $(ls */poc_*.py */check_*.py 2>/dev/null | sort); do
  total=$((total+1))
  want=0; case "$f" in D/check_*) want=1 ;; esac
  start=$(date +%s.%N)
  out="$("$PY" "$f" 2>&1)"; rc=$?
  dur=$(python3 -c "print(round($(date +%s.%N)-$start,2))" 2>/dev/null || echo "?")
  res="$(printf '%s\n' "$out" | grep -E '^RESULT' | tail -1)"
  if [ $rc -eq $want ]; then pass=$((pass+1)); st=OK; else fail=$((fail+1)); st=FAIL; fi
  printf '[%s] rc=%d %6ss  %s  %s\n' "$st" "$rc" "$dur" "$f" "${res:-<no RESULT line>}" | tee -a "$LOG"
  printf '%s\n' "$out" | sed 's/^/      | /' >> "$LOG"
done
echo | tee -a "$LOG"
echo "SUMMARY: $pass/$total scripts reproduced as claimed ($fail failed)" | tee -a "$LOG"
[ $fail -eq 0 ]
