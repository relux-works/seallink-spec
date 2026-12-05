#!/usr/bin/env bash
# Slice B runner: execute every PoC / check from the repo root with the venv python, sequentially
# (machine is shared: at most one heavy process), saving stdout+exit code to logs/.
set -u
REPO="$(cd "$(dirname "$0")/../../../.." && pwd)"
export PYTHONDONTWRITEBYTECODE=1
PY="${PY:-/tmp/claude-1001/s/447856876254/scratchpad/venv312/bin/python}"
W="audit-artifacts/draft21-cold-pre-rc1/work/B-wire-maxima"
cd "$REPO" || exit 2
mkdir -p "$W/logs"
for s in poc_logfraud_64x32of32.py poc_ticket_maxima.py poc_tier2_auxpow_ceilings.py poc_type_sweep.py \
         poc_fido2_session_open_24.py poc_cap_citations.py check_expected_index_equiv.py \
         check_guardian_approvals_headroom.py check_schema_ub.py; do
  "$PY" "$W/$s" > "$W/logs/${s%.py}.log" 2>&1
  rc=$?
  echo "$s exit=$rc :: $(grep -E '^RESULT:' "$W/logs/${s%.py}.log" | tail -1)"
done
