#!/usr/bin/env bash
# Slice E1: re-run clean-room implementation + all PoCs from the repo root; logs go to ./logs/.
# Usage: bash audit-artifacts/draft21-cold-pre-rc1/work/E1-logs-rfc9162/run_all.sh [python]
set -u
PY=${1:-/tmp/claude-1001/s/447856876254/scratchpad/venv312/bin/python}
D=audit-artifacts/draft21-cold-pre-rc1/work/E1-logs-rfc9162
mkdir -p "$D/logs"
run() { local n=$1; shift; "$PY" -I "$@" > "$D/logs/$n.log" 2>&1; local rc=$?; echo "$n exit=$rc :: $(grep -E '^(RESULT|SUMMARY|agreement)' "$D/logs/$n.log" | tr '\n' ' ')"; }
run cleanroom_logs              "$D/cleanroom_logs.py"
run check_d21_cons_cases        "$D/check_d21_cons_cases.py"
run coherence_checks            "$D/coherence_checks.py"
run poc_reorg_prev_unbound_dos  "$D/poc_reorg_prev_unbound_dos.py"
run poc_reorg_walk_termination  "$D/poc_reorg_walk_termination.py"
run poc_consistency_first_unbound "$D/poc_consistency_first_unbound.py"
run poc_rfc9162_edge_domain     "$D/poc_rfc9162_edge_domain.py"
run poc_5site_consistency_coverage "$D/poc_5site_consistency_coverage.py"
run poc_log_entry_digests_rowid "$D/poc_log_entry_digests_rowid.py"
run corpus_crosscheck           "$D/corpus_crosscheck.py"
run spotcheck_cases             "$D/spotcheck_cases.py"
