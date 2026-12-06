#!/usr/bin/env bash
# Slice D (draft.22, clean-room): re-run every script/PoC from the repo root. Usage: bash <this dir>/run_all.sh [python]
set -u
export PYTHONDONTWRITEBYTECODE=1
PY="${1:-/tmp/claude-1001/s/461165892664/scratchpad/venv312/bin/python}"
D="audit-artifacts/draft22-cold-pre-rc1/work/D-chainview-physics"
cd "$(dirname "$0")/../../../.." || exit 2
for s in survey_chainviews.py; do echo "### $s"; "$PY" "$D/$s" > "$D/survey_chainviews.log" 2>&1; echo "exit=$? (log: survey_chainviews.log)"; done
echo "### physical_checker.py"; "$PY" "$D/physical_checker.py" --json "$D/physical_checker_results.json" > "$D/physical_checker.log" 2>&1; echo "exit=$? (log: physical_checker.log)"; gzip -nf "$D/physical_checker_results.json"
echo "### timeline_checker.py"; "$PY" "$D/timeline_checker.py" > "$D/timeline_checker.log" 2>&1; echo "exit=$? (log: timeline_checker.log)"
for s in checker_selftest.py check_positive_scope_clean.py poc_m12_lineage_vs_txs.py \
         poc_coherence_claim_false.py poc_malformed_flag_positive_misuse.py poc_opreturns_vs_outputs_authority.py \
         poc_cnamescript_nop_only_run.py poc_fix03_vector_isolation.py poc_fix06_minimal_push_runner_coverage.py \
         poc_step_timeline_rewrite.py; do
  echo "### $s"; "$PY" "$D/$s" 2>&1 | grep -E "^RESULT:"; echo "exit=${PIPESTATUS[0]}"
done
