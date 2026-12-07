#!/usr/bin/env bash
# Slice C (draft.24) — run every check / PoC sequentially from the repo root. Logs go to logs/; summary to logs/run_all.log.
# Usage: bash audit-artifacts/draft24-cold-pre-rc1/work/C-logs-tea-handover/run_all.sh
set -uo pipefail
PY=/tmp/claude-1001/s/511564478008/scratchpad/venv312/bin/python
W=audit-artifacts/draft24-cold-pre-rc1/work/C-logs-tea-handover
D23=/tmp/claude-1001/s/511564478008/scratchpad/c-slice/d23tree
mkdir -p $W/logs
: > $W/logs/run_all.log
[ -d "$D23/tools" ] || bash $W/materialize_d23_tree.sh "$D23" >> $W/logs/run_all.log
$PY -P -s $W/extract_log_cases.py > $W/logs/extract_log_cases.log 2>&1
run() { local name=$1; shift; "$@" > $W/logs/$name.log 2>&1; local rc=$?; echo "$(printf '%-44s' $name) exit=$rc  $(grep -h '^RESULT:' $W/logs/$name.log | tail -1)" | tee -a $W/logs/run_all.log; }
run poc_pre_tea_shadow_epoch          $PY -P -s $W/poc_pre_tea_shadow_epoch.py
run poc_disputed_rows_d24             $PY -P -s $W/poc_disputed_rows_d24.py
run inventory_log_root_height         $PY -P -s $W/inventory_log_root_height.py
run poc_d24_fix_mutants_survive       $PY -P -s $W/poc_d24_fix_mutants_survive.py
run nonvacuity_d24_on_d23_ref         $PY -P -s $W/nonvacuity_d24_on_d23_ref.py $D23
run rerun_redteam_pocs                $PY -P -s $W/rerun_redteam_pocs.py $D23
run poc_mode4_bindings_unvectored     $PY -P -s $W/poc_mode4_bindings_unvectored.py
run poc_mode4_structured_eol_precedence $PY -P -s $W/poc_mode4_structured_eol_precedence.py
run poc_runners_logheadseed_ancestor_ids $PY -P -s $W/poc_runners_logheadseed_ancestor_ids.py
run poc_pre_tea_assert_crash          $PY -P -s $W/poc_pre_tea_assert_crash.py
run poc_tea_plus2_vector_nonisolating $PY -P -s $W/poc_tea_plus2_vector_nonisolating.py
run poc_superfluous_proof_reorg_path  $PY -P -s $W/poc_superfluous_proof_reorg_path.py
run check_blk3_warm_regression        $PY -P -s $W/check_blk3_warm_regression.py
run check_prior_m14_residues          $PY -P -s $W/check_prior_m14_residues.py
run inventory_pre_tea_paths           $PY -P -s $W/inventory_pre_tea_paths.py
run coverage_d24_log_branches         $PY -P -s $W/coverage_d24_log_branches.py
run coverage_d24_fix06                $PY -P -s $W/coverage_d24_fix06.py
