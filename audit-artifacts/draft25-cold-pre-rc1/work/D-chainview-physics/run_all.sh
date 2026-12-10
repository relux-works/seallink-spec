#!/usr/bin/env bash
# Slice D (draft.25 cold pre-rc1, session 1fd89b): re-run every check, probe and PoC sequentially (<= 1 Python process).
# Usage: bash run_all.sh [CHECKOUT] [PYTHON]   (any cwd; logs are written next to the scripts)
set -u
CK=${1:-/home/agent/seallink-spec-d25-cold-1fd89b-d}
PY=${2:-/tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python}
D=$(cd "$(dirname "$0")" && pwd)
run() { local s=$1; shift; echo "### $s"; "$PY" -P -s "$D/$s" "$CK" "$@" > "$D/${s%.py}.log" 2>&1; local rc=$?; tail -1 "$D/${s%.py}.log" | cut -c1-240; echo "exit=$rc"; }
{
for s in prims_golden_check.py checker_selftest.py check_chainview_physics.py size_and_counts_check.py; do run $s; done
run inventory_log_root_height.py --probe
for s in isolation_probes.py probe_d03_boundary_pair.py probe_d04_lrh_scoping_mutant.py probe_either_of_2_mutants.py; do run $s; done
for s in poc_lrh_positive_fixtures_contradict_root_seq1.py poc_d25m_f_pred_cold_tea_lrh_nonisolating.py poc_iss_anchor_w_vector_nondiscriminating.py \
         poc_exempt_flags_without_listed_invariant.py poc_positive_unbound_witness_d25.py poc_shard_size_ceiling_ungated.py; do run $s; done
for f in "$D"/d24_reruns/poc_d0*.py; do b=$(basename "$f"); echo "### d24_reruns/$b"; "$PY" -P -s "$f" "$CK" > "${f%.py}.log" 2>&1; rc=$?; tail -1 "${f%.py}.log" | cut -c1-240; echo "exit=$rc"; done
} 2>&1 | tee "$D/run_all.log"
