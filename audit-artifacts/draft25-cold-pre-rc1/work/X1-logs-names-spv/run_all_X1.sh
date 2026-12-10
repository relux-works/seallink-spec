#!/usr/bin/env bash
# Slice X1 (draft.25): run every PoC / check sequentially (<= 2 Python processes at any time). Usage: bash run_all_X1.sh [checkout]
set -uo pipefail
W="$(cd "$(dirname "$0")" && pwd)"
R="${1:-/home/agent/seallink-spec-d25-cold-1fd89b-x1}"
PY="${PY:-/tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python}"
cd "$W"
run() { local name=$1; shift; "$@" > "$W/$name.log" 2>&1; local rc=$?; echo "$(printf '%-48s' "$name") exit=$rc  $(grep -h '^RESULT' "$W/$name.log" | tail -1 | cut -c1-200)"; }
run poc_overcap_veto_retroactive_0x13_hijack      $PY -P -s poc_overcap_veto_retroactive_0x13_hijack.py "$R"
run poc_log_seal_freeze_dropped_past_cap          $PY -P -s poc_log_seal_freeze_dropped_past_cap.py "$R"
run poc_log_seal_freeze_dropped_real16k           $PY -P -s poc_log_seal_freeze_dropped_real16k.py "$R"
run poc_fork1_shadow_epoch_d25                    $PY -P -s poc_fork1_shadow_epoch_d25.py "$R"
run poc_fork1_shadow_vector_nonisolating          $PY -P -s poc_fork1_shadow_vector_nonisolating.py "$R"
run poc_fork3_vectors_nondiscriminating          $PY -P -s poc_fork3_vectors_nondiscriminating.py "$R"
run check_overcap_brick_sweep                     $PY -P -s check_overcap_brick_sweep.py "$R"
run poc_d25_fixes_unpinned_by_vectors             $PY -P -s poc_d25_fixes_unpinned_by_vectors.py "$R"
X1_REPO="$R" run d24_rerun/lead/lead_rerun_targeted_d25 $PY -P -s d24_rerun/lead/lead_rerun_targeted_d25.py "$R"
