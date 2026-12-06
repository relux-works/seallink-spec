#!/usr/bin/env bash
# Slice F (draft.23): run every PoC, check and scan sequentially from the repo root; writes run_all_F.log next to this file.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../../.." && pwd)"
PY="${PY:-/tmp/claude-1001/s/276296953222/scratchpad/venv312/bin/python}"
cd "$ROOT"
{
for s in poc_alien_link_origin_b1_code poc_policy_apply_kind_host_order poc_f09_evicted_halt_contested_burned \
         poc_contract_assents_coverage_order poc_preauth_zero_write_vacuous poc_spec04_negative_coverage \
         poc_d23fix07f_discrimination poc_d23fix02_vectors check_regressions_F; do
  echo "===== $s"; "$PY" -P -s "$HERE/$s.py" | tail -1; echo "exit=${PIPESTATUS[0]}"
done
for s in scan_chain_obs scan_0x13_consent scan_step3_activation scan_guardian_assent_freshness scan_contract_seal_codes scan_seal_mtp_vs_assent; do
  echo "===== $s (full output in $s.log)"; "$PY" -P -s "$HERE/$s.py" > "$HERE/$s.log" 2>&1; echo "exit=$?"; head -3 "$HERE/$s.log"
done
} 2>&1 | tee "$HERE/run_all_F.log"
