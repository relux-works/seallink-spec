#!/usr/bin/env bash
# Re-run every slice-P1 PoC/check sequentially (one Python process at a time). Usage: run_all.sh [checkout] [python]
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
CO="${1:-/home/agent/seallink-spec-d25-cold-1fd89b-p1}"
PY="${2:-/tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python}"
export PYTHONDONTWRITEBYTECODE=1
for s in poc_nonce_seed_key_semantics poc_untyped_clause_step6_bypass poc_auth_scoped_nonce_unpinned \
         poc_session_nonce_order_row_text_inert poc_clause_lf_exception_flag_vs_shape poc_nonce_entry_scope_semantics_unstated \
         check_journalseed_schema; do
  start=$(date +%s)
  (cd /tmp && timeout 1800 "$PY" -P -s "$HERE/$s.py" "$CO" > "$HERE/$s.log" 2>&1); rc=$?
  echo "$s exit=$rc ($(( $(date +%s) - start ))s): $(tail -1 "$HERE/$s.log" | cut -c1-160)"
done
for s in check_wire_precedence reeval_H6_draft25_order; do
  start=$(date +%s)
  (cd /tmp && P1_CHECKOUT="$CO" timeout 1800 "$PY" -P -s "$HERE/d24_carryover/$s.py" "$CO" > "$HERE/d24_carryover/$s.log" 2>&1); rc=$?
  echo "d24_carryover/$s exit=$rc ($(( $(date +%s) - start ))s): $(tail -1 "$HERE/d24_carryover/$s.log" | cut -c1-160)"
done
