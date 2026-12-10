#!/usr/bin/env bash
# Re-run every slice-F PoC / check sequentially (one Python process at a time). Run from anywhere.
# Total runtime ~20-30 min on a loaded host (poc_d24_fixes_unpinned.py and r23_pocs/ dominate).
cd "$(dirname "$0")/../../../.." || exit 2
P=/tmp/claude-1001/s/511564478008/scratchpad/venv312/bin/python
W=audit-artifacts/draft24-cold-pre-rc1/work/F-identity-origin-names
[ -f "$W/cases_F.json.gz" ] || $P -P -s "$W/extract_cases.py" > "$W/extract_cases.log" 2>&1
for s in poc_feh_cutoff_equality poc_b2inv_idx0_unresolved_prev poc_history_cap_bricks_0x0c poc_unknown_pretrigger_spk_textgap \
         poc_guardian_policy_overlap_textgap poc_tier2_at_height_abi_gap poc_hseg_earliest_claim poc_low_text_hygiene \
         poc_cursor_block_hash_gap check_clean_F check_f03_d23_regression poc_d24_fixes_unpinned; do
  $P -P -s "$W/$s.py" > "$W/$s.log" 2>&1
  echo "$s exit=$? :: $(grep -h '^RESULT' "$W/$s.log" | tail -1 | cut -c1-140)"
done
