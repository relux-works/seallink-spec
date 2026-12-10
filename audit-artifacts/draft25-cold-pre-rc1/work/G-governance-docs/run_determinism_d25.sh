#!/bin/sh
# Re-run every slice-G draft.25 script twice under random hash seeds (-I) and diff the outputs. Usage: run_determinism_d25.sh [<checkout>]
P=/tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python
D=$(cd "$(dirname "$0")" && pwd); C=${1:-/home/agent/seallink-spec-d25-cold-1fd89b-g}; T=$(mktemp -d)
for s in check_status_headers_d25 poc_render_codespans_d25 poc_goldens41_d25 check_closed_schemas_d25 check_links_d25 repo_counts_d25 poc_promotion_text_d25 poc_minor_text_d25 check_adr_index_d25 poc_adr_decision_d25 poc_pretea_ptdr_carriers_d25; do
  for r in 1 2; do
    case $s in poc_adr_decision_d25|poc_pretea_ptdr_carriers_d25) "$P" -P -s -B "$D/$s.py" "$C" > "$T/$s.$r" 2>&1;; *) "$P" -I -B "$D/$s.py" "$C" > "$T/$s.$r" 2>&1;; esac
  done
  if cmp -s "$T/$s.1" "$T/$s.2"; then echo "$s: identical ($(tail -1 "$T/$s.1" | cut -c1-60))"; else echo "$s: DIFFERS"; diff "$T/$s.1" "$T/$s.2" | head -5; fi
done
rm -rf "$T"
