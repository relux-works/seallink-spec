#!/usr/bin/env bash
# Slice W: re-run every script and PoC sequentially (one Python process at a time) from the repo root.
# Usage: bash audit-artifacts/draft24-cold-pre-rc1/work/W-direct-suites-cleanroom/run_all_W.sh [logdir-suffix]
set -u
PY=/tmp/claude-1001/s/511564478008/scratchpad/venv312/bin/python
W=audit-artifacts/draft24-cold-pre-rc1/work/W-direct-suites-cleanroom
L=$W/logs${1:-}
mkdir -p "$L"
for s in wcl_selftest derive_new_direct_rows census_closed_fields survey_path_like_ids survey_closedness \
         survey_closedness_empirical check_row_schema_d24 check_prior_regressions_d24 \
         rc/b_s4_inventory rc/b_validate_vectors rc/b_def_usage rc/b_nested_prose_parity rc/poc_type_drift \
         poc_opreturn_criticality_scope_value poc_fido2_wire_refusal_code_source poc_predicate_invalid_operand_match \
         poc_sigset_module_gating poc_new_closed_field_coverage poc_runner_contract_parity_d24; do
  "$PY" -P -s "$W/$s.py" > "$L/$(basename $s).log" 2>&1
  echo "$(basename $s) exit=$? $(grep -h '^RESULT' "$L/$(basename $s).log" | head -1)"
done
