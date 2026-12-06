#!/usr/bin/env bash
# Slice H (wire / crypto / registry, CLEAN-ROOM): re-run every check and PoC sequentially from the repo root.
# Usage: bash audit-artifacts/draft22-cold-pre-rc1/work/H-wire-crypto-registry/run_all_H.sh   (~4-6 min, 1 process)
set -u
cd "$(dirname "$0")/../../../.."
PY=${PY:-/tmp/claude-1001/s/461165892664/scratchpad/venv312/bin/python}
W=audit-artifacts/draft22-cold-pre-rc1/work/H-wire-crypto-registry
mkdir -p "$W/logs"
for s in check_versions_ids_refs check_object_types check_refusal_codes check_registries check_wire_text_invariants \
         check_regex_engines run_wire_vectors run_wire_primitives_extra check_attestation_golden check_member_entry_cap \
         check_cap_citations \
         poc_sig_math_unexercised poc_fido2_undiscriminated_musts poc_rfc9162_init_inverted \
         poc_attestation_digests_undefined poc_fido2_session_open_bound poc_iv_schema_drift \
         poc_wire_prose_registry_drift poc_runners_5x_drift poc_step2_trailing_depth_ambiguity; do
  "$PY" "$W/$s.py" > "$W/logs/$s.log" 2>&1
  rc=$?
  printf '%-40s exit=%s  %s\n' "$s" "$rc" "$(grep -E '^RESULT:|vector-expectation mismatches|derived rows match' "$W/logs/$s.log" | tail -1 | cut -c1-150)"
done
