#!/usr/bin/env bash
# Slice H (wire / crypto / registry, clean-room) -- draft.23 re-run of every check and PoC.
# Run from the repository root:  bash audit-artifacts/draft23-cold-pre-rc1/work/H-wire-crypto-registry/run_all_H.sh
# One Python process at a time; security-conformance.json is parsed once per script.
set -u
PY=${PY:-/tmp/claude-1001/s/276296953222/scratchpad/venv312/bin/python}
H=audit-artifacts/draft23-cold-pre-rc1/work/H-wire-crypto-registry
mkdir -p "$H/logs"
export GOCACHE=${GOCACHE:-/tmp/claude-1001/s/276296953222/scratchpad/gocache} GOPATH=${GOPATH:-/tmp/claude-1001/s/276296953222/scratchpad/gopath} GOTOOLCHAIN=local GOFLAGS=-mod=mod
run() { echo "=== $1"; "$PY" -P -s "$H/$1.py" > "$H/logs/$1.log" 2>&1; echo "exit=$? :: $(tail -1 "$H/logs/$1.log" | cut -c1-200)"; }
# verified-clean evidence
run hcrypto_selftest
run run_wire_vectors
run run_wire_primitives_extra
run run_raw_wire_cases
run sig_inventory
run verify_isolated_negatives
run fido2_must_matrix
run check_registries
run check_refusal_codes
run check_wire_order
run check_object_types
run check_wire_text_invariants
run check_versions_ids_refs
run check_cap_citations
run check_regex_engines
run check_public_host_vectors
run check_attestation_framing
run extract_sc_fido2
# finding PoCs (exit 0 = CONFIRMED)
run poc_fido2_remaining_undiscriminated
run poc_locator_ssrf_coverage
run poc_device_sig_entry_pk_typing
run poc_runners_wire_section_drift
run poc_wire_prose_registry_drift
run poc_step2_trailing_depth_ambiguity
run poc_d23_wire_traceability
# regression of the prior FIDO2 session-open bound finding (exit 1 = NOT-CONFIRMED = fixed)
run poc_fido2_session_open_bound
