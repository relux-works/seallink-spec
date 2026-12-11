#!/usr/bin/env bash
# Re-run every slice-B PoC / check against the draft.27 worktree and print one RESULT line per script.
# Usage: SEALLINK_WT=/path/to/worktree-at-v1.0.0-draft.27 ./run_all.sh [python]
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="${1:-/home/agent/seallink-spec-d27-cold-ced2a8-env/v312/bin/python}"
export SEALLINK_WT="${SEALLINK_WT:-/home/agent/seallink-spec-d27-cold-ced2a8-b}"
cd "$(mktemp -d)" || exit 1
for s in \
  poc_B01_registry_narrowing_rule_contradiction.py \
  poc_B02_custom_action_type_confusion.py \
  poc_B03_argtypes_precedence.py \
  poc_B04_ref_failopen_default.py \
  poc_B05_unpinned_failclosed_branch.py \
  poc_B06_schema_closure_claim.py \
  poc_B07_runner_field_semantics.py \
  blind_prose_algebra.py \
  probe_algebra_edges.py \
  check_profiles_vs_registry.py \
  poc_schema_d27_fields.py \
  "derive_all_narrowing_calls.py S3 MATRIX S1 S2"; do
  set -- $s
  printf '%-58s ' "$s"
  "$PY" -I -B "$HERE/$1" "${@:2}" 2>&1 | grep -E '^RESULT:' | tail -1
done
