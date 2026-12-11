#!/usr/bin/env bash
# Runs every slice-C PoC; each prints RESULT: CONFIRMED / RESULT: REFUTED.
# Usage: PY=/path/to/python3.12 SEALLINK_ROOT=/path/to/checkout@v1.0.0-draft.27 ./run_all_pocs.sh
set -u
PY="${PY:-/home/agent/seallink-spec-d27-cold-ced2a8-env/v312/bin/python}"
D="$(cd "$(dirname "$0")" && pwd)"
for f in poc_c_sbug013_spend_after_cutoff.py poc_c_sbug028_notary_vs_proof_path_order.py \
         poc_c_sbug010_row_nondiscriminating.py poc_c_sbug010_capped_missing_tx13.py \
         poc_c_rows_vs_draft26_logic.py poc_c_sbug021_offspine_sameseq_equivocation.py \
         poc_c_fix01_settlement_reconciliation_unpinned.py poc_c_sbug021_root_nonorphan_move.py \
         poc_c_sbug028_open_entry_schema.py poc_c_fix01_opreturn_empty_outputs.py \
         poc_c_sbug004_model_diff.py poc_c_sbug028_rows_discriminate.py; do
  echo "=== $f"
  (cd /tmp && "$PY" -I "$D/$f") 2>&1 | tail -n 12
done
