#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${DIR}/../.." && pwd)"
cd "${ROOT}"

echo "================================================================================"
echo "SealLink v1.0.0-draft.21 Targeted Security Re-Audit — PoC Suite"
echo "Commit: $(git rev-parse HEAD)"
echo "Python: $(python3 --version)"
echo "================================================================================"

POCS=(
  "poc_b01_backdated_0x0b_omitted_inc_log_kill.py"
  "poc_b02_mode4_origin_unverified_false_conviction.py"
  "poc_b03_unconsented_0x13_fee_input_observer_brick.py"
  "poc_b04_rc1_gate_untrusted_signers_and_single_key.py"
  "poc_h01_preauth_journal_cas_mutation.py"
  "poc_h02_empty_tail_cnamescript_brick.py"
  "poc_m01_mode4_seq1_and_eol_deadzone.py"
)

for poc in "${POCS[@]}"; do
  echo ""
  echo ">>> Running ${poc} ..."
  python3 "${DIR}/${poc}"
done

echo ""
echo "================================================================================"
echo "ALL ${#POCS[@]} PoCs REPRODUCED CLEANLY (exit 0)."
echo "================================================================================"
