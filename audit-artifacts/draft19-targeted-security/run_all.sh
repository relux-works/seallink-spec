#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="${DIR}/logs"
mkdir -p "${LOG_DIR}"
export PYTHONDONTWRITEBYTECODE=1

echo "=== SealLink v1.0.0-draft.19 Targeted Security Re-Audit PoC Suite ==="
echo "Base commit: $(git -C "${DIR}/../.." rev-parse HEAD)"
echo "Tree hash:   $(git -C "${DIR}/../.." rev-parse HEAD^{tree})"
echo ""

POCS=(
  "poc_b01_log_fraud_zero_key_killswitch.py"
  "poc_b02_untrusted_log_ctx_epoch_anchor.py"
  "poc_h01_trusted_epoch_anchor_seq_reset.py"
  "poc_m01_guardian_halted_resurrection_on_0x0f_renumber.py"
  "poc_m02_release_rc_gate_regex_bypass.py"
  "poc_l01_low_discrepancies.py"
)

for poc in "${POCS[@]}"; do
  base="${poc%.py}"
  echo "--- Running ${poc} ---"
  python3 "${DIR}/${poc}" 2>&1 | tee "${LOG_DIR}/${base}.log"
  echo ""
done

echo "=== ALL ${#POCS[@]}/${#POCS[@]} CONFIRMED FINDING POCS REPRODUCED (EXIT 0) ==="
