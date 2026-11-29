#!/usr/bin/env bash
# Re-run every deep-end2end PoC against a seallink-spec checkout and refresh logs/.
# Requirements: Python >= 3.9 with jsonschema >= 4.23 (same as CI: `python3 -m pip install "jsonschema>=4.23"`).
# usage: audit-artifacts/deep-end2end/run_all.sh [repo-root] [python]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "${1:-$HERE/../..}" && pwd)"
PY="${2:-python3}"
export PYTHONDONTWRITEBYTECODE=1
cd "$HERE"
mkdir -p logs
for poc in poc_named_recipient_origin_gate_bypass.py \
           poc_assent_origin_unfenced_journal_writes.py \
           poc_tier2_expired_and_fake_registration.py \
           poc_quota_agent_session_unit_bypass.py \
           poc_bearer_session_decision_clock.py \
           poc_step8_unlisted_invariant.py \
           poc_rpid_ip_literal.py; do
  echo "=== $poc"
  "$PY" -I "$poc" "$REPO" 2>&1 | tee "logs/${poc%.py}.log" | grep -E "RESULT|UNCAUGHT|control" || true
done
"$PY" symmetry_matrix.py "$REPO" --md > logs/symmetry_matrix.md
echo "=== optional (slow, ~10 min on 8 cores): $PY logic_mutation_sample.py $REPO 4 8"
echo "=== optional (needs a local read-only Namecoin Core mainnet node at ~/.local/bin/namecoin-cli): $PY -I consensus_mainnet_auxpow_retarget_differential.py $REPO"
