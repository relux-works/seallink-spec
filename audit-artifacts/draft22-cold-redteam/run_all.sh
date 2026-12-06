#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

echo "=============================================================================="
echo "SealLink v1.0.0-draft.22 Cold-Start Red-Team Audit — PoC Reproduction Suite"
echo "=============================================================================="
echo "Repo root:   ${REPO_ROOT}"
echo "Git HEAD:    $(git rev-parse HEAD)"
echo "Base target: $(git rev-parse v1.0.0-draft.22^{commit})"
echo "Python:      $(python3 --version)"
echo "jsonschema:  $(python3 -c 'import importlib.metadata; print(importlib.metadata.version("jsonschema"))')"
echo "ssh-keygen:  $(command -v ssh-keygen || echo 'missing')"
echo "=============================================================================="
echo

POCS=(
  "poc_01_gatekeeper_longest_prefix_hijack.py"
  "poc_02_rc1_gate_wildcard_signer_bypass.py"
  "poc_03_tier2_spv_custody_break_erasure.py"
  "poc_04_custody_broken_0x0b_retroactive_kill.py"
  "poc_05_bearer_token_resurrection_hijack.py"
  "poc_06_migration_secret_filter_bypass.py"
  "poc_07_tea_forged_prev_checkpoint_id.py"
  "poc_08_origin_guardian_and_statement_edges.py"
  "poc_09_class2_spec_divergences.py"
)

for poc in "${POCS[@]}"; do
  echo "--- Running ${poc} ---"
  python3 "${SCRIPT_DIR}/${poc}"
  echo
done

echo "=============================================================================="
echo "ALL ${#POCS[@]} PoC SCRIPTS PASSED (strict Draft 2020-12 JSON Schema validation enabled)."
echo "=============================================================================="
