#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PYTHON="${PYTHON:-/usr/bin/python3}"
export PYTHONDONTWRITEBYTECODE=1

cd "${REPO_ROOT}"

echo "========================================================================"
echo "SealLink v1.0.0-draft.24 Cold-Start Red-Team Audit — Full PoC Suite"
echo "========================================================================"
echo "Repository: ${REPO_ROOT}"
echo "Target tag: $(git rev-parse v1.0.0-draft.24 2>/dev/null || echo 'd54911cd6e383e234950fcc8861bf9f5e1da5620')"
echo "Base commit: $(git rev-parse 'v1.0.0-draft.24^{commit}' 2>/dev/null || echo '58ab5b5af4d1a8c1994647e9202e23e1111e4b3e')"
echo "HEAD:       $(git rev-parse HEAD)"
echo "Python:     $("${PYTHON}" --version)"
"${PYTHON}" -c '
import importlib.metadata, sys
sys.path.insert(0, "tools")
import seallink_verifier as sv
assert sv.jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"
ver = importlib.metadata.version("jsonschema")
print(f"Schema engine: jsonschema {ver} (strict Draft 2020-12 ENABLED)")
'
echo "------------------------------------------------------------------------"

POCS=(
  "poc_c1_01_pre_tea_shadow_log.py"
  "poc_c1_02_preauth_journal_exhaustion.py"
  "poc_c1_03_tier2_spv_at_height.py"
  "poc_c1_04_b2_truncated_hijack.py"
  "poc_c1_05_r85_quota_amplification.py"
  "poc_c1_06_nonterminal_tea_reorg_deadlock.py"
  "poc_c1_07_transport_endpoint_xss_ssrf.py"
  "poc_c1_08_service_id_namestr_fido2_replay.py"
  "poc_c1_09_tier1_history_and_baseline.py"
  "poc_c1_10_rpc_adapter_continuation_keys.py"
  "poc_c1_11_ward_arbiter_moderator_bypass.py"
  "poc_c1_12_rc1_promotion_gate_bypass.py"
  "poc_c1_13_fraud_log_root_height_and_journal.py"
  "poc_c1_14_agent_session_mail_export_seams.py"
  "poc_c1_15_origin_and_misc_medium_seams.py"
  "poc_c2_01_mode4_genesis_framing_and_fido2_default.py"
  "poc_c2_02_spec_cleanroom_divergences.py"
)

PASSED=0
TOTAL=${#POCS[@]}

for poc in "${POCS[@]}"; do
  echo ""
  echo ">>> [${PASSED}/${TOTAL} -> $((PASSED + 1))/${TOTAL}] Running ${poc}"
  "${PYTHON}" "${SCRIPT_DIR}/${poc}"
  PASSED=$((PASSED + 1))
done

echo ""
echo "========================================================================"
echo "ALL ${PASSED}/${TOTAL} STANDALONE PoCs PASSED (strict Draft 2020-12, unmodified draft.24)"
echo "========================================================================"
