#!/usr/bin/env bash
# Re-run every slice-H PoC and verified-clean check from the repo root, one Python process at a time.
set -u
REPO=/home/agent/seallink-spec-d24-cold-7a6ae2d2
PY=/tmp/claude-1001/s/511564478008/scratchpad/venv312/bin/python
H=$REPO/audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth
cd "$REPO"
mkdir -p "$H/logs"
for s in poc_nostr_names_other_curve_unstated poc_spec03_auth_precedence poc_fido2_bare_host_namestr_fallback poc_fido2_nonauth_implicit_hosts \
         poc_ipfs_cidv1_regex_only poc_fido2_rp_text_editorial poc_spec07_unicode_lowercase poc_transport_endpoint_unstated_rules poc_localhost_positive_coverage \
         check_wire_precedence check_m18_m19_isolation check_cbor_rules check_ssrf_hosts check_sshsig_keygen check_xonly_validation check_constraints_uint53 regress_f08 regress_f09 regress_f10_f39 regress_r23_6; do
  start=$(date +%s)
  timeout 900 "$PY" -P -s "$H/$s.py" > "$H/logs/$s.log" 2>&1
  rc=$?
  echo "$s exit=$rc ($(( $(date +%s) - start ))s): $(tail -1 "$H/logs/$s.log")"
done
