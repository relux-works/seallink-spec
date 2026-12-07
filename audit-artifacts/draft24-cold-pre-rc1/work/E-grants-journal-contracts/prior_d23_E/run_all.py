"""Slice E (grants / sessions / journal, draft.23, clean-room) — runs every PoC sequentially (one 95 MB parse at a time).

Usage (from the repository root):
    <venv-python> -P -s audit-artifacts/draft23-cold-pre-rc1/work/E-grants-sessions-journal/run_all.py
Writes poc_run.log next to this file. Exit codes per PoC: 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
The runner itself exits 0 iff every PoC matches its expected status (listed below), else 1.
"""
import os, subprocess, sys

D = os.path.dirname(os.path.abspath(__file__))
REL = os.path.relpath(D, os.getcwd())
EXPECT = [
    # findings (expected CONFIRMED = 0)
    ('poc_agent_tool_raw_input_absent_admit.py', 0),
    ('poc_cas_null_chain_scope_append.py', 0),
    ('poc_policy_apply_kind_vs_host_precedence.py', 0),
    ('poc_preauth_vectors_nondiscriminating.py', 0),
    ('poc_replay_wire_failure_code_conflict.py', 0),
    ('poc_session_close_clock_unvectored.py', 0),
    ('poc_r22_quota_rules_coverage.py', 0),
    ('poc_r22_undiscriminated_rules.py', 0),
    ('poc_migration_denylist_normalization.py', 0),
    ('poc_bearer_token_uniqueness_scope.py', 0),
    ('poc_runners91_netgen_scope_wording.py', 0),
    ('poc_hash_eq_range_claim.py', 0),
    ('poc_recovery_seed_fields_dangling.py', 0),
    # draft.22 regressions now fixed (expected NOT-CONFIRMED = 1)
    ('poc_r22_journalseed_chain_scope_default.py', 1),
    ('poc_r22_recovery_boundary_clearing.py', 1),
    ('poc_r22_bearer_chain_mismatch_collapse.py', 1),
    ('poc_r22_statement_order.py', 1),
    ('poc_r22_open_token_adoption.py', 1),
    ('poc_fido2_session_open_capacity.py', 1),
    # draft.21 regressions re-run on draft.23 (expected NOT-CONFIRMED = 1)
    ('poc_r21_extend_token_rotation.py', 1),
    ('poc_r21_root_cancel_local_context.py', 1),
    ('poc_r21_auth_nonce_replay_order.py', 1),
    ('poc_r21_witness_ahead_code.py', 1),
    ('poc_r21_statement_trust_root_pin_code.py', 1),
    ('poc_r21_extend_opener_seal_order.py', 1),
    ('poc_r21_migration_watermark.py', 1),
    ('poc_r21_journalseed_contract.py', 1),
    ('poc_stopcoin_notary_control.py', 1),
    # verified-clean checks (expected CONFIRMED = 0)
    ('verify_clean_checks.py', 0),
]


def main():
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONHASHSEED='1')
    log = open(os.path.join(D, 'poc_run.log'), 'w', encoding='utf-8')
    ok_all = True
    for f, want in EXPECT:
        p = subprocess.run([sys.executable, '-P', '-s', os.path.join(REL, f)], capture_output=True, text=True, env=env)
        out = (p.stdout + p.stderr).rstrip('\n')
        last = out.split('\n')[-1] if out else ''
        good = p.returncode == want
        ok_all &= good
        log.write(f'=== {f}\n{out}\nexit={p.returncode} (expected {want}) {"OK" if good else "UNEXPECTED"}\n')
        print(f'{f:50s} exit={p.returncode} expected={want} {"OK" if good else "UNEXPECTED"} | {last[:150]}')
    log.close()
    print('ALL AS EXPECTED' if ok_all else 'SOME UNEXPECTED')
    sys.exit(0 if ok_all else 1)


main()
