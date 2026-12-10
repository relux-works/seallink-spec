"""Run every slice-E artefact sequentially from the repo root and write poc_run.log next to this file.

    <venv-python> -P -s -B audit-artifacts/draft24-cold-pre-rc1/work/E-grants-journal-contracts/run_all.py

Finding PoCs and clean checks print `RESULT: CONFIRMED|NOT-CONFIRMED`; the R23-3 red-team PoCs (redteam_r23_3/, copied from
origin/audit/draft23-cold-redteam with REPO_ROOT = cwd; poc_25_rawfix adds the D24-FIX-01 raw input, poc_33_realkey uses the
real executor key) run under softrun.py: every red-team `assert` encodes the draft.23 (vulnerable) behaviour, so a listed
SOFT-ASSERT FAILURE means draft.24 changed that behaviour; the printed lines carry the actual draft.24 outcomes.
"""
from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
EXPECT = {  # script -> expected exit (0 = CONFIRMED)
    "poc_spec06_quota_binding_stale.py": 0,
    "poc_session_quota_multicap_bypass.py": 0,
    "poc_halt_zero_debit_flood.py": 0,
    "poc_zero_ceiling_halt_refused.py": 0,
    "poc_migration_watermark_key_arity.py": 0,
    "poc_continuity_witness_ahead_code.py": 0,
    "poc_f27_named_recipient_gate_unpinned.py": 0,
    "poc_f24_contract_hardening_unpinned.py": 0,
    "check_d24fix01_raw_payload.py": 0,
}
PRIOR = ["poc_preauth_vectors_nondiscriminating.py", "poc_session_close_clock_unvectored.py", "poc_r22_quota_rules_coverage.py"]
REDTEAM = ["poc_06_r85_quota_and_contract_pool_bypass.py", "poc_07_clause_quota_overwrite_and_wire_gates.py",
           "poc_24_contract_self_party_arbiter_and_termination.py", "poc_26_gatekeeper_gossip_traversal_and_dups.py", "poc_25_rawfix.py", "poc_27_preauth_journal_cas_exhaustion.py",
           "poc_28_batch_seal_resurrection_and_single_use.py", "poc_29_fenced_journal_recovery_deadlock.py",
           "poc_30_statement_head_device_rollback.py", "poc_31_bearer_session_terminate_and_quotas.py",
           "poc_32_service_migration_equivocation_and_filters.py", "poc_33_realkey.py",
           "poc_34_root_cancel_deadlock_and_window_only.py", "poc_35_cross_ward_authority_frame_spec_gap.py",
           "poc_38_role_changed_tightening_and_mempool_transfer.py", "poc_42_surface5_profile_constraints_mediums.py"]


def main() -> None:
    out = []
    bad = 0
    for s in EXPECT:
        p = subprocess.run([PY, "-P", "-s", "-B", os.path.join(HERE, s)], capture_output=True, text=True, timeout=3600)
        res = [ln for ln in p.stdout.splitlines() if ln.startswith("RESULT:")]
        ok = p.returncode == EXPECT[s]
        bad += 0 if ok else 1
        out.append(f"== {s} exit={p.returncode} expected={EXPECT[s]} {'OK' if ok else 'UNEXPECTED'}")
        out.append("   " + (res[-1] if res else (p.stderr.strip().splitlines() or ["<no output>"])[-1]))
    for s in PRIOR:  # draft.23 slice-E PoCs (copied to prior_d23_E/) whose residual still applies; CONFIRMED = residual persists
        p = subprocess.run([PY, "-P", "-s", "-B", os.path.join(HERE, "prior_d23_E", s)], capture_output=True, text=True, timeout=3600)
        res = [ln for ln in p.stdout.splitlines() if ln.startswith("RESULT:")]
        out.append(f"== prior-d23 {s} exit={p.returncode}")
        out.append("   " + (res[-1] if res else "<no RESULT line>"))
    for s in REDTEAM:
        p = subprocess.run([PY, "-P", "-s", "-B", os.path.join(HERE, "redteam_r23_3", "softrun.py"),
                            os.path.join(HERE, "redteam_r23_3", s)], capture_output=True, text=True, timeout=3600)
        out.append(f"== redteam {s} exit={p.returncode}")
        out.extend("   " + ln[:400] for ln in p.stdout.splitlines() if ln.strip())
    out.append(f"SUMMARY: {len(EXPECT)} slice-E scripts, {len(EXPECT) - bad} matched their expected exit, {bad} unexpected")
    txt = "\n".join(out) + "\n"
    with open(os.path.join(HERE, "poc_run.log"), "w", encoding="utf-8") as fh:
        fh.write(txt)
    print(txt)
    sys.exit(0 if bad == 0 else 1)


if __name__ == "__main__":
    main()
