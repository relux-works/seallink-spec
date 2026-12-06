#!/usr/bin/env python3
"""PoC B: fail-closed paths that RUNNERS §3.2/§3.3 (and SPEC-03 §6) enumerate explicitly but no vector exercises.

 P1 root-cancel / root-rotate override checks (RUNNERS §3.3 verify_statement; SPEC-03:196):
    "`local_host_id` omitted/mismatched -> DEVICE_UNAUTHORIZED; `pending_override` omitted/mismatched -> MANIFEST_MISMATCH".
    Count statement vectors per (kind, local_host_id present?, pending_override present?, device_proof?) and their codes.
 P2 RUNNERS §3.2 forbid_ward matrix rows naming WARD_AUTONOMOUS_FORBIDDEN, mapped to the runners/steps that
    exercise those entrypoints; count WARD_AUTONOMOUS_FORBIDDEN expectations (top-level and step-level want_refusal).
CONFIRMED iff at least one enumerated fail-closed path has zero vectors.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

ENTRY = {  # §3.2 entrypoint -> (runner, step-kind or None)
    "verify_auth_challenge": [("auth_challenge", None), ("multi_step_journal", "auth_challenge")],
    "verify_auth_upgrade": [("auth_upgrade", None), ("multi_step_journal", "auth_upgrade")],
    "verify_owner_command": [("owner_command", None), ("multi_step_journal", "owner_command")],
    "verify_statement (no guardian_approvals)": [("statement", None), ("multi_step_journal", "statement")],
    "verify_invocation / admit_and_reserve": [("invocation", None), ("multi_step_journal", "invocation")],
    "verify_assent": [("assent", None)],
    "verify_contract_assents": [("contract_assents", None)],
    "verify_termination": [("termination", None)],
    "verify_migration": [("migration", None), ("multi_step_journal", "migration")],
    "verify_federation_disclosure": [("federation", None), ("multi_step_journal", "federation")],
    "verify_session_open": [("session_lifecycle", "session_open"), ("multi_step_journal", "session_open")],
    "verify_set_entry (auth/devices/members owner)": [("set_entry", None)],
    "verify_member_entry_proof (operator)": [("member_entry_proof", None)],
}


def main():
    try:
        L = B.runners_lines()
        l166 = L[B.find_line("| **`verify_statement` (`SPEC-03 §3`)** |", L) - 1]
        assert "`local_host_id` omitted/mismatched -> `DEVICE_UNAUTHORIZED`; `pending_override` omitted/mismatched -> `MANIFEST_MISMATCH`" in l166
        l153 = B.find_line("| `verify_migration` / `verify_federation_disclosure` / `verify_session_open` |", L)
        l151 = B.find_line("| `verify_assent` / `verify_contract_assents` |", L)
        l154 = B.find_line("`verify_member_entry_proof` enforce `forbid_ward = true`", L)
        sec = B.load(B.SEC)["cases"]
        mat = B.load(B.MAT)["cases"]
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    print("RUNNERS.md:%d ...fail-closed `root-rotate`/`root-cancel` override checks (`local_host_id` omitted/mismatched -> "
          "`DEVICE_UNAUTHORIZED`; `pending_override` omitted/mismatched -> `MANIFEST_MISMATCH`)" % B.find_line("| **`verify_statement` (`SPEC-03 §3`)** |", L))
    print("RUNNERS.md:%d verify_migration / verify_federation_disclosure / verify_session_open -> WARD_AUTONOMOUS_FORBIDDEN" % l153)
    print("RUNNERS.md:%d verify_assent / verify_contract_assents -> WARD_AUTONOMOUS_FORBIDDEN" % l151)
    print("RUNNERS.md:%d verify_set_entry (auth/devices/members) and verify_member_entry_proof enforce forbid_ward = true" % l154)
    # P1
    p1 = collections.Counter()
    for c in sec:
        if c["runner"] != "statement":
            continue
        p = c["inputs"]["statement"].get("payload", {})
        k = p.get("statement_kind")
        if k not in ("root-cancel", "root-rotate"):
            continue
        i = c["inputs"]
        lh = "local_host_id" not in i and "omitted" or (i["local_host_id"] == p.get("subject", {}).get("host_id") and "match" or "mismatch")
        po = "pending_override" in i and "present" or "omitted"
        p1[(k, "device_proof" in i, lh, po, c["expected_verdict"], c["expected_refusal"])] += 1
    print("\nP1 root-cancel/root-rotate statement vectors (kind, device_proof?, local_host_id, pending_override, verdict, code): n")
    for k, v in sorted(p1.items(), key=str):
        print("   %s: %d" % (k, v))
    gaps = []
    for kind in ("root-cancel", "root-rotate"):
        nondev = [k for k in p1 if k[0] == kind and not k[1]]
        if not any(k[2] == "omitted" for k in nondev):
            gaps.append("%s: link.grant-signed with local_host_id OMITTED (-> DEVICE_UNAUTHORIZED)" % kind)
        if kind == "root-cancel" and not any(k[3] == "omitted" for k in nondev):
            gaps.append("root-cancel: pending_override OMITTED (-> MANIFEST_MISMATCH)")
        if kind == "root-rotate" and not nondev:
            gaps.append("root-rotate: no link.grant-signed vector at all (no ADMIT, no host mismatch)")
    # P2
    ward = collections.Counter()
    for suite, cases in (("security", sec), ("matrix", mat)):
        for c in cases:
            if c["expected_refusal"] == "WARD_AUTONOMOUS_FORBIDDEN":
                ward[(c["runner"], None)] += 1
            for s in c["inputs"].get("steps") or []:
                if isinstance(s, dict) and s.get("want_refusal") == "WARD_AUTONOMOUS_FORBIDDEN":
                    ward[(c["runner"], s.get("kind"))] += 1
    print("\nP2 WARD_AUTONOMOUS_FORBIDDEN expectations per §3.2 entrypoint:")
    for ep, targets in ENTRY.items():
        n = sum(ward.get(t, 0) for t in targets)
        print("   %-48s %d" % (ep, n))
        if n == 0:
            gaps.append("%s: no WARD_AUTONOMOUS_FORBIDDEN vector" % ep)
    if gaps:
        print("RESULT: CONFIRMED %d RUNNERS-enumerated fail-closed paths have zero vectors: %s" % (len(gaps), gaps))
        return 0
    print("RESULT: NOT-CONFIRMED every enumerated path has a vector")
    return 1


if __name__ == "__main__":
    sys.exit(main())
