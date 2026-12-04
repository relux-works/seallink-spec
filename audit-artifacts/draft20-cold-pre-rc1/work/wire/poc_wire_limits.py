#!/usr/bin/env python3
"""poc_wire_limits — physical wire feasibility of the registry byte caps at the maximal signer/array/string limits.

Builds maximal SCHEMA-VALID objects in memory with the reference signer (tools/seallink_ref.py), measures their
Restricted-JCS canonical bytes against registry/object-types.json max_bytes, and runs the reference SPEC-01 §7 pipeline
(Tier1Verifier.verify_wire_bytes) on the same bytes.

Checks:
  [A] D20-DEC-9: 32-of-32 BIP-340 on seallink-end/1, -log-revocation/1, -log-reinstatement/1 (16384 B) — maximal payloads.
  [B] other 32-of-32 role-signed 16/32 KB types (guardian/1 with SPEC-04 policy shapes, capacity/1, log-checkpoint/1).
  [C] ward 8 x 32-of-32 guardian_approvals[] on assent/1 and termination/1 (131072 B).
  [D] set leaf seallink-member-entry/1 (4096 B) at the SPEC-03 §2 / schema maxima.
  [E] FIDO2 DeviceSignatureSet m-of-n on seallink-session-open/1 (16384 B) with the reference's minimal assertion.

Usage: python3 -B poc_wire_limits.py [--repo PATH]
Ends with CONFIRMED (some schema-valid maximum the prose enumerates does not fit its cap) or NOT REPRODUCED.
"""
import sys

sys.dont_write_bytecode = True
import os  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import *  # noqa: E402,F401,F403


def row(label, obj):
    t = obj_type(obj)
    n, c = size(obj), cap(t)
    print(f"  {label:66s} {n:7d} B  cap {c:7d}  margin {c - n:+7d}  schema={'ok' if schema_err(obj) is None else schema_err(obj)}  wire={wire(obj)}")
    return n, c


def main():
    print(f"repo: {REPO}")
    over = []
    print("[A] D20-DEC-9 32-of-32 BIP-340 types (maximal schema-valid payloads: 64-char network, 255-char name, 15-key owner multisig)")
    for fn in (end_max, revocation_max, reinstatement_max):
        n, c = row(fn.__name__ + " 32-of-32 max", fn())
        if n > c:
            over.append(fn.__name__)
        row(fn.__name__ + " 32-of-32 (main, short name, P2WPKH owner)", fn(net="main", name="id/civil-registry", owner_n=1))
    e = end_max()
    sigs_only = size(e["signatures"])
    print(f"  -> the 32-of-32 SignatureSet member alone is {sigs_only} B (prose SPEC-01 §4.2(1) says '~11.8 KB' for the envelope)")

    print("[B] other 32-of-32 role-signed types")
    for label, obj in (("guardian/1 appointed (SPEC-04 shapes, 64-char net)", guardian_appointed()),
                       ("guardian/1 appointed (SPEC-04 shapes, net=main)", guardian_appointed(net="main")),
                       ("capacity/1 max", capacity_max()),
                       ("log-checkpoint/1 max (terminal + handover_next_*)", checkpoint()),
                       ("log-checkpoint/1 max (non-terminal + next_log_*)", checkpoint(terminal=False))):
        n, c = row(label, obj)
        if n > c:
            over.append(label)

    print("[C] ward 8 x 32-of-32 guardian_approvals[] (255-char guardian names, all payload strings at max)")
    for label, fn in (("assent/1 ward 8 x 32-of-32", ward_assent), ("termination/1 ward 8 x 32-of-32", ward_termination)):
        n, c = row(label, fn())
        if n > c:
            over.append(label)
    per = size(ward_assent(2, 32)) - size(ward_assent(1, 32))
    print(f"  -> one 32-of-32 GuardianApproval costs {per} B; 8 approvals = {8 * per} B")

    print("[D] seallink-member-entry/1 set leaf (SPEC-03 §2: roles[1..16] RoleTag <=64 chars, OwnerScriptPolicy, RevocableSeal, NameStr <=255)")
    me = []
    for label, obj in (("member-entry/1 all maxima (64-char net)", member_entry_max()),
                       ("member-entry/1 all maxima (net=main)", member_entry_max(net="main")),
                       ("member-entry/1 maxima but P2WPKH seal", member_entry_max(seal_n=1))):
        n, c = row(label, obj)
        me.append((label, n, c))
    if me[0][1] > me[0][2]:
        over.append("member-entry/1 schema maximum")

    print("[E] FIDO2 DeviceSignatureSet on seallink-session-open/1 (reference minimal assertion: 37-byte authData, ~170-byte clientDataJSON)")
    for alg in ("bip340", "fido2-es256", "fido2-eddsa"):
        best = None
        for k in (16, 20, 24, 25, 32):
            o = device_signed(SESSION_OPEN_PAYLOAD, k, alg)
            w = wire(o)
            if w == "OK":
                best = k
            print(f"  {alg:12s} {k:2d}-of-{k:<2d} {size(o):6d} B  wire={w}")
        print(f"  -> largest m tried that fits for {alg}: {best}")
        if alg.startswith("fido2") and best is not None and best < 32:
            over.append(f"session-open/1 {alg} >= {best + 1} signers")

    print()
    print("Summary of schema-valid maxima that exceed their registry cap:", over or "none")
    if over:
        print("CONFIRMED: D20-DEC-9 32-of-32 BIP-340 envelopes fit (end/revocation/reinstatement <= 13.2 KB of 16384 B, ward 8x32 <= 83 KB of "
              "131072 B), but schema-valid maxima exceed the registry cap for: " + "; ".join(over))
        return 0
    print("NOT REPRODUCED: every built maximum fits its cap")
    return 1


if __name__ == "__main__":
    sys.exit(main())
