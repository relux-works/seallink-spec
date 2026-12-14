"""H-S3-14 — Badge I, tier-2: emancipation disjointness misses a guardian-held key written as bare P2PK or hybrid (06/07) P2PKH.

Statement. SPEC-04 §5.1 State 4 (D26-FORK-1) says the emancipated
`owner_policy` "MUST share **zero** secp256k1 **32-byte x-coordinates** ...
with `intended_owner_policy`, every guardian-controlled policy on every binding
through handover, including rotations after the trigger, and any childhood
recovery policy (`GUARDIAN_TRANSFER_PENDING` on overlap)". The refinement
rule (1) covers only P2WPKH and legacy P2PKH. It tests HASH160 of the 02/03
compressed and 04 uncompressed encodings and calls this "mathematically
proving disjointness". It does not cover hybrid 06/07 encodings, which are
consensus-valid in legacy P2PKH (STRICTENC is relay policy only). No
refinement covers a bare P2PK tail, which SPEC-02 §3.2 classifies as
`unsupported_script`, so the unrefined top-level MUST applies to it. The x-coordinate is in
plain sight there. Start from the published vector `d28-guardian-uncompressed-p2pkh`: the guardian multisig
rotates the childhood binding to P2PKH(HASH160(04||x||y)), where x is the
key of the later emancipated policy, and the vector requires
`GUARDIAN_TRANSFER_PENDING`. If the rotation instead pays to bare
P2PK(02||x) / P2PK(03||x) / P2PK(04||x||y) or to hybrid P2PKH(06/07||x||y), the
reference returns ADMIT_AUTONOMOUS. In the P2PK case the refusal is required by
the unambiguous top-level MUST with no refinement in the way. The hybrid case
is a self-contradiction between the MUST and the incomplete rule-(1) proof claim.
This is fail-open on an authority rule (emancipation completes onto a
guardian-visible key). It is scored tier-2, not tier-1, because the attacker
needs a deliberately non-canonical encoding, and a guardian who controls the
emancipation inputs can already evade the check with a key never written on
chain. The finding is a parity and spec-conformance gap, not a new capability.

Rulebook citations:
- spec/SPEC-04-origin-and-guardianship.md:195 — "the emancipated `owner_policy` MUST share **zero** secp256k1 **32-byte x-coordinates**" ... "every guardian-controlled policy on every binding through handover, including rotations after the trigger, and any childhood recovery policy (`GUARDIAN_TRANSFER_PENDING` on overlap)"
- spec/SPEC-04-origin-and-guardianship.md:195 — "Apply the following rules, which refine `D26-FORK-1`." / rule (1) "P2WPKH (`0014<h20>`) & legacy P2PKH (`76a914<h20>88ac`, including `unsupported_script` trailing SPKs)" "Directly verify `HASH160(02||x) != h20 && HASH160(03||x) != h20` and `HASH160(04||x||y) != h20` for both curve ordinates `y`" "(mathematically proving disjointness ...)"
- spec/SPEC-02-ledger-and-names.md:127 — legacy P2PK name tails are classified as `unsupported_script`
Code citations:
- tools/seallink_verifier.py:8092-8103 (`_record_pre_trigger_policy`: `unsupported_script` contributes only a P2PKH h20; bare P2PK contributes nothing)
- tools/seallink_verifier.py:7062-7073 (`_extract_unspent_pkh20`: P2WPKH / P2PKH only)
- tools/seallink_verifier.py:7076-7094 (`_pks_disjoint_from_h20s`: tests 02, 03 and 04 prefixes only)

Inputs: deep copy of `d28-guardian-uncompressed-p2pkh`; only the trailing script
of the guardian rotation update on id/child-leo (height 749500) is replaced.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy
import seallink_ref as sl

SPEC4 = "spec/SPEC-04-origin-and-guardianship.md"
h.assert_text(SPEC4, 195, "the emancipated `owner_policy` MUST share **zero** secp256k1 **32-byte x-coordinates**")
h.assert_text(SPEC4, 195, "every guardian-controlled policy on every binding through handover, including rotations after the trigger, and any childhood recovery policy (`GUARDIAN_TRANSFER_PENDING` on overlap)")
h.assert_text(SPEC4, 195, "Apply the following rules, which refine `D26-FORK-1`.")
h.assert_text(SPEC4, 195, "P2WPKH (`0014<h20>`) & legacy P2PKH (`76a914<h20>88ac`, including `unsupported_script` trailing SPKs)")
h.assert_text(SPEC4, 195, "Directly verify `HASH160(02||x) != h20 && HASH160(03||x) != h20` and `HASH160(04||x||y) != h20` for both curve ordinates `y`")
h.assert_text(SPEC4, 195, "(mathematically proving disjointness without spending any burn UTXO; refusing `GUARDIAN_TRANSFER_PENDING` on any match)")
h.assert_text("spec/SPEC-02-ledger-and-names.md", 127, "legacy P2PK")

base = h.find_case("d28-guardian-uncompressed-p2pkh")
adult_pk = bytes.fromhex(base["inputs"]["origin_bundle"]["recovery_bindings"][0]["owner_policy"]["pk"])
x = adult_pk[1:]
upd0 = base["inputs"]["chain"]["names"]["id/child-leo"]["updates"][-1]
h.check(upd0["confirmed_height"] == 749500 and upd0["owner_policy"] == {"kind": "unsupported_script"}
        and upd0["prev_input"]["witness_policy"]["kind"] == "multisig", "SETUP",
        "last child-leo update (749500) is a guardian-multisig rotation to an unsupported_script tail")

# Public secp256k1 arithmetic (no private helpers): both square roots of x^3 + 7.
P = 2**256 - 2**32 - 977
xi = int.from_bytes(x, "big")
y_a = pow((pow(xi, 3, P) + 7) % P, (P + 1) // 4, P)
h.check(y_a * y_a % P == (pow(xi, 3, P) + 7) % P, "SETUP", "x of the emancipated key is on the curve")
y_even, y_odd = (y_a, P - y_a) if y_a % 2 == 0 else (P - y_a, y_a)


def rotated_to(tail: bytes):
    c = copy.deepcopy(base)
    u = c["inputs"]["chain"]["names"]["id/child-leo"]["updates"][-1]
    u["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", tail, name=b"id/child-leo", value=b"{}").hex()
    return h.run_case(c)


def p2pkh(pub: bytes) -> bytes:
    return b"\x76\xa9\x14" + sl.hash160(pub) + b"\x88\xac"


demos = {
    "bare P2PK(02||x)": bytes([0x21, 0x02]) + x + b"\xac",
    "bare P2PK(03||x)": bytes([0x21, 0x03]) + x + b"\xac",
    "bare P2PK(04||x||y)": bytes([0x41, 0x04]) + x + y_even.to_bytes(32, "big") + b"\xac",
    "hybrid P2PKH(06||x||y_even)": p2pkh(b"\x06" + x + y_even.to_bytes(32, "big")),
    "hybrid P2PKH(07||x||y_odd)": p2pkh(b"\x07" + x + y_odd.to_bytes(32, "big")),
}
for label, tail in demos.items():
    got = rotated_to(tail)
    h.check(got == ("ADMIT_AUTONOMOUS", None), "DEMONSTRATION",
            f"guardian rotation to {label} reusing the emancipated x-coordinate -> {got}; "
            "SPEC-04:195 requires GUARDIAN_TRANSFER_PENDING on any shared x-coordinate")

pub = h.run_case(base)
h.check(pub == ("REFUSE", "GUARDIAN_TRANSFER_PENDING") and base["expected_refusal"] == "GUARDIAN_TRANSFER_PENDING", "CONTROL",
        f"published vector, P2PKH(04||x||y) -> {pub}")
for label, tail in (("P2PKH(02||x)", p2pkh(b"\x02" + x)), ("P2PKH(03||x)", p2pkh(b"\x03" + x)),
                    ("P2PKH(04||x||y_odd)", p2pkh(b"\x04" + x + y_odd.to_bytes(32, "big")))):
    got = rotated_to(tail)
    h.check(got == ("REFUSE", "GUARDIAN_TRANSFER_PENDING"), "CONTROL", f"guardian rotation to {label} -> {got}")
other = rotated_to(p2pkh(bytes.fromhex(sl.compressed_pubkey(sl.deterministic_privkey("s3r2:unrelated")))))
h.check(other == ("ADMIT_AUTONOMOUS", None), "CONTROL", f"guardian rotation to an unrelated key's P2PKH -> {other}")

h.done("H-S3-14")
