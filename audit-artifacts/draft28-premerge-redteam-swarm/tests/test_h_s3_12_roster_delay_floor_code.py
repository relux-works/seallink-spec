"""H-S3-12 — Badge II, tier-3: three codes for a `0x0f` roster whose `effective_delay_blocks` is below the delay floor.

Statement. Take a revision-2 `seallink-guardian-roster/1` with
`effective_delay_blocks = 10` under an origin whose
`appointment_delay_blocks = 144`. The rulebook names three codes for this
input. SPEC-04 §3.2(3) says "(`GUARDIAN_INACTIVE` / `ORIGIN_STATUS_INCOMPLETE`
on shortfall)", two codes with no selector. SPEC-04 §3.5(3) lists the delay
floor inside one parenthetical of `SL-ORIG-016` invariants that ends
"... and no `retain_active` / `retain_vacant` when `disposer_pk` or `arbiter_pk`
changes -> `CHAIN_SCRIPT_UNSUPPORTED`)", and the single arrow can be read as
covering the whole list. SPEC-04 §3.5(4) "fails verification ... fail closed
with `ORIGIN_STATUS_INCOMPLETE`". The reference returns `ORIGIN_STATUS_INCOMPLETE`
for the delay shortfall but `CHAIN_SCRIPT_UNSUPPORTED` for the key-rotation
item of the same §3.5(3) list, so it reads the arrow as binding only the last
item. Published vectors pin both
(`d7-b15-roster-effective-delay-below-appointment-delay-refuse`,
`disposer-rotation-forbids-retain-active`): editorial ambiguity, tier-3. The
same pattern recurs for duplicate roster vouts: §3.2(2) gives
"`ORIGIN_UNVERIFIED` / `ORIGIN_STATUS_INCOMPLETE`", and SPEC-01 §7 Step 10 settles it
as `ORIGIN_UNVERIFIED`, matching the reference (`check_guardian_policy_consistency`).
The ratcheting floor is explicit in §3.5(4), and the reference follows it.

Rulebook citations:
- spec/SPEC-04-origin-and-guardianship.md:96 — "Every `seallink-guardian-roster/1` MUST satisfy `effective_delay_blocks >= active_roster.appointment_delay_blocks` (`GUARDIAN_INACTIVE` / `ORIGIN_STATUS_INCOMPLETE` on shortfall)"
- spec/SPEC-04-origin-and-guardianship.md:162 — "`payload` MUST satisfy all `SL-ORIG-016` invariants (... `effective_delay_blocks >= active_roster.appointment_delay_blocks`, and no `retain_active` / `retain_vacant` when `disposer_pk` or `arbiter_pk` changes -> `CHAIN_SCRIPT_UNSUPPORTED`)"
- spec/SPEC-04-origin-and-guardianship.md:163 — "Initialize the delay floor from `origin.guardian_policy.appointment_delay_blocks` and replace it with each accepted revision’s `effective_delay_blocks`."; "... fails verification ... fail closed with `ORIGIN_STATUS_INCOMPLETE`"
- spec/SPEC-04-origin-and-guardianship.md:95 / spec/SPEC-01-wire-and-crypto.md:262 — duplicate vouts "`ORIGIN_UNVERIFIED` / `ORIGIN_STATUS_INCOMPLETE`" vs "(`ORIGIN_UNVERIFIED`)"
Code citations:
- tools/seallink_verifier.py:10700-10710 (roster payload check incl. `effective_delay_blocks < appointment_delay_blocks` -> `ORIGIN_STATUS_INCOMPLETE`)
- tools/seallink_verifier.py:10727-10729 (`check_guardian_policy_consistency(rp, prev_roster)` code passthrough)
- tools/seallink_ref.py:3948-3955 (retain_* with rotated disposer/arbiter -> `CHAIN_SCRIPT_UNSUPPORTED`)
- tools/seallink_verifier.py:10767 (floor ratchets to the accepted revision's `effective_delay_blocks`)

Inputs: published vector `d7-b15-roster-effective-delay-below-appointment-delay-refuse`
(DEMONSTRATION) and its roster re-signed (builder key `matrix:o-reg-cred`, `0x0f`
frame recommitted) with `effective_delay_blocks` 143 / 144 (boundary) for CONTROL.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy
import seallink_ref as sl

SPEC4 = "spec/SPEC-04-origin-and-guardianship.md"
h.assert_text(SPEC4, 96, "Every `seallink-guardian-roster/1` MUST satisfy `effective_delay_blocks >= active_roster.appointment_delay_blocks` (`GUARDIAN_INACTIVE` / `ORIGIN_STATUS_INCOMPLETE` on shortfall)")
h.assert_text(SPEC4, 162, "`payload` MUST satisfy all `SL-ORIG-016` invariants")
h.assert_text(SPEC4, 162, "`effective_delay_blocks >= active_roster.appointment_delay_blocks`, and no `retain_active` / `retain_vacant` when `disposer_pk` or `arbiter_pk` changes -> `CHAIN_SCRIPT_UNSUPPORTED`)")
h.assert_text(SPEC4, 163, "Initialize the delay floor from `origin.guardian_policy.appointment_delay_blocks` and replace it with each accepted revision’s `effective_delay_blocks`.")
h.assert_text(SPEC4, 163, "fail closed with `ORIGIN_STATUS_INCOMPLETE`")
h.assert_text(SPEC4, 95, "(`ORIGIN_UNVERIFIED` / `ORIGIN_STATUS_INCOMPLETE` on duplicate outpoint or vout)")
h.assert_text("spec/SPEC-01-wire-and-crypto.md", 262, "are pairwise distinct (`ORIGIN_UNVERIFIED`)")

base = h.find_case("d7-b15-roster-effective-delay-below-appointment-delay-refuse")
ob = base["inputs"]["origin_bundle"]
floor = ob["origin"]["payload"]["guardian_policy"]["appointment_delay_blocks"]
rp = ob["roster_records"][0]["payload"]
h.check(floor == 144 and rp["effective_delay_blocks"] == 10 and rp["revision"] == 2 and "at_height" not in base["inputs"],
        "SETUP", "revision-2 roster with effective_delay_blocks 10 < origin appointment_delay_blocks 144, live evaluation")

got = h.run_case(base)
h.check(got == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"), "DEMONSTRATION",
        f"delay-floor shortfall -> {got}; SPEC-04:96 offers GUARDIAN_INACTIVE / ORIGIN_STATUS_INCOMPLETE, "
        "SPEC-04:162 lists the same invariant under '-> CHAIN_SCRIPT_UNSUPPORTED'")
rot = h.find_case("disposer-rotation-forbids-retain-active")
got_rot = h.run_case(rot)
h.check(got_rot == ("REFUSE", "CHAIN_SCRIPT_UNSUPPORTED"), "DEMONSTRATION",
        f"key-rotation item of the same SPEC-04:162 list -> {got_rot}: the reference binds the arrow to the last item only")

sk = sl.deterministic_privkey("matrix:o-reg-cred")
h.check(ob["roster_records"][0]["signatures"]["sigs"][0]["pk"] == sl.xonly_pubkey(sk), "SETUP", "roster signed by the builder issuer key")


def with_delay(eff):
    c = copy.deepcopy(base)
    b = c["inputs"]["origin_bundle"]
    old = sl.content_addr(b["roster_records"][0])
    p = copy.deepcopy(b["roster_records"][0]["payload"])
    p["effective_delay_blocks"] = eff
    new = sl.sign_envelope(p, [sk])
    b["roster_records"] = [new]
    n = 0
    for tx in c["inputs"]["chain"]["txs"].values():
        for o in (tx.get("outputs") or {}).values():
            spk = o.get("script_pubkey_hex", "")
            if spk.startswith("6a05534c4e4b0f") and sl.decode_opreturn(bytes.fromhex(spk))["commitment"] == old:
                o["script_pubkey_hex"] = sl.encode_opreturn(0x0F, sl.content_addr(new)).hex()
                n += 1
    assert n == 1
    return c


below = h.run_case(with_delay(floor - 1))
at = h.run_case(with_delay(floor))
h.check(below == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE") and at == ("ADMIT_WARD", None), "CONTROL",
        f"re-signed roster: effective_delay_blocks {floor - 1} -> {below}, {floor} (exact floor) -> {at}")

h.done("H-S3-12")
