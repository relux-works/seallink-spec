"""H-S3-08 — Badge II, tier-3: a Step-3 activation written while a `0x0c` is pending and later `0x10`-cancelled is not covered by the per-height procedure.

Statement. A `0x13` matured (B_2 `awaiting_activation`), an emergency `0x0c`
opened during the wait, the `b2_reg` owner wrote the Step-3 `link.origin`
update while the recovery was pending, and the `b2_reg` owner then cancelled
the recovery with `0x10` (both allowed by SPEC-04 §6.1). The procedure in
§6.1(2)/(3) does not say whether that earlier activation counts after the
cancel. Phase 1 is "strictly gated on `pending_rec is None`", so it cannot run
at the activation height. Phase 2b re-scans "from that maturity height through
H" only when `pending_rec is None`. Its stated purpose is "a concurrent recovery
that just aborted". At the cancel height Phase 2b still runs before Phase 3
(order 1 -> 2 -> 2b -> 3), so `pending_rec` is open. The scheduler only visits
"relevant state-transition heights", and none remains after the cancel.
`awaiting_activation_since` is used here but defined nowhere. A verifier
following this procedure ends with `awaiting_activation == true` and refuses
`ORIGIN_BINDING_INVALID` (§6.1 "While `awaiting_activation == true`, live
admission refuses `ORIGIN_BINDING_INVALID`"). The state-based definition in
§6.1(2), "cleared ONLY by a confirmed owner-authored ... update ... at
`h_act >= h_13 + delay_blocks`", supports admission. The reference admits B_2
through an extra post-loop re-check from maturity to `eval_h`. The published
vectors cover only the abort path
(`d26m-s12e-rebind-postloop-s3-shallow-d2-refuse`), not the cancel path.
Ambiguity with an observable verdict split (ADMIT_AUTONOMOUS vs REFUSE
ORIGIN_BINDING_INVALID): tier-3.

Rulebook citations:
- spec/SPEC-04-origin-and-guardianship.md:259 — "**strictly gated on `pending_rec is None`** so Step-3 activation cannot run while a `0x0c` recovery opened during `awaiting_activation` is pending"; "While `awaiting_activation == true`, live admission refuses `ORIGIN_BINDING_INVALID`"
- spec/SPEC-04-origin-and-guardianship.md:263 — Phase 2b "... evaluate Step 3 from that maturity height through H inclusive. This covers a concurrent recovery that just aborted."
- spec/SPEC-04-origin-and-guardianship.md:260 — "For every ascending event height `H` in `[h_bind, eval_h]`:" (scheduler visits only relevant heights)
- spec/SPEC-04-origin-and-guardianship.md:256 — "A matured `B_2` owner can veto a subsequent recovery via `0x10` during `awaiting_activation`."
- spec/SPEC-04-origin-and-guardianship.md:254 — `awaiting_activation` "cleared **ONLY** by a confirmed owner-authored ... `OP_NAME_UPDATE` on `b2_reg` at `h_act >= h_13 + delay_blocks`"
Code citations:
- tools/seallink_verifier.py:9592-9614 (Phase 1 Step 3 gated on `pending_rec is None`)
- tools/seallink_verifier.py:9727-9750 (Phase 2b, before Phase 3 cancellations)
- tools/seallink_verifier.py:9987-9994 (post-loop re-check from maturity through eval_h: "An activation during a cancelled recovery is at least as deep as that veto")

Inputs: published vector `d26m-s12e-rebind-postloop-s3-shallow-d2-refuse`
(0x13 at 749600 matures 749744; 0x0c opened 749745, D = 144; Step-3 update on
id/alice-v2). Mutation: the Step-3 update moves to 749760 (inside the recovery
window) and an owner-authored `0x10` committing the `0x0c` commitment is added on
id/alice-v2 at 749770; `operator_min_depth` defaults to 1.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy
import seallink_ref as sl

SPEC4 = "spec/SPEC-04-origin-and-guardianship.md"
h.assert_text(SPEC4, 259, "**strictly gated on `pending_rec is None`** so Step-3 activation cannot run while a `0x0c` recovery opened during `awaiting_activation` is pending")
h.assert_text(SPEC4, 259, "While `awaiting_activation == true`, live admission refuses `ORIGIN_BINDING_INVALID`")
h.assert_text(SPEC4, 263, "This covers a concurrent recovery that just aborted.")
h.assert_text(SPEC4, 260, "For every ascending event height `H` in `[h_bind, eval_h]`:")
h.assert_text(SPEC4, 256, "A matured `B_2` owner can veto a subsequent recovery via `0x10` during `awaiting_activation`.")
h.assert_text(SPEC4, 254, "cleared **ONLY** by a confirmed owner-authored")

base = h.find_case("d26m-s12e-rebind-postloop-s3-shallow-d2-refuse")
ch0 = base["inputs"]["chain"]
rec_txid = next(t for t in ch0["txs"] if t.startswith("a53e1d4e"))
rec_frame = next(o["script_pubkey_hex"] for o in ch0["txs"][rec_txid]["outputs"].values() if o["script_pubkey_hex"].startswith("6a05534c4e4b0c"))
rec_comm = sl.decode_opreturn(bytes.fromhex(rec_frame))["commitment"]
h.check(ch0["txs"][rec_txid]["confirmed_height"] == 749745 and ch0["tip_height"] == 749889, "SETUP",
        "0x0c opened at 749745 (deadline 749889 == tip); 0x13 matured at 749744")


def build(step3_h, cancel_h):
    c = copy.deepcopy(base)
    c["inputs"].pop("operator_min_depth", None)
    ch = c["inputs"]["chain"]
    v2 = ch["names"]["id/alice-v2"]["updates"]
    s3 = next(u for u in v2 if u["txid"].startswith("c74dcab9"))
    offer = next(u for u in v2 if u["txid"].startswith("90933cb0"))

    def block(height, tag):
        for bh, bv in ch["blocks"].items():
            if bv == height:
                return bh
        ch["blocks"][tag * 32] = height
        return tag * 32

    if step3_h is None:
        v2.remove(s3)
    else:
        s3.update(confirmed_height=step3_h, block_hash=block(step3_h, "e1"), block_time=1795214000)
    if cancel_h is not None:
        frame = bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x10, 0x22, 0x01]) + bytes.fromhex(rec_comm) + bytes([0x00])
        u10 = {"block_hash": block(cancel_h, "e2"), "block_time": 1795214100, "confirmed_height": cancel_h,
               "op": "NAME_UPDATE", "opreturn_hex": frame.hex(), "output_script_hex": offer["output_script_hex"],
               "owner_policy": copy.deepcopy(offer["owner_policy"]),
               "prev_input": {"sighash_bytes": [1], "txid": offer["txid"], "vout": 0,
                              "witness_policy": copy.deepcopy(offer["owner_policy"])},
               "txid": "f0" * 32, "vout": 0}
        v2.append(u10)
        v2.sort(key=lambda u: u["confirmed_height"])
        for i in range(1, len(v2)):  # re-chain prev_input links in height order
            v2[i]["prev_input"]["txid"] = v2[i - 1]["txid"]
    return c


def run(case, **expect):
    c = copy.deepcopy(case)
    c["inputs"].update(expect)
    return h.run_case(c)


demo = build(749760, 749770)
got = run(demo, expect_active_name="id/alice-v2", expect_recovery_outcome="cancelled_restored", expect_rebind_outcome="promoted")
h.check(got == ("ADMIT_AUTONOMOUS", None), "DEMONSTRATION",
        f"Step-3 at 749760 inside the pending 0x0c window, 0x10 cancel at 749770 -> {got} (B_2 activated); "
        "Phase 1 (SPEC-04:259) cannot run at 749760 and Phase 2b (SPEC-04:263) runs before the Phase-3 cancel at 749770 "
        "with no later scheduled height, so the per-height procedure leaves awaiting_activation and refuses ORIGIN_BINDING_INVALID")

late = build(749780, 749770)
got_late = run(late, expect_active_name="id/alice-v2", expect_recovery_outcome="cancelled_restored")
h.check(got_late == ("ADMIT_AUTONOMOUS", None), "CONTROL",
        f"Step-3 at 749780 after the cancel (Phase 1 with pending_rec None, unambiguous) -> {got_late}")
none = build(None, 749770)
got_none = run(none)
got_before = run(none, at_height=749769)
got_at = run(none, at_height=749770)
h.check(got_before == ("REFUSE", "RECOVERY_FORBIDDEN") and got_at == ("REFUSE", "ORIGIN_BINDING_INVALID")
        and got_none == ("REFUSE", "ORIGIN_BINDING_INVALID"), "CONTROL",
        f"cancel without any Step-3 update: at 749769 -> {got_before} (recovery pending), at 749770 -> {got_at} "
        f"(veto effective, B_2 still awaiting activation; the veto does not substitute for Step 3, SPEC-04:256), tip -> {got_none}")

h.done("H-S3-08")
