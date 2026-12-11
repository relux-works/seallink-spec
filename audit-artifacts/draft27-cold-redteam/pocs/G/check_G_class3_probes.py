#!/usr/bin/env python3
"""Surface-G quick checks for Class III / inspection-level items (G-04, G-05, G-07, G-08, G-13, G-16, X-10, X-12c).

Each block prints PASS/FAIL for what the UNMODIFIED reference does; exit 0 iff every check matches the
expectation recorded in FINDINGS-G.md.  (Class I/II items have their own poc_G-*.py.)
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl, sv, rm = U.sl, U.sv, U.rm
H = U.H


def g04(r) -> None:
    # Calendar Path-2 adult (T disclosed, opened_majority_unix in bundle) cancels a later rogue 0x0c with a 0x10
    # whose block_time >= T: the State-4 exception applies (code :8102), conformance vector pins it.
    c = U.case("d10-h6-state4-adult-can-cancel-rogue-0x0c")
    st, err = U.origin_state(c)
    ch = c["inputs"]["chain"]
    bt10 = [u.get("block_time") for u in ch["names"]["id/child-leo-rec"]["updates"] if u.get("opreturn_hex")][0]
    r.check("G-04 adult 0x10 with block_time >= T counts (T disclosed)", (U.run(c), bt10 >= c["inputs"]["origin_bundle"]["opened_majority_unix"]),
            (("ADMIT_AUTONOMOUS", None), True))
    r.check("G-04 recovery outcome", st and st["recovery_events"][-1]["outcome"], "cancelled_restored")
    # capacity/1 (Path-1) adult: rogue 0x0c after emancipation, adult 0x10 -> counts whether or not T is disclosed
    base = U.case("emancipation-handover-completed-admits-autonomous")
    oid = U.origin_id(base)
    act = U.origin_state(base)[0]["binding"]["name"]
    for withheld in (False, True):
        cc = copy.deepcopy(base)
        ch2 = cc["inputs"]["chain"]
        ob = cc["inputs"]["origin_bundle"]
        kr = U.key_pol("G04-rogue")
        fur = U.mk_fu("id/g04-rogue", kr, U.value_origin(oid), txid=U.h32("G04-rogue-fu"), height=750072)
        U.add_name(ch2, "id/g04-rogue", [fur])
        b = U.rec_binding(cc, name="id/g04-rogue", reg={"txid": fur["txid"], "vout": 0}, owner_pol=kr, seq=2,
                          supersedes=sl.object_id(ob["name_binding"]), next_vout=0)
        rs = ob["origin"]["payload"]["name_recovery"]["recovery_seal"]
        U.add_trec(ch2, spend={"txid": rs["txid"], "vout": rs["vout"]}, seal_pol=rs["script_policy"], txid=U.h32("G04-trec"),
                   height=750075, cid=sl.object_id(b), target_reg={"txid": fur["txid"], "vout": 0})
        a = ch2["names"][act]["updates"]
        a.append(U.mk_upd(act, a[-1]["owner_policy"], U.value_origin(oid), txid=U.h32("G04-adult-0x10"), height=750080, prev=a[-1],
                          opreturn_hex=U.frame_0x10(sl.object_id(b))))
        if withheld:
            ob.pop("opened_majority_unix", None)
            ob.pop("majority_salt_hex", None)
        U.renorm(cc)
        st2, err2 = U.origin_state(cc)
        r.check(f"G-04 capacity/1 adult 0x10 after h_emancipated (T {'withheld' if withheld else 'disclosed'})",
                (err2, st2 and st2["binding"]["name"], st2 and st2["recovery_events"][-1]["outcome"]), (None, act, "cancelled_restored"))


def g05(r) -> None:
    c = U.case("d19-mc2-ga-iat-eq-ref-plus-slack")
    st, _ = U.origin_state(c)
    aop = st["slots"][1]["active_outpoint"]
    ap_pol = st["slots"][1]["active_policy"]
    oid = U.origin_id(c)
    h_anchor = c["inputs"]["chain"]["txs"][aop["txid"]]["confirmed_height"] + 5

    def ev(cc, j, at_h):
        inp = cc["inputs"]
        s, e = U.make_verifier(inp).verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]), journal=j, at_height=at_h)
        return e, s and s["slots"][1]["state"]

    def journal(obs_h):
        j = sv.FencedJournal(U.h32("g05-v1-journal"), chain_scope=("main", U.GENESIS_MAIN))
        j.record_closure({"origin_id": oid, "outpoint": aop, "subject_kind": "guardian_slot"}, "SEAL_SPENT", observed_at=1795219000,
                         observed_height=obs_h, spend_txid=U.h32("g05-halt"))
        return j

    c2 = copy.deepcopy(c)
    ch2 = c2["inputs"]["chain"]
    gp = c2["inputs"]["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(gp["disposer_pk"], gp["arbiter_pk"])}
    htx = U.h32("g05-halt")
    ch2["txs"][aop["txid"]]["outputs"][str(aop["vout"])]["spent_by_txid"] = htx
    ch2["txs"][htx] = {"confirmed_height": h_anchor + 4, "inputs": [rm.make_policy_input(aop["txid"], aop["vout"], ap_pol)],
                       "outputs": {"0": {"script_pubkey_hex": U.spk_hex(vac_pol), "value_sat": 5000}}}
    U.renorm(c2)
    r.check("G-05 halt observed in mempool @h_anchor-1, CONFIRMED @h_anchor+4: warm V1 at h_anchor", ev(c2, journal(h_anchor - 1), h_anchor), (None, "active"))
    r.check("G-05 same, cold V2 at h_anchor (converges, spend-first walk)", ev(c2, None, h_anchor), (None, "active"))
    r.check("G-05 residual (by design, SL-ARCH-003): halt EVICTED, warm V1 at h_anchor", ev(c, journal(h_anchor - 1), h_anchor), (None, "halted"))
    r.check("G-05 residual: halt evicted, cold V2 at h_anchor", ev(c, None, h_anchor), (None, "active"))


def g07(r) -> None:
    _g07_inline(r)


def _g07_inline(r) -> None:
    def base():
        c = U.case("d11-0x13-phase3-0x10-cancel-assert-b2-refuse")
        inp = c["inputs"]
        inp.pop("assert_binding_id", None)
        ch = inp["chain"]
        gone = set()
        for nm, h in [("id/alice-v1", 749600), ("id/alice-v2", 749650)]:
            upd = ch["names"][nm]["updates"]
            for u in [u for u in upd if u["confirmed_height"] == h]:
                ch["txs"].pop(u["txid"], None)
                gone.add(u["txid"])
            ch["names"][nm]["updates"] = [u for u in upd if u["confirmed_height"] != h]
        for t in ch["txs"].values():
            for o in (t.get("outputs") or {}).values():
                if o.get("spent_by_txid") in gone:
                    o.pop("spent_by_txid")
        inp["origin_bundle"]["voluntary_rebind_bindings"] = []
        return c

    def build(b2_vout):
        c = base()
        ch = c["inputs"]["chain"]
        b1_pol = ch["names"]["id/alice-v1"]["updates"][0]["owner_policy"]
        kt = U.key_pol("G07-thief-name-key")
        kchg = U.key_pol("G07-thief-change")
        name = "id/thief-n"
        fu = U.mk_fu(name, kt, {}, txid=U.h32("G07-F"), height=749410)
        U.add_name(ch, name, [fu])
        nn = U.h32("G07-namenew")
        ch["txs"][nn] = {"confirmed_height": 749300, "outputs": {"0": {"script_pubkey_hex": U.spk_hex(kt), "value_sat": 2000000}}}
        ch["txs"][fu["txid"]] = {"confirmed_height": 749410, "inputs": [rm.make_policy_input(nn, 0, kt)],
                                 "outputs": {"0": {"script_pubkey_hex": fu["output_script_hex"], "value_sat": 1000000},
                                             "1": {"script_pubkey_hex": U.spk_hex(kchg), "value_sat": 777000}}}
        _, cons = U.add_offer(ch, name, kt, fu, txid=U.h32("G07-offer"), height=749500)
        kfee = U.key_pol("G07-fee")
        fee = U.add_funding_tx(ch, U.h32("G07-fee-tx"), 748991, kfee)
        U.add_trebind(ch, "id/alice-v1", b1_pol, txid=U.h32("G07-trebind"), height=749600, cid=U.h32("G07-cand"),
                      b2_reg={"txid": fu["txid"], "vout": b2_vout}, delay=144, consent=cons, consent_pol=kt, fee=fee, fee_pol=kfee)
        return U.renorm(c)

    for vout, label in [(1, "change vout of the FIRSTUPDATE tx"), (0xFFFFFFFF, "vout 0xFFFFFFFF"), (5, "non-existent vout")]:
        c = build(vout)
        st, err = U.origin_state(c)
        r.check(f"G-07 thief 0x13 b2_reg=(F,{label}) -> inert, B_1 admitted",
                (U.run(c), st and st["binding"]["name"], st and st["voluntary_rebind_events"][-1]["outcome"]),
                (("ADMIT_AUTONOMOUS", None), "id/alice-v1", "rejected"))


def g08(r) -> None:
    r.check("G-08 ward: live owner 0x10 cancels a court 0x0c (published d16-h13, by design SPEC-04:276)",
            U.run(U.case("d16-h13-unknown-0x0c-rescued-by-0x10-cancel-admit")), ("ADMIT_WARD", None))
    c = U.case("d19-dec3b-hostile-b1-0x15-does-not-brick-0x0c-recovery-admit")
    r.check("G-08 baseline: 0x15 freeze on B_1 does not block 0x0c", U.run(c), ("ADMIT_AUTONOMOUS", None))
    c2 = copy.deepcopy(c)
    c2["inputs"].pop("expect_active_name", None)
    ch = c2["inputs"]["chain"]
    ob = c2["inputs"]["origin_bundle"]
    cid = sl.object_id(ob["recovery_bindings"][0])
    b1n = ob["origin"]["payload"]["claims"]["intended_name"]
    b1 = ch["names"][b1n]["updates"]
    b1.append(U.mk_upd(b1n, b1[-1]["owner_policy"], U.value_origin(U.origin_id(c2)), txid=U.h32("G08-0x10-after-0x15"), height=749605,
                       prev=b1[-1], opreturn_hex=U.frame_0x10(cid)))
    U.renorm(c2)
    r.check("G-08 key holder: 0x15 freeze + later 0x10 -> veto still counts, B_1 frozen (live-owner boundary)",
            U.run(c2), ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"))


def g13(r) -> None:
    c = U.case("d11-0x13-0x0c-intercept-phase3-wins-no-burn")  # T_rebind @749600, T_rec @749620
    inp = c["inputs"]
    for k in ("expect_active_name", "expect_rebind_outcome", "expect_recovery_burned"):
        inp.pop(k, None)
    ch = inp["chain"]
    for u in ch["names"]["id/alice-v1"]["updates"]:  # move T_rebind INTO the pending_rec window
        if u["confirmed_height"] == 749600:
            u["confirmed_height"] = 749630
            u.pop("block_hash", None)
            ch["txs"][u["txid"]]["confirmed_height"] = 749630
            ch["txs"][u["txid"]].pop("block_hash", None)
            ch["txs"][u["txid"]].pop("block_time", None)
            u.pop("block_time", None)
    U.renorm(c)
    st, err = U.origin_state(c)
    r.check("G-13 0x13 confirmed while a 0x0c is pending -> never scheduled (inert), recovery matures",
            (err, st and st["binding"]["name"], st and len(st["voluntary_rebind_events"]), st and st["recovery_events"][-1]["outcome"]),
            (None, "id/alice-rec", 0, "promoted"))


def g16(r) -> None:
    sk = U.kp("G16-key")["sk"]
    x = U.kp("G16-key")["xonly"]
    pt = sl._point_mul(sl._G, int.from_bytes(sk, "big"))  # same secret key, uncompressed SEC1 encoding 04||x||y
    pub_unc = b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
    assert pub_unc[1:33].hex() == x
    r.check("G-16 compressed-form P2PKH pre-trigger reuse detected",
            U.sv.Tier1Verifier._pks_disjoint_from_h20s({x}, {sl.hash160(bytes.fromhex(sl.compressed_pubkey(sk)))}), False)
    r.check("G-16 uncompressed-form P2PKH pre-trigger reuse NOT detected (rule (1) hashes 02/03 only)",
            U.sv.Tier1Verifier._pks_disjoint_from_h20s({x}, {sl.hash160(pub_unc)}), True)
    # end-to-end on the published reuse vector: swap the P2PKH h20 for HASH160(04||x||y) of the SAME adult key
    c = U.case("d26m-s12d-emancip-pretrig-p2pkh-reuse-refuse")
    subj = c["inputs"]["origin_bundle"]["capacity_record"]["payload"]["subject_new_owner_policy"]["pk"]
    xx, P = int(subj[2:], 16), sl._P
    yy = pow((xx * xx * xx + 7) % P, (P + 1) // 4, P)
    if yy % 2 != int(subj[:2], 16) % 2:
        yy = P - yy
    h_c = sl.hash160(bytes.fromhex(subj)).hex()
    h_u = sl.hash160(b"\x04" + xx.to_bytes(32, "big") + yy.to_bytes(32, "big")).hex()
    c2 = copy.deepcopy(c)
    for rec in c2["inputs"]["chain"]["names"].values():
        for u in rec["updates"]:
            u["output_script_hex"] = u.get("output_script_hex", "").replace(h_c, h_u)
    for t in c2["inputs"]["chain"]["txs"].values():
        for o in (t.get("outputs") or {}).values():
            if isinstance(o.get("script_pubkey_hex"), str):
                o["script_pubkey_hex"] = o["script_pubkey_hex"].replace(h_c, h_u)
        for i in (t.get("inputs") or []):
            if isinstance(i.get("prevout_script_pubkey_hex"), str):
                i["prevout_script_pubkey_hex"] = i["prevout_script_pubkey_hex"].replace(h_c, h_u)
    U.renorm(c2)
    r.check("G-16 e2e: compressed-form reuse (published) caught by disjointness", U.run(c), ("REFUSE", "GUARDIAN_TRANSFER_PENDING"))
    r.check("G-16 e2e: uncompressed-form reuse of the SAME key behaves like the disjoint-key sibling vector",
            (U.run(c2), U.run(U.case("d26m-s12d-emancip-pretrig-p2pkh-disjoint-custody-refuse"))),
            (("REFUSE", "ORIGIN_BINDING_INVALID"), ("REFUSE", "ORIGIN_BINDING_INVALID")))


def x10(r) -> None:
    for cid in ("branch-ward-old-revision-halted-after-roster-transition", "branch-ward-approval-item-revision-mismatch"):
        r.check(f"X-10 pinned stale-revision vector {cid}", U.run(U.case(cid)), ("REFUSE", "GUARDIAN_QUORUM_UNMET"))


def x12c(r) -> None:
    r.check("X-12(c) after 16 self-cancelled 0x13s the 17th consented 0x13 is inert on that binding (escape hatch burned)",
            U.run(U.case("d24-fix08-f18-17th-rebind-past-cap16-inert-admit")), ("ADMIT_AUTONOMOUS", None))


def main() -> None:
    r = H.Result("G-class3-probes")
    for fn in (g04, g05, g07, g08, g13, g16, x10, x12c):
        fn(r)
    r.finish("ALL CLASS III / P2 PROBES MATCH")


if __name__ == "__main__":
    main()
