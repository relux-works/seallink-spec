#!/usr/bin/env python3
"""Draft.19 B-4 regression, ported to draft.20 — can an autonomous party's contract assent still be back-dated?

Draft.19 B-4: a retired (even 0x0b-broken) link.grant key, or a late counterparty, could sign an assent "as of" an old 0x07 anchor.
Draft.20 (D20-DEC-6) requires EVERY party's assent to be committed by a confirmed 0x01/0x02 at h_assent <= h_anchor.
This PoC replays the draft.19 attacks AND the moves D20-DEC-6 still leaves the attacker (anchor the forgery now; publish a fresh
0x07 now), in the anchored mode and in the live unanchored mode, plus honest controls and one residual (hidden pre-commitment).
Scenario: id/alice link.grant K_old (h=749000); assents 0x01-anchored at 749510; contract 0x07 at 749520; Alice rotates
K_old -> K_new at 749700 (variant B: same update carries 0x0b(role=grant, K_old, h_c)); tip 750010.
Last line: NOT REPRODUCED (exit 1) when every back-dating variant is refused (B-4 fixed); CONFIRMED (exit 0) if any variant admits.
Usage: python3 -B poc_b4_regression_assent_backdating.py [--repo PATH]
"""
from __future__ import annotations

import copy
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _c20  # noqa: E402

sl, sv, rm, bss = _c20.import_tools()
G, h32, kp = rm.GENESIS_MAIN, rm._h32, rm._kp
T0 = 1795220000


def anchor_tx(ch, tag, h, action, commit):
    ch["txs"][h32(tag)] = {"confirmed_height": h, "opreturn_hex": sl.encode_opreturn(action, commit).hex(), "outputs": {}}
    return h32(tag)


def assent(c, pid, role, sk, iat, exp, tag, name=None):
    p = {"expires_at": exp, "genesis": G, "issued_at": iat, "network": "main", "nonce": h32(tag), "party_id": pid, "party_role": role,
         "target_id": sl.object_id(c), "target_type": "seallink-contract/1", "type": "seallink-assent/1"}
    if name:
        p["party_name"] = name
    return sl.sign_envelope(p, [sk])


def build(rot_h=749700, brk_hc=None):
    f = rm._contract_fx()
    ch, K = f["chain"], f["_keys"]
    k_new, mal = kp("alice-grant-NEW-b4"), kp("mallory-b4")
    man_h = sl.content_addr(f["_alice_man"])
    v_old = {"link": {"grant": K["alice_gr"]["xonly"]}, "m": {"h": man_h, "s": 1}}
    v_new = {"link": {"grant": k_new["xonly"]}, "m": {"h": man_h, "s": 1}}
    base = sv.make_name_history("id/alice", f["_alice_reg"], f["_alice_owner_pol"], v_old, first_height=748000, update_height=749000)
    rot = {"txid": h32("b4-rot"), "confirmed_height": rot_h, "value": v_new}
    if brk_hc is not None:
        pu = base["updates"][-1]
        brk = {"compromised_policy": {"m": 1, "pks": [K["alice_gr"]["xonly"]]}, "genesis": G, "h_c": brk_hc,
               "issuer": {"name": "id/alice", "registration": f["_alice_reg"]}, "name_input": {"txid": pu["txid"], "vout": pu["vout"]},
               "role": "grant", "type": "seallink-credential-break/1"}
        rot["opreturn_hex"] = sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), h_c=brk_hc).hex()
    ch["names"]["id/alice"] = sv.make_name_history("id/alice", f["_alice_reg"], f["_alice_owner_pol"], v_old, first_height=748000,
                                                   update_height=749000, extra_updates=[rot] if rot_h is not None else [])
    c = copy.deepcopy(f["bundle"]["contract"])
    c["parties"] = [
        {"party_id": "client-1", "role": "client", "name_pin": {"name": "id/alice", "owner_policy": f["_alice_owner_pol"], "registration": f["_alice_reg"]},
         "signing_policy": {"m": 1, "pks": [K["alice_gr"]["xonly"]]}},
        {"party_id": "worker-1", "role": "worker", "signing_policy": {"m": 1, "pks": [mal["xonly"]]}},
    ]
    return f, ch, c, K["alice_gr"], mal


def verify(ch, c, assents, **kw):
    chv = copy.deepcopy(ch)
    rm.normalize_chain_fixture(chv)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
    r = v.verify_contract_assents(c, assents, None, sv.ChainView(chv), **kw)
    return (r.verdict, r.refusal_code), chv


def main() -> int:
    res: dict[str, tuple] = {}
    # Honest controls ------------------------------------------------------------------------------------------------------
    for label, brk in (("H1 honest, K_old rotated after anchor", None), ("H2 honest, 0x0b h_c=749700 > h_anchor", 749700),
                       ("H3 honest, 0x0b h_c=749520 == h_anchor (break covers it)", 749520)):
        f, ch, c, k_old, mal = build(brk_hc=brk)
        a1 = assent(c, "client-1", "client", k_old["sk"], T0 - 1000, T0 + 180000, "h-a1", "id/alice")
        a2 = assent(c, "worker-1", "worker", mal["sk"], T0 - 1000, T0 + 180000, "h-a2")
        t1, t2 = anchor_tx(ch, "h-aa1", 749510, 0x01, sl.content_addr(a1)), anchor_tx(ch, "h-aa2", 749510, 0x01, sl.content_addr(a2))
        c07 = anchor_tx(ch, "h-c07", 749520, 0x07, sl.object_id(c))
        res[label] = verify(ch, c, [a1, a2], contract_anchor_txid=c07, assent_anchors={"client-1": {"txid": t1}, "worker-1": {"txid": t2}})[0]
    # Attacks ---------------------------------------------------------------------------------------------------------------
    for vname, brk in (("A retired K_old", None), ("B retired K_old + 0x0b(h_c=749700)", 749700)):
        f, ch, c, k_old, mal = build(brk_hc=brk)
        c07 = anchor_tx(ch, "x-c07", 749520, 0x07, sl.object_id(c))          # anybody anchored the unsigned contract back then
        fa = assent(c, "client-1", "client", k_old["sk"], T0 - 100, T0 + 3600, "x-forged", "id/alice")   # signed today, dated then
        own = assent(c, "worker-1", "worker", mal["sk"], T0 - 100, T0 + 3600, "x-own")
        t_own_old = anchor_tx(ch, "x-own-aa", 749510, 0x01, sl.content_addr(own))   # Mallory even committed his own assent in time
        t_f_now = anchor_tx(ch, "x-forged-aa-now", 750005, 0x01, sl.content_addr(fa))
        res[f"{vname}: draft.19 attack (no assent anchor)"] = verify(ch, c, [fa, own], contract_anchor_txid=c07,
                                                                     assent_anchors={"worker-1": {"txid": t_own_old}})[0]
        res[f"{vname}: forgery anchored now (h=750005 > h_anchor)"] = verify(ch, c, [fa, own], contract_anchor_txid=c07,
                                                                             assent_anchors={"client-1": {"txid": t_f_now}, "worker-1": {"txid": t_own_old}})[0]
        c07n = anchor_tx(ch, "x-c07-now", 750006, 0x07, sl.object_id(c))
        res[f"{vname}: forgery + fresh 0x07 now (h=750006)"] = verify(ch, c, [fa, own], contract_anchor_txid=c07n,
                                                                      assent_anchors={"client-1": {"txid": t_f_now}, "worker-1": {"txid": t_own_old}})[0]
        res[f"{vname}: live unanchored mode"] = verify(ch, c, [assent(c, "client-1", "client", k_old["sk"], 1795219990, 1795223600, "x-live", "id/alice"),
                                                                assent(c, "worker-1", "worker", mal["sk"], 1795219990, 1795223600, "x-live2")])[0]
    # D: late counterparty, no key compromise, Alice's 1 h offer; Mallory decides 30 days later --------------------------------
    f, ch, c, k_old, mal = build(rot_h=None)                    # no key change at all: pure counterparty timing
    DT, DH = 30 * 86400, 4320                                   # 30 days / ~4320 blocks later
    new_tip = ch["tip_height"] + DH
    offer = assent(c, "client-1", "client", k_old["sk"], T0 - 100, T0 + 3600, "d-offer", "id/alice")
    t_off = anchor_tx(ch, "d-offer-aa", 749510, 0x01, sl.content_addr(offer))
    c07 = anchor_tx(ch, "d-c07", 749520, 0x07, sl.object_id(c))
    back = assent(c, "worker-1", "worker", mal["sk"], T0 - 100, T0 + 3600, "d-back")
    t_back = anchor_tx(ch, "d-back-aa-now", new_tip - 6, 0x01, sl.content_addr(back))
    c07n = anchor_tx(ch, "d-c07-now", new_tip - 5, 0x07, sl.object_id(c))
    hidden = assent(c, "worker-1", "worker", mal["sk"], T0 - 100, T0 + 3600, "r-hidden")
    t_hid = anchor_tx(ch, "r-hidden-aa", 749515, 0x01, sl.content_addr(hidden))
    now = ch["now"] + DT                                         # advance clock and tip exactly like a later invocation would see it
    ch["now"], ch["tip_header_time"], ch["tip_median_time_past"] = now, now - 10, now - 10
    ch["tip_first_sight"], ch["clock_watermark"] = now - 5, now - 1000
    th = h32(f"b4-tip-{new_tip}")
    ch.setdefault("blocks", {})[th] = new_tip
    rm.sync_chain_tip(ch, height=new_tip, tip_hash=th)
    # Physical MTP(11): pin block times so blocks mined "now" carry now-ish MTP (the fixture normalizer otherwise reuses T0).
    ch["block_times"] = {"749510": T0 - 6000, "749515": T0 - 3000, "749520": T0, str(new_tip - 6): now - 3600, str(new_tip - 5): now - 3000}
    res["D late counterparty: back-dated assent anchored now"] = verify(ch, c, [offer, back], contract_anchor_txid=c07,
                                                                         assent_anchors={"client-1": {"txid": t_off}, "worker-1": {"txid": t_back}})[0]
    res["D late counterparty: + fresh 0x07 now"] = verify(ch, c, [offer, back], contract_anchor_txid=c07n,
                                                          assent_anchors={"client-1": {"txid": t_off}, "worker-1": {"txid": t_back}})[0]
    # R (residual, not back-dating): Mallory commits content_addr(his assent) inside Alice's window but never shows it; 30 d later
    res["R residual: hidden pre-committed acceptance revealed after 30 d"] = verify(ch, c, [offer, hidden], contract_anchor_txid=c07,
                                                                                    assent_anchors={"client-1": {"txid": t_off}, "worker-1": {"txid": t_hid}})[0]
    _, chv_d = verify(ch, c, [offer, back], contract_anchor_txid=c07n, assent_anchors={"client-1": {"txid": t_off}, "worker-1": {"txid": t_back}})
    print(f"  (D/R chain: 0x07@749520 block_time={chv_d['txs'][c07]['block_time']}, fresh 0x07@{new_tip - 5} block_time={chv_d['txs'][c07n]['block_time']}, "
          f"decision_now={chv_d['now']}; offer valid {T0 - 100}..{T0 + 3600})")
    for k, r in res.items():
        print(f"  {k:66s} -> {r}")
    attacks = {k: r for k, r in res.items() if k[0] in "ABD"}
    controls_ok = (res["H1 honest, K_old rotated after anchor"] == ("ADMIT", None) and res["H2 honest, 0x0b h_c=749700 > h_anchor"] == ("ADMIT", None)
                   and res["H3 honest, 0x0b h_c=749520 == h_anchor (break covers it)"] == ("REFUSE", "CRED_ISSUER_CLOSED"))
    admitted = [k for k, r in attacks.items() if r[0] == "ADMIT"]
    print(f"\n  honest controls as specified: {controls_ok};  back-dating variants admitted: {admitted or 'none'}")
    print("  residual R: a counterparty who commits a hidden assent hash before h_anchor keeps the choice to reveal it later "
          f"({res['R residual: hidden pre-committed acceptance revealed after 30 d']}); not back-dating, but the 'free option' wording at SPEC-05:59 overstates the guarantee")
    if admitted:
        print(f"CONFIRMED: B-4 still reproduces on draft.20: {admitted}")
        return 0
    print("NOT REPRODUCED: every draft.19 B-4 back-dating variant (retired key, 0x0b-broken key, late counterparty) and its D20-DEC-6 "
          "workarounds (late anchor, fresh 0x07, live mode) is refused; honest anchored contracts survive rotation and h_c > h_anchor (B-4 FIXED)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
