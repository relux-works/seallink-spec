#!/usr/bin/env python3
"""PoC for F-37 (H3-02, Class II HIGH): Guardian SEAL_SPENT vs eff_h(R+1)
Mempool-to-Confirmed Straddle & Resignation-Window Spec Gaps.

Covers:
  1. Mempool-to-confirmed straddle of eff_h(R+1) (seallink_verifier.py:8227,
     8284-8288 vs SPEC-04:157):
     - Roster Rev 2 (0x0f) at h_roster=748800 with effective_delay_blocks=10
       gives eff_h(2) = 748810 and retain_active on Slot 1 (tx12:1).
     - At tip=748810 (== eff_h(2)), Alice broadcasts clean resignation T_resign
       in mempool. Stateful verifier S records a durable SEAL_SPENT closure in
       FencedJournal with observed_height=748810 (<= eff_h(2)) and holds Slot 1
       in state 'halted'.
     - At tip=748811, T_resign confirms in block 748811 (> eff_h(2)):
       * Python seallink_verifier.py:8227 (`elif has_cutoff and h_stx_a > limit_h:
         return cur`) returns before checking L8284 closures, so BOTH Stateful S
         and Cold C converge on Slot 1 == 'vacant'.
       * Clean-room SPEC-04:157 ("enforce durable SEAL_SPENT closures on spent
         active seals whose observed_height <= eff_h(R + 1)") evaluates the
         closure predicate (748810 <= 748810 -> True) for S (marking Slot 1
         'contested_burned') vs False for C ('vacant') — permanent split-brain.
     - Negative control (mempool eviction at tip=748811): when T_resign is
       evicted instead of confirmed, Python Stateful S hits L8284-8288 ->
       'contested_burned', whereas a journal with observed_height=748811 (>
       eff_h(2)) transitions cleanly to 'halted'.
  2. Guardian resigning inside [h_roster(R+1), eff_h(R+1)] (seallink_verifier.py:
     8442-8455 vs SPEC-04:161):
     - Mallory confirms T_resign at h=748805 inside [748800, 748810].
     - Python marks ONLY Slot 1 'contested_burned' while completing Rev 2
       (err=None, revision=2, slot1='contested_burned'), and allows corrective
       Rev 3 (new_vacant) to restore Slot 1 to 'vacant' cleanly (err=None,
       revision=3, slot1='vacant').
     - Negative control (no resignation in window): Rev 2 retains Slot 1 as
       'active' cleanly.
     - SPEC-04:161 omits this per-slot contested_burned fallback, causing a
       literal clean-room verifier to reject Rev 2 with ORIGIN_STATUS_INCOMPLETE.
"""

import copy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
DER = sv.make_segwit_input("0" * 64, 0, sighash=0x01)["witness"][0]


def h32(label: str) -> str:
    return sl.sha256(f"poc37:{label}".encode()).hex()


def bh(height: int) -> str:
    return h32(f"blk-{height}")


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(f"poc37:{label}")
    pk33 = sl.compressed_pubkey(sk)
    pol = {"kind": "key", "pk": pk33}
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "spk": sl.compile_script_policy(pol)[0].hex(),
        "pol": pol,
    }


def make_chain(tip_h: int = 750000, now: int = 1770000000, span: int = 3000) -> dict:
    blks = {bh(h): h for h in range(tip_h - span, tip_h + 1)}
    bts = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - span, tip_h + 1)}
    fk = kp("funder")
    ftx = h32("fund")
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": bh(tip_h)},
            "end": {"height": tip_h, "hash": bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": bts,
        "names": {},
        "txs": {
            ftx: {
                "block_hash": bh(tip_h - span + 10),
                "block_time": bts[str(tip_h - span + 10)],
                "confirmed_height": tip_h - span + 10,
                "outputs": {"0": {"script_pubkey_hex": fk["spk"], "value_sat": 1000000}},
            }
        },
        "_ftx": ftx,
        "_fk": fk,
    }


def w_input(ch: dict, ptx: str | None = None, pv: int = 0, ki: dict | None = None) -> dict:
    ptx = ptx or ch["_ftx"]
    ki = ki or ch["_fk"]
    return sv.make_segwit_input(
        ptx, pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["spk"]
    )


def add_tx(
    ch: dict,
    txid: str,
    height: int,
    outs: dict,
    inputs: list | None = None,
    opret: str | None = None,
    mempool: bool = False,
) -> None:
    o = copy.deepcopy(outs)
    if opret is not None and "0" not in o:
        o["0"] = {"script_pubkey_hex": opret, "value_sat": 0}
    if mempool:
        tx = {"in_mempool": True, "inputs": inputs if inputs is not None else [w_input(ch)], "outputs": o}
    else:
        tx = {
            "block_hash": bh(height),
            "block_time": ch["block_times"][str(height)],
            "confirmed_height": height,
            "inputs": inputs if inputs is not None else [w_input(ch)],
            "outputs": o,
        }
    ch["txs"][txid] = tx


def add_name(ch: dict, name: str, reg: dict, pol: dict, val: dict, fh: int = 748000, uh: int = 748100) -> dict:
    rec = sv.make_name_history(name, reg, pol, val, first_height=fh, update_height=uh, firstupdate_self_funded=True)
    for u in rec["updates"]:
        u["block_hash"] = bh(u["confirmed_height"])
        u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
    ch["names"][name] = rec
    return rec


def to_cv(ch: dict) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def set_tip(ch: dict, tip_h: int) -> None:
    ch["tip_height"] = tip_h
    ch["tip_hash"] = bh(tip_h)
    ch["best_header_height"] = tip_h
    ch["observation_bracket"] = {
        "consistent": True,
        "start": {"height": tip_h, "hash": bh(tip_h)},
        "end": {"height": tip_h, "hash": bh(tip_h)},
    }
    ch["comparison_peers"] = [
        {"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
        {"id": "p2", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
    ]


def cleanroom_spec04_157_retain_active_state(
    *,
    confirmed_spend_height: int | None,
    eff_h: int,
    journal_closures: dict,
) -> str:
    """Literal SPEC-04:157 model for retain_active snapshot at eff_h(R+1):
    Enforces durable SEAL_SPENT closures whose observed_height <= eff_h(R+1)
    unconditionally (without the Python L8227 `h_stx_a > limit_h` bypass)."""
    has_closure_le_eff = any(
        c.get("cause") == "SEAL_SPENT"
        and isinstance(c.get("observed_height"), int)
        and c["observed_height"] <= eff_h
        for c in journal_closures.values()
    )
    if has_closure_le_eff:
        return "contested_burned"
    if confirmed_spend_height is not None and confirmed_spend_height <= eff_h:
        return "contested_burned"
    if confirmed_spend_height is not None and confirmed_spend_height > eff_h:
        return "vacant"
    return "active"


def main() -> None:
    ch = make_chain(tip_h=750000)
    ki_o, ki_c = kp("iss-o"), kp("iss-c")
    kw = kp("ward")
    kbs, kss, kd, ka, kc = kp("bs"), kp("ss"), kp("disp"), kp("arb"), kp("chal")
    kg1_o, kg1_g, kg1_s = kp("g1-o"), kp("g1-g"), kp("g1-s")

    both_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    both_spk, both_ws = sl.compile_script_policy(both_pol)
    act1_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kg1_s["pk33"], kd["pk33"])}
    act1_spk, act1_ws = sl.compile_script_policy(act1_pol)

    iss_reg = {"txid": h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_rpin = {
        "name": "id/reg",
        "owner_policy": ki_o["pol"],
        "registration": iss_reg,
        "role_policy": {"m": 1, "pks": [ki_c["xonly"]]},
    }
    add_name(ch, "id/reg", iss_reg, ki_o["pol"], {"link": {"cred": ki_c["xonly"]}})
    g1_reg = {"txid": h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["pol"], "registration": g1_reg}
    add_name(ch, "id/g1", g1_reg, kg1_o["pol"], {"link": {"grant": kg1_g["xonly"]}})

    bs_tx, ss_tx, rs_tx, rcs_tx, vs1_tx = h32("bs"), h32("ss"), h32("rs"), h32("rcs"), h32("vs1")
    for tid_s, spk_s in [
        (bs_tx, kbs["spk"]),
        (ss_tx, kss["spk"]),
        (rs_tx, both_spk.hex()),
        (rcs_tx, both_spk.hex()),
        (vs1_tx, both_spk.hex()),
    ]:
        add_tx(ch, tid_s, 748200, {"0": {"script_pubkey_hex": spk_s, "value_sat": 1000}})

    qmap = {c: {"num": 1, "den": 1, "min": 1} for c in ("routine_read", "effect_grant", "contract_assent", "custody_change")}
    gsalt1 = h32("gs1")
    orig_p = {
        "binding_seal": {"script_policy": kbs["pol"], "txid": bs_tx, "vout": 0},
        "claims": {"intended_name": "id/ward", "intended_owner_policy": kw["pol"]},
        "genesis": GENESIS,
        "issuer": iss_rpin,
        "guardian_policy": {
            "appointment_delay_blocks": 10,
            "arbiter_pk": ka["pk33"],
            "challenger_pk": kc["pk33"],
            "disposer_pk": kd["pk33"],
            "quorums": qmap,
            "revision": 1,
            "revision_size": 1,
            "roster_seal": {"script_policy": both_pol, "txid": rs_tx, "vout": 0},
            "slots": [{"slot": 1, "initial_guardian_commitment": sl.clause_commit(gsalt1, g1_pin), "vacant_utxo": {"txid": vs1_tx, "vout": 0}}],
        },
        "name_recovery": {
            "mode": "dual_party_delayed",
            "disposer_pk": kd["pk33"],
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 144,
            "recovery_seal": {"script_policy": both_pol, "txid": rcs_tx, "vout": 0},
        },
        "network": "main",
        "origin_class": "agent",
        "request_sha256": h32("req-w"),
        "status_seal": {"script_policy": kss["pol"], "txid": ss_tx, "vout": 0},
        "subject_initial_key": kw["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_c["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = h32("oatx")
    add_tx(ch, orig_atx, 748300, {}, opret=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    b1_reg = {"txid": h32("b1-fu"), "vout": 0}
    b1_obj = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/ward",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kw["pol"],
        "registration": b1_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    bind_tx = h32("btx")
    ch["txs"][bs_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(
        ch,
        bind_tx,
        748500,
        {},
        inputs=[w_input(ch, bs_tx, 0, kbs)],
        opret=sl.encode_opreturn(0x0c, sl.object_id(b1_obj), reg_txid_hex=b1_reg["txid"], reg_vout=0).hex(),
    )
    add_name(ch, "id/ward", b1_reg, kw["pol"], {"link": {"origin": oid}}, fh=748400, uh=748600)

    # Initial activation 0x12 for Slot 1 = Alice (id/g1) at h=748700
    g1_p = {
        "activation_mode": "initial",
        "active_policy": act1_pol,
        "active_vout": 1,
        "genesis": GENESIS,
        "guardian": g1_pin,
        "issuer": iss_rpin,
        "network": "main",
        "origin_id": oid,
        "prev_outpoint": {"txid": vs1_tx, "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g1_env = sl.sign_envelope(g1_p, [ki_c["sk"]])
    g1_id = sl.object_id(g1_p)
    t_12 = ch["block_times"]["748700"]
    ga1_env = sl.sign_envelope(
        {
            "expires_at": t_12 + 3600,
            "genesis": GENESIS,
            "issued_at": t_12 - 60,
            "network": "main",
            "nonce": h32("n1"),
            "party_id": "g1",
            "party_name": "id/g1",
            "party_role": "guardian",
            "target_id": g1_id,
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        },
        [kg1_g["sk"]],
    )
    tx12 = h32("tx12")
    ch["txs"][vs1_tx]["outputs"]["0"]["spent_by_txid"] = tx12
    add_tx(
        ch,
        tx12,
        748700,
        {"1": {"script_pubkey_hex": act1_spk.hex(), "value_sat": 1000}},
        inputs=[{"prev_txid": vs1_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", DER, DER, both_ws.hex()], "prevout_script_pubkey_hex": both_spk.hex()}],
        opret=sl.encode_opreturn(0x12, sl.content_addr(g1_env)).hex(),
    )

    # Roster Rev 2 (0x0f) at h_roster(2) = 748800, effective_delay_blocks = 10 -> eff_h(2) = 748810
    r2_p = {
        "arbiter_pk": ka["pk33"],
        "challenger_pk": kc["pk33"],
        "disposer_pk": kd["pk33"],
        "effective_delay_blocks": 10,
        "genesis": GENESIS,
        "issuer": iss_rpin,
        "network": "main",
        "next_roster_policy": both_pol,
        "next_roster_vout": 1,
        "origin_id": oid,
        "prev_revision": 1,
        "prev_roster_outpoint": {"txid": rs_tx, "vout": 0},
        "quorums": qmap,
        "revision": 2,
        "revision_size": 1,
        "slots": [{"action": "retain_active", "active_outpoint": {"txid": tx12, "vout": 1}, "guardian_id": g1_id, "slot": 1}],
        "type": "seallink-guardian-roster/1",
    }
    r2_env = sl.sign_envelope(r2_p, [ki_c["sk"]])
    tx0f2 = h32("tx0f2")
    ch["txs"][rs_tx]["outputs"]["0"]["spent_by_txid"] = tx0f2
    add_tx(
        ch,
        tx0f2,
        748800,
        {"1": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000}},
        inputs=[{"prev_txid": rs_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", DER, DER, both_ws.hex()], "prevout_script_pubkey_hex": both_spk.hex()}],
        opret=sl.encode_opreturn(0x0f, sl.content_addr(r2_env)).hex(),
    )

    v = sv.Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], operator_min_depth=1)
    ob = {
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "name_binding_txid": bind_tx,
        "name_binding": b1_obj,
        "guardian_records": [g1_env],
        "guardian_assents": [ga1_env],
        "initial_guardian_disclosures": {"1": {"salt_hex": gsalt1}},
        "roster_records": [r2_env],
    }

    tres = h32("t-resign")
    res_in = {
        "prev_txid": tx12,
        "prev_vout": 1,
        "script_sig_hex": "",
        "witness": ["", DER, act1_ws.hex()],
        "prevout_script_pubkey_hex": act1_spk.hex(),
    }

    # ==================================================================
    # Part 1: Mempool-to-confirmed straddle of eff_h(2) = 748810
    # ==================================================================
    # Step 1a: At tip=748810 (== eff_h(2)), T_resign enters mempool -> Stateful S persists SEAL_SPENT at observed_height=748810
    ch_mp = copy.deepcopy(ch)
    set_tip(ch_mp, 748810)
    ch_mp["txs"][tx12]["outputs"]["1"]["spent_by_txid"] = tres
    add_tx(ch_mp, tres, 0, {"0": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000}}, inputs=[res_in], mempool=True)

    js = sv.FencedJournal(h32("js"), chain_scope=("main", GENESIS))
    st_s1, err_s1 = v.verify_origin_and_status(ob, to_cv(ch_mp), journal=js)
    obs_hs = [c["observed_height"] for c in js.closures.values()]
    print(f"Part1(a) tip=748810 mempool T_resign: err={err_s1}, slot1={st_s1['slots'][1]['state']}, closures={len(js.closures)}, obs_h={obs_hs}")
    assert err_s1 is None and st_s1["slots"][1]["state"] == "halted" and obs_hs == [748810]

    # Step 1b: At tip=748811, T_resign confirms at h=748811 (> eff_h(2)=748810)
    ch_conf = copy.deepcopy(ch)
    set_tip(ch_conf, 748811)
    ch_conf["txs"][tx12]["outputs"]["1"]["spent_by_txid"] = tres
    add_tx(ch_conf, tres, 748811, {"0": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000}}, inputs=[res_in])

    jc = sv.FencedJournal(h32("jc"), chain_scope=("main", GENESIS))
    st_s2, err_s2 = v.verify_origin_and_status(ob, to_cv(ch_conf), journal=js)
    st_c2, err_c2 = v.verify_origin_and_status(ob, to_cv(ch_conf), journal=jc)
    print(f"Part1(b) tip=748811 T_resign confirmed at 748811 (Python L8227): Stateful_S={st_s2['slots'][1]['state']}, Cold_C={st_c2['slots'][1]['state']}")
    assert err_s2 is None and err_c2 is None
    assert st_s2["slots"][1]["state"] == "vacant" and st_c2["slots"][1]["state"] == "vacant"

    # Compare with literal SPEC-04:157 clean-room verifier on the exact same journals (js vs empty jc):
    spec_s = cleanroom_spec04_157_retain_active_state(confirmed_spend_height=748811, eff_h=748810, journal_closures=js.closures)
    spec_c = cleanroom_spec04_157_retain_active_state(confirmed_spend_height=748811, eff_h=748810, journal_closures={})
    print(f"Part1(c) Clean-room SPEC-04:157 divergence on same straddle: Stateful_S={spec_s} vs Cold_C={spec_c} (Python={st_s2['slots'][1]['state']})")
    assert spec_s == "contested_burned" and spec_c == "vacant" and spec_s != st_s2["slots"][1]["state"]

    # Negative control (Eviction at tip=748811): when T_resign is evicted, S (obs=748810 <= eff_h) -> contested_burned vs S_late (obs=748811 > eff_h) -> halted
    ch_ev = copy.deepcopy(ch)
    set_tip(ch_ev, 748811)
    st_ev_s, err_ev_s = v.verify_origin_and_status(ob, to_cv(ch_ev), journal=js)

    ch_mp_late = copy.deepcopy(ch)
    set_tip(ch_mp_late, 748811)
    ch_mp_late["txs"][tx12]["outputs"]["1"]["spent_by_txid"] = tres
    add_tx(ch_mp_late, tres, 0, {"0": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000}}, inputs=[res_in], mempool=True)
    js_late = sv.FencedJournal(h32("js-late"), chain_scope=("main", GENESIS))
    v.verify_origin_and_status(ob, to_cv(ch_mp_late), journal=js_late)
    st_ev_late, err_ev_late = v.verify_origin_and_status(ob, to_cv(ch_ev), journal=js_late)
    print(
        f"Part1(d) NEG_CTRL evicted at tip=748811: "
        f"S(obs=748810<=eff_h)={st_ev_s['slots'][1]['state']} vs S_late(obs=748811>eff_h)={st_ev_late['slots'][1]['state']}"
    )
    assert err_ev_s is None and st_ev_s["slots"][1]["state"] == "contested_burned"
    assert err_ev_late is None and st_ev_late["slots"][1]["state"] == "halted"

    # ==================================================================
    # Part 2: Guardian resigns inside [h_roster(2)=748800, eff_h(2)=748810]
    # ==================================================================
    # Negative control: no resignation in window -> Rev 2 retains Slot 1 as 'active'
    ch_p2_nc = copy.deepcopy(ch)
    set_tip(ch_p2_nc, 748900)
    st_p2_nc, err_p2_nc = v.verify_origin_and_status(ob, to_cv(ch_p2_nc))
    print(f"Part2 NEG_CTRL (no resign in window): err={err_p2_nc}, rev={st_p2_nc['roster']['revision']}, slot1={st_p2_nc['slots'][1]['state']}")
    assert err_p2_nc is None and st_p2_nc["roster"]["revision"] == 2 and st_p2_nc["slots"][1]["state"] == "active"

    # Positive divergence (Python L8442-8455 vs omission in SPEC-04:161):
    # Mallory resigns at h=748805 in [748800, 748810] -> Python completes Rev 2 with Slot 1 = contested_burned
    ch_p2 = copy.deepcopy(ch)
    set_tip(ch_p2, 748900)
    ch_p2["txs"][tx12]["outputs"]["1"]["spent_by_txid"] = tres
    add_tx(ch_p2, tres, 748805, {"0": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000}}, inputs=[res_in])
    st_p2_r2, err_p2_r2 = v.verify_origin_and_status(ob, to_cv(ch_p2))
    print(f"Part2 DIVERGENCE (Mallory resigns at 748805 in [748800,748810]): err={err_p2_r2}, rev={st_p2_r2['roster']['revision']}, slot1={st_p2_r2['slots'][1]['state']}")
    assert err_p2_r2 is None and st_p2_r2["roster"]["revision"] == 2 and st_p2_r2["slots"][1]["state"] == "contested_burned"

    # Corrective Rev 3 (new_vacant) cleanly restores Slot 1 to 'vacant'
    r3_p = {
        "arbiter_pk": ka["pk33"],
        "challenger_pk": kc["pk33"],
        "disposer_pk": kd["pk33"],
        "effective_delay_blocks": 10,
        "genesis": GENESIS,
        "issuer": iss_rpin,
        "network": "main",
        "next_roster_policy": both_pol,
        "next_roster_vout": 1,
        "origin_id": oid,
        "prev_revision": 2,
        "prev_roster_outpoint": {"txid": tx0f2, "vout": 1},
        "quorums": qmap,
        "revision": 3,
        "revision_size": 1,
        "slots": [{"action": "new_vacant", "new_vacant_policy": both_pol, "new_vacant_vout": 2, "slot": 1}],
        "type": "seallink-guardian-roster/1",
    }
    r3_env = sl.sign_envelope(r3_p, [ki_c["sk"]])
    tx0f3 = h32("tx0f3")
    ch_p2["txs"][tx0f2]["outputs"]["1"]["spent_by_txid"] = tx0f3
    add_tx(
        ch_p2,
        tx0f3,
        748820,
        {"1": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000}, "2": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000}},
        inputs=[{"prev_txid": tx0f2, "prev_vout": 1, "script_sig_hex": "", "witness": ["", DER, DER, both_ws.hex()], "prevout_script_pubkey_hex": both_spk.hex()}],
        opret=sl.encode_opreturn(0x0f, sl.content_addr(r3_env)).hex(),
    )
    ob_r3 = {**ob, "roster_records": [r2_env, r3_env]}
    st_p2_r3, err_p2_r3 = v.verify_origin_and_status(ob_r3, to_cv(ch_p2))
    print(f"Part2 RECOVERY (Corrective Rev 3 new_vacant): err={err_p2_r3}, rev={st_p2_r3['roster']['revision']}, slot1={st_p2_r3['slots'][1]['state']}")
    assert err_p2_r3 is None and st_p2_r3["roster"]["revision"] == 3 and st_p2_r3["slots"][1]["state"] == "vacant"

    print("PASS: poc_37_guardian_straddle_and_resign_spec_gap")


if __name__ == "__main__":
    main()
