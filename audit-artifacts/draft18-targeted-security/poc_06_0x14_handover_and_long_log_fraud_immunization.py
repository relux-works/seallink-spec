#!/usr/bin/env python3
"""PoC 06 (HIGH): 65th+ stateful handover & long-log (seq > max_total_0x14_steps) fraud immunization.

Target: tools/seallink_verifier.py:8392, 8469-8473
Ref:    SPEC-05 §6 / D18-DEC-3 (unlimited persisted stateful log handovers & fraud accountability)

Demonstrates TWO fraud-proof immunization bugs in verify_log_fraud():
  1. 65th+ handover immunization (L8392: `journal=journal if pred_chain_f is None else None`):
     When FencedJournal holds terminal log heads L_0..L_63 (64 handovers) and the operator
     hands over L_63 -> L_64 -> L_65 (before L_64 is persisted to journal) and commits
     provable Mode-1 fraud (`invalid_checkpoint_chain`) in L_65:
       - `verify_log_checkpoint(L_65, ..., predecessor_chain=[L_64], journal=j)` ADMITS L_65
         (because L8009 passes `journal=journal` unconditionally to `_authenticate_predecessor_chain`).
       - `verify_log_fraud` with `predecessor_chain=[L_64]` REFUSES `CHAIN_FRAME_INVALID`
         (L8392 strips `journal=None`, so L_64 cannot anchor into journaled L_63!).
       - `verify_log_fraud` with `predecessor_chain=None` REFUSES `CHAIN_FRAME_INVALID`
         (L_64 is not in journal!).
       - `verify_log_fraud` with full 65-hop `predecessor_chain=[L_64..L_0]` REFUSES
         `CHAIN_FRAME_INVALID` (L7519 hard 64-hop cold ceiling!).
     L_65 is completely IMMUNIZED against fraud proofs while being ADMITTED as a live log!
  2. Long-log (`seq > max_total_0x14_steps`) fraud immunization (L8471: `ex_head=None`):
     A stateful verifier with journaled `log-head` can advance a single log arbitrarily past
     `max_total_0x14_steps` (default 16384; demonstrated with `max_total_0x14_steps=10` for speed).
     `verify_log_checkpoint` ADMITS seq=12 via `ex_head` (1 step), whereas `verify_log_fraud`
     hard-codes `ex_head=None` at L8471, exhausts `_step_budget`, and REFUSES `CHAIN_FRAME_INVALID`!

Exit code 0 iff BOTH bugs AND negative controls reproduce cleanly.
"""

from __future__ import annotations

import copy
import sys

from _audit_helpers import MAIN_GENESIS, add_name, add_tx, clean_ch, h32, kp, make_chain, make_verifier, sl, sv, w_input


def test_part_a_65th_handover_fraud_immunization() -> None:
    ch = make_chain(tip_h=750500)
    k_o, k_n, k_s = kp("c06a-own"), kp("c06a-not"), kp("c06a-seal")
    l_reg = {"txid": h32("c06a-fu"), "vout": 0}
    l_pin = {"name": "id/notary", "owner_policy": k_o["owner_pol"], "registration": l_reg}
    add_name(ch, "id/notary", l_reg, k_o["owner_pol"], {"link": {"notary": k_n["xonly"]}}, first_h=748000, upd_h=748100)

    gen0_tx = h32("c06a-gen0")
    add_tx(ch, gen0_tx, 748500, {"0": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}})

    v = make_verifier()
    j = sv.FencedJournal(h32("c06a-j"), chain_scope=("main", MAIN_GENESIS))

    # Create 65 terminal handover logs L_0 .. L_64; persist L_0 .. L_63 to journal, leave L_64 unpersisted!
    cur_gen_op = {"txid": gen0_tx, "vout": 0}
    prev_lid: str | None = None
    prev_dr: str | None = None
    all_term_hops: list[dict] = []

    for idx in range(65):
        lid = sl.compute_log_id(
            "main",
            MAIN_GENESIS,
            "notary",
            "id/notary",
            l_reg,
            cur_gen_op,
            predecessor_log_id=prev_lid,
            predecessor_terminal_denials_root=prev_dr,
        )
        p = {
            "batch_count": 0,
            "batch_root": sl.EMPTY_BATCH_ROOT,
            "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "cumulative_entries_count": 0,
            "denials_root": sl.SMT_EMPTY_ROOT,
            "genesis": MAIN_GENESIS,
            "genesis_seal_outpoint": cur_gen_op,
            "handover_next_policy": k_s["owner_pol"],
            "handover_next_vout": 1,
            "issuer": l_pin,
            "log_id": lid,
            "network": "main",
            "prev_log_outpoint": cur_gen_op,
            "role": "notary",
            "seq": 1,
            "terminal": True,
            "type": "seallink-log-checkpoint/1",
        }
        if prev_lid is not None:
            p["predecessor_log_id"] = prev_lid
            p["predecessor_terminal_denials_root"] = prev_dr
        env = sl.sign_envelope(p, [k_n["sk"]])
        txid = h32(f"c06a-l{idx}-tx")
        ch["txs"][cur_gen_op["txid"]]["outputs"][str(cur_gen_op["vout"])]["spent_by_txid"] = txid
        add_tx(
            ch,
            txid,
            748600 + idx * 2,
            {"1": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}},
            inputs=[w_input(ch, cur_gen_op["txid"], cur_gen_op["vout"], key_info=k_s)],
            opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(env)).hex(),
        )
        if idx <= 63:
            r_h = v.verify_log_checkpoint(env, txid, clean_ch(ch), journal=j)
            assert r_h.verdict == "ADMIT", (idx, r_h)
        if idx == 64:
            ch_at_l64 = copy.deepcopy(ch)
        all_term_hops.append({"checkpoint": env, "checkpoint_txid": txid, "log_id": lid, "gen_op": cur_gen_op})
        cur_gen_op = {"txid": txid, "vout": 1}
        prev_lid = lid
        prev_dr = sl.SMT_EMPTY_ROOT

    # Now create L_65 (seq=1 valid, seq=2 FRAUDULENT checkpoints_root!)
    l64_hop = all_term_hops[64]
    l65_gen_op = cur_gen_op
    lid65 = sl.compute_log_id(
        "main",
        MAIN_GENESIS,
        "notary",
        "id/notary",
        l_reg,
        l65_gen_op,
        predecessor_log_id=l64_hop["log_id"],
        predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    l65_cp1_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": MAIN_GENESIS,
        "genesis_seal_outpoint": l65_gen_op,
        "issuer": l_pin,
        "log_id": lid65,
        "network": "main",
        "next_log_policy": k_s["owner_pol"],
        "next_log_vout": 1,
        "predecessor_log_id": l64_hop["log_id"],
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "prev_log_outpoint": l65_gen_op,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    l65_cp1_env = sl.sign_envelope(l65_cp1_p, [k_n["sk"]])
    l65_cp1_sid = sl.checkpoint_state_id(l65_cp1_p)
    l65_cp1_tx = h32("c06a-l65-cp1")
    ch["txs"][l65_gen_op["txid"]]["outputs"]["1"]["spent_by_txid"] = l65_cp1_tx
    add_tx(
        ch,
        l65_cp1_tx,
        748900,
        {"1": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[w_input(ch, l65_gen_op["txid"], 1, key_info=k_s)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(l65_cp1_env)).hex(),
    )
    ch_l65_at_1 = copy.deepcopy(ch)

    # First verify: verify_log_checkpoint ADMITS L_65 seq=1 with predecessor_chain=[L_64] + journal(L_0..L_63)!
    pred_l64_only = [{"checkpoint": l64_hop["checkpoint"], "checkpoint_txid": l64_hop["checkpoint_txid"]}]
    j_admit = copy.deepcopy(j)
    r_admit = v.verify_log_checkpoint(l65_cp1_env, l65_cp1_tx, clean_ch(ch_l65_at_1), journal=j_admit, predecessor_chain=pred_l64_only)
    print(f"[POS-A0] verify_log_checkpoint(L_65, pred=[L_64], journal=L_0..L_63): verdict={r_admit.verdict}")
    assert r_admit.verdict == "ADMIT", r_admit

    # Operator commits Mode-1 fraud in L_65 seq=2 (forged checkpoints_root!)
    l65_cp2_p = {
        **l65_cp1_p,
        "checkpoints_root": "fa" * 32,  # FRAUDULENT checkpoints_root!
        "prev_checkpoint_id": l65_cp1_sid,
        "prev_log_outpoint": {"txid": l65_cp1_tx, "vout": 1},
        "seq": 2,
    }
    l65_cp2_env = sl.sign_envelope(l65_cp2_p, [k_n["sk"]])
    l65_cp2_tx = h32("c06a-l65-cp2-fraud")
    ch["txs"][l65_cp1_tx]["outputs"]["1"]["spent_by_txid"] = l65_cp2_tx
    add_tx(
        ch,
        l65_cp2_tx,
        748910,
        {"1": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[w_input(ch, l65_cp1_tx, 1, key_info=k_s)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(l65_cp2_env)).hex(),
    )

    base_fp = {
        "cp_next": l65_cp2_env,
        "cp_next_txid": l65_cp2_tx,
        "cp_prev": l65_cp1_env,
        "cp_prev_txid": l65_cp1_tx,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": MAIN_GENESIS,
        "genesis_seal_outpoint": l65_gen_op,
        "log_id": lid65,
        "network": "main",
        "peaks": [],
        "predecessor_log_id": l64_hop["log_id"],
        "role": "notary",
        "type": "seallink-log-fraud/1",
    }

    # Try ALL THREE possible ways to submit the fraud proof for L_65:
    r_f1 = v.verify_log_fraud({**base_fp, "predecessor_chain": pred_l64_only}, clean_ch(ch), journal=copy.deepcopy(j))
    r_f2 = v.verify_log_fraud(base_fp, clean_ch(ch), journal=copy.deepcopy(j))
    full_65 = [{"checkpoint": h["checkpoint"], "checkpoint_txid": h["checkpoint_txid"]} for h in reversed(all_term_hops)]
    r_f3 = v.verify_log_fraud({**base_fp, "predecessor_chain": full_65}, clean_ch(ch), journal=copy.deepcopy(j))
    print(f"[POS-A1] verify_log_fraud(L_65, pred=[L_64], journal):     verdict={r_f1.verdict}, refusal={r_f1.refusal_code}")
    print(f"[POS-A2] verify_log_fraud(L_65, pred=None, journal):       verdict={r_f2.verdict}, refusal={r_f2.refusal_code}")
    print(f"[POS-A3] verify_log_fraud(L_65, pred=all_65_hops, journal):verdict={r_f3.verdict}, refusal={r_f3.refusal_code}")
    assert r_f1.verdict == "REFUSE" and r_f1.refusal_code == "CHAIN_FRAME_INVALID", r_f1
    assert r_f2.verdict == "REFUSE" and r_f2.refusal_code == "CHAIN_FRAME_INVALID", r_f2
    assert r_f3.verdict == "REFUSE" and r_f3.refusal_code in ("CHAIN_FRAME_INVALID", "WIRE_MEMBER"), r_f3

    # Also verify that AFTER L_65 spends L_64:vout=1, L_64 CANNOT even be persisted retroactively!
    r_retro = v.verify_log_checkpoint(l64_hop["checkpoint"], l64_hop["checkpoint_txid"], clean_ch(ch), journal=copy.deepcopy(j))
    print(f"[POS-A4] Retroactive verify_log_checkpoint(L_64) after L_65 spends vout=1: verdict={r_retro.verdict}, refusal={r_retro.refusal_code}")
    assert r_retro.verdict == "REFUSE" and r_retro.refusal_code == "CHAIN_FRAME_INVALID", r_retro

    # NEGATIVE CONTROL A: If L_64 WAS persisted BEFORE L_65 spent vout=1 (so pred_chain_f is None), verify_log_fraud SUCCEEDS!
    j_with_64 = copy.deepcopy(j)
    assert v.verify_log_checkpoint(l64_hop["checkpoint"], l64_hop["checkpoint_txid"], clean_ch(ch_at_l64), journal=j_with_64).verdict == "ADMIT"
    r_neg_a = v.verify_log_fraud(base_fp, clean_ch(ch), journal=j_with_64)
    print(f"[NEG-A]  verify_log_fraud(L_65, pred=None, journal WITH L_64): verdict={r_neg_a.verdict}, cause={r_neg_a.details.get('closure_cause')}")
    assert r_neg_a.verdict == "ADMIT" and r_neg_a.details.get("closure_cause") == "LOG_COMPROMISED", r_neg_a


def test_part_b_long_log_fraud_immunization() -> None:
    ch = make_chain(tip_h=750500)
    k_o, k_n, k_s = kp("c06b-own"), kp("c06b-not"), kp("c06b-seal")
    l_reg = {"txid": h32("c06b-fu"), "vout": 0}
    l_pin = {"name": "id/notary", "owner_policy": k_o["owner_pol"], "registration": l_reg}
    add_name(ch, "id/notary", l_reg, k_o["owner_pol"], {"link": {"notary": k_n["xonly"]}}, first_h=748000, upd_h=748100)

    gen_tx = h32("c06b-gen")
    gen_op = {"txid": gen_tx, "vout": 0}
    add_tx(ch, gen_tx, 748500, {"0": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}})
    lid = sl.compute_log_id("main", MAIN_GENESIS, "notary", "id/notary", l_reg, gen_op)

    # Use max_total_0x14_steps=10 to demonstrate exact same ceiling behavior as default 16384
    v = make_verifier(max_total_0x14_steps=10)
    j = sv.FencedJournal(h32("c06b-j"), chain_scope=("main", MAIN_GENESIS))

    leaves: list[bytes] = []
    prev_tx, prev_vout, prev_sid = gen_tx, 0, None
    last_env, last_tx = None, ""
    peaks_at_12: list[str] = []

    # Advance honestly to seq = 12 (> max_total_0x14_steps=10) using stateful journal!
    for seq in range(1, 13):
        cr = sl.EMPTY_CHECKPOINTS_ROOT if seq == 1 else sl.rfc9162_mth(leaves).hex()
        p = {
            "batch_count": 0,
            "batch_root": sl.EMPTY_BATCH_ROOT,
            "checkpoints_root": cr,
            "cumulative_entries_count": 0,
            "denials_root": sl.SMT_EMPTY_ROOT,
            "genesis": MAIN_GENESIS,
            "genesis_seal_outpoint": gen_op,
            "issuer": l_pin,
            "log_id": lid,
            "network": "main",
            "next_log_policy": k_s["owner_pol"],
            "next_log_vout": 1,
            "prev_log_outpoint": {"txid": prev_tx, "vout": prev_vout},
            "role": "notary",
            "seq": seq,
            "terminal": False,
            "type": "seallink-log-checkpoint/1",
        }
        if prev_sid is not None:
            p["prev_checkpoint_id"] = prev_sid
        env = sl.sign_envelope(p, [k_n["sk"]])
        sid = sl.checkpoint_state_id(p)
        txid = h32(f"c06b-cp{seq}")
        ch["txs"][prev_tx]["outputs"][str(prev_vout)]["spent_by_txid"] = txid
        add_tx(
            ch,
            txid,
            748600 + seq * 5,
            {"1": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}},
            inputs=[w_input(ch, prev_tx, prev_vout, key_info=k_s)],
            opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(env)).hex(),
        )
        r = v.verify_log_checkpoint(env, txid, clean_ch(ch), journal=j)
        assert r.verdict == "ADMIT", (seq, r)
        leaves.append(sl.ckpt_leaf(seq, sid))
        prev_tx, prev_vout, prev_sid = txid, 1, sid
        last_env, last_tx = env, txid
        if seq == 12:
            peaks_at_12 = list(j.log_heads[lid]["checkpoints_peaks"])

    print(f"[POS-B0] Stateful verify_log_checkpoint ADMITTED seq=12 (> max_total_0x14_steps=10)")
    assert last_env is not None

    # Operator commits Mode-1 fraud at seq=13 (forged checkpoints_root!)
    cp13_p = {
        **last_env["payload"],
        "checkpoints_root": "be" * 32,
        "prev_checkpoint_id": prev_sid,
        "prev_log_outpoint": {"txid": last_tx, "vout": 1},
        "seq": 13,
    }
    cp13_env = sl.sign_envelope(cp13_p, [k_n["sk"]])
    cp13_tx = h32("c06b-cp13-fraud")
    ch["txs"][last_tx]["outputs"]["1"]["spent_by_txid"] = cp13_tx
    add_tx(
        ch,
        cp13_tx,
        748700,
        {"1": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[w_input(ch, last_tx, 1, key_info=k_s)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp13_env)).hex(),
    )
    fp_13 = {
        "cp_next": cp13_env,
        "cp_next_txid": cp13_tx,
        "cp_prev": last_env,
        "cp_prev_txid": last_tx,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": MAIN_GENESIS,
        "genesis_seal_outpoint": gen_op,
        "log_id": lid,
        "network": "main",
        "peaks": peaks_at_12,
        "role": "notary",
        "type": "seallink-log-fraud/1",
    }
    # POSITIVE CONTROL B: verify_log_fraud fails CHAIN_FRAME_INVALID even WITH stateful journal holding seq=12!
    r_fb = v.verify_log_fraud(fp_13, clean_ch(ch), journal=copy.deepcopy(j))
    print(f"[POS-B1] verify_log_fraud(seq=12->13, max_total_0x14_steps=10, WITH journal): verdict={r_fb.verdict}, refusal={r_fb.refusal_code}")
    assert r_fb.verdict == "REFUSE" and r_fb.refusal_code == "CHAIN_FRAME_INVALID", r_fb

    # NEGATIVE CONTROL B: Same exact fraud proof succeeds when step budget covers genesis walk (e.g. max_total_0x14_steps=64)
    v_big = make_verifier(max_total_0x14_steps=64)
    r_neg_b = v_big.verify_log_fraud(fp_13, clean_ch(ch), journal=copy.deepcopy(j))
    print(f"[NEG-B]  Same fraud proof with budget=64: verdict={r_neg_b.verdict}, cause={r_neg_b.details.get('closure_cause')}")
    assert r_neg_b.verdict == "ADMIT" and r_neg_b.details.get("closure_cause") == "LOG_COMPROMISED", r_neg_b


def main() -> int:
    test_part_a_65th_handover_fraud_immunization()
    test_part_b_long_log_fraud_immunization()
    print("SUCCESS: PoC 06 reproduced BOTH 65th+ handover and long-log fraud immunization bugs on draft.18.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
