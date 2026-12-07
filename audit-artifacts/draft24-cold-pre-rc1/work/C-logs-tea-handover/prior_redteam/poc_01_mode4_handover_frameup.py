#!/usr/bin/env python3
"""PoC for F-01: Mode 4 Terminal Handover Frame-Up (H4-02(2) Class I BLOCKER)
and Class II Spec-vs-Code Controls (H4-02(1), H4-02(3) HIGH).

Demonstrates:
  1. H4-02(2) [Class I BLOCKER] (SPEC-05:225; seallink_verifier.py:12304-12307):
     An honest terminated log L1 (seq=5, terminal=True, handover_next_vout=1,
     handover_next_policy=k_h2) can be permanently framed as LOG_COMPROMISED by
     a party holding ONLY the handover seal key k_h2 (zero access to L1's
     link.notary signing key). Spending (T_ho_term, 1) with 0x14 committing the
     public bytes of cp_ho_term (or arbitrary bytes) and submitting Mode 4 raw
     fraud returns ADMIT LOG_COMPROMISED for L1 and permanently breaks
     verification of historical L1 checkpoints (cp_1 -> REFUSE LOG_COMPROMISED).
  2. H4-02(1) [Class II HIGH] Negative control (SPEC-05:221,225 vs
     seallink_verifier.py:12211): Permanent-EOL P2A spend is refused
     (CHAIN_FRAME_INVALID) in Python, unlike literal SPEC-05 ordering.
  3. H4-02(3) [Class II HIGH] Negative control (SPEC-05:221,227 vs
     seallink_verifier.py:11505-11523,12345-12390): Honest handover L1 -> L2
     cannot be falsely convicted under any of the 4 Mode 4 variants
     (raw/struct x L1/L2 -> CHAIN_FRAME_INVALID).
"""

from pathlib import Path
import copy
import sys

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"


def h32(s: str) -> str:
    return sl.sha256(s.encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk:{h}")


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    pk33 = sl.compressed_pubkey(sk)
    pol = {"kind": "key", "pk": pk33}
    return {
        "sk": sk,
        "xonly": sl.xonly_pubkey(sk),
        "pk33": pk33,
        "pol": pol,
        "spk": sl.compile_script_policy(pol)[0].hex(),
    }


def make_chain(genesis: str, tip_h: int = 750000, now: int = 1770000000) -> dict:
    blks = {bh(h): h for h in range(tip_h - 500, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 500, tip_h + 1)}
    fk = kp("f01-funder")
    ftx = h32("f01-fund-tx")
    return {
        "network": "main",
        "genesis": genesis,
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
        "block_times": btimes,
        "names": {},
        "txs": {
            ftx: {
                "block_hash": bh(tip_h - 400),
                "block_time": btimes[str(tip_h - 400)],
                "confirmed_height": tip_h - 400,
                "outputs": {"0": {"script_pubkey_hex": fk["spk"], "value_sat": 1000000}},
            }
        },
        "_ftx": ftx,
        "_fk": fk,
    }


def winp(ch: dict, prev_txid: str = None, prev_vout: int = 0, key: dict = None, sighash: int = 0x01) -> dict:
    ptx = prev_txid or ch["_ftx"]
    ki = key or ch["_fk"]
    return sv.make_segwit_input(
        ptx, prev_vout, sighash=sighash, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["spk"]
    )


def add_tx(ch: dict, txid: str, h: int, outputs: dict, inputs: list = None, opreturn_hex: str = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [winp(ch)],
        "outputs": outs,
    }


def clean(ch: dict) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def add_name(ch: dict, name: str, reg: dict, owner_k: dict, val_obj: dict, first_h: int = 749600, upd_h: int = 749610) -> dict:
    rec = sv.make_name_history(name, reg, owner_k["pol"], val_obj, first_height=first_h, update_height=upd_h)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def main() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    GEN = v.pinned_genesis

    ch = make_chain(GEN)
    ko, kn1, ks = kp("f01-owner"), kp("f01-notary-l1"), kp("f01-seal-l1")
    reg = {"txid": h32("f01-reg"), "vout": 0}
    add_name(ch, "id/log1", reg, ko, {"link": {"notary": kn1["xonly"]}})
    iss_pin = {
        "name": "id/log1",
        "owner_policy": ko["pol"],
        "registration": reg,
        "role_policy": {"m": 1, "pks": [kn1["xonly"]]},
    }
    gen_tx = h32("f01-gen")
    add_tx(ch, gen_tx, 749650, {"0": {"script_pubkey_hex": ks["spk"], "value_sat": 1000}})
    gen_op = {"txid": gen_tx, "vout": 0}
    lid = sl.compute_log_id("main", GEN, "notary", "id/log1", reg, gen_op)

    # Build honest L1 checkpoints seq 1..4
    cps, txids, leaves = [], [], []
    prev_op = gen_op
    prev_sid = None
    for seq in range(1, 5):
        croot = sl.EMPTY_CHECKPOINTS_ROOT if seq == 1 else sl.rfc9162_mth(leaves).hex()
        p = {
            "batch_count": 0,
            "batch_root": sl.EMPTY_BATCH_ROOT,
            "checkpoints_root": croot,
            "cumulative_entries_count": 0,
            "denials_root": sl.SMT_EMPTY_ROOT,
            "genesis": GEN,
            "genesis_seal_outpoint": gen_op,
            "issuer": iss_pin,
            "log_id": lid,
            "network": "main",
            "next_log_policy": ks["pol"],
            "next_log_vout": 1,
            "prev_log_outpoint": prev_op,
            "role": "notary",
            "seq": seq,
            "terminal": False,
            "type": "seallink-log-checkpoint/1",
        }
        if seq >= 2:
            p["prev_checkpoint_id"] = prev_sid
        env = sl.sign_envelope(p, [kn1["sk"]])
        tid = h32(f"f01-cp-{seq}")
        ch["txs"][prev_op["txid"]]["outputs"][str(prev_op["vout"])]["spent_by_txid"] = tid
        add_tx(
            ch,
            tid,
            749660 + seq,
            {"1": {"script_pubkey_hex": ks["spk"], "value_sat": 1000}},
            inputs=[winp(ch, prev_op["txid"], prev_op["vout"], key=ks)],
            opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(env)).hex(),
        )
        cps.append(env)
        txids.append(tid)
        prev_sid = sl.checkpoint_state_id(p)
        leaves.append(sl.ckpt_leaf(seq, prev_sid))
        prev_op = {"txid": tid, "vout": 1}

    # --- (a) H4-02(2) Class I BLOCKER: Handover keyholder frames honest terminated L1 ---
    k_h2 = kp("f01-handover-seal-only")
    ch_ho = copy.deepcopy(ch)
    p_ho_term = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth(leaves).hex(),
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": gen_op,
        "handover_next_policy": k_h2["pol"],
        "handover_next_vout": 1,
        "issuer": iss_pin,
        "log_id": lid,
        "network": "main",
        "prev_checkpoint_id": prev_sid,
        "prev_log_outpoint": prev_op,
        "role": "notary",
        "seq": 5,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    cp_ho_term = sl.sign_envelope(p_ho_term, [kn1["sk"]])
    t_ho_term = h32("f01-ho-term")
    ch_ho["txs"][prev_op["txid"]]["outputs"]["1"]["spent_by_txid"] = t_ho_term
    add_tx(
        ch_ho,
        t_ho_term,
        749670,
        {"1": {"script_pubkey_hex": k_h2["spk"], "value_sat": 1000}},
        inputs=[winp(ch_ho, prev_op["txid"], 1, key=ks)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_ho_term)).hex(),
    )

    # Baseline check: before the frame-up, historical L1 cp_1 is valid (ADMIT).
    j_pre = sv.FencedJournal(h32("j-pre"), chain_scope=("main", GEN))
    r_pre = v.verify_log_checkpoint(cps[0], txids[0], clean(ch_ho), journal=j_pre, is_head=False)
    assert r_pre.verdict == "ADMIT", f"Baseline cp_1 should ADMIT, got {r_pre}"

    # Attacker holds ONLY k_h2 (never touches kn1["sk"]) and replays public cp_ho_term bytes.
    t_frame = h32("f01-frame-l1")
    ch_ho["txs"][t_ho_term]["outputs"]["1"]["spent_by_txid"] = t_frame
    add_tx(
        ch_ho,
        t_frame,
        749675,
        {},
        inputs=[winp(ch_ho, t_ho_term, 1, key=k_h2)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_ho_term)).hex(),
    )
    f_frame_l1 = {
        "cp_next_raw_hex": sl.jcs_encode(cp_ho_term).hex(),
        "cp_next_txid": t_frame,
        "cp_prev": cp_ho_term,
        "cp_prev_txid": t_ho_term,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": GEN,
        "genesis_seal_outpoint": gen_op,
        "log_id": lid,
        "network": "main",
        "role": "notary",
        "type": "seallink-log-fraud/1",
    }
    j_frame = sv.FencedJournal(h32("j-frame"), chain_scope=("main", GEN))
    r_frame = v.verify_log_fraud(f_frame_l1, clean(ch_ho), journal=j_frame)
    print(f"H4-02(2) Handover keyholder frames honest L1: {r_frame.verdict} {r_frame.refusal_code} {r_frame.details}")
    assert r_frame.verdict == "ADMIT", f"Expected ADMIT on frame-up, got {r_frame}"
    assert r_frame.details.get("closure_cause") == "LOG_COMPROMISED"
    assert r_frame.details.get("log_id") == lid
    assert j_frame.lookup_closure({"log_id": lid, "role": "notary", "subject_kind": "log"}) is not None

    # Historical L1 checkpoint cp_1 is now permanently destroyed against the journal.
    r_l1_dead = v.verify_log_checkpoint(cps[0], txids[0], clean(ch_ho), journal=j_frame, is_head=False)
    print(f"H4-02(2) Historical L1 cp_1 after frame-up: {r_l1_dead.verdict} {r_l1_dead.refusal_code}")
    assert r_l1_dead.verdict == "REFUSE" and r_l1_dead.refusal_code == "LOG_COMPROMISED", r_l1_dead

    # --- (b) Class II negative control: H4-02(1) Permanent-EOL P2A spend defended in Python ---
    ch_eol = copy.deepcopy(ch)
    p_eol = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth(leaves).hex(),
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": gen_op,
        "issuer": iss_pin,
        "log_id": lid,
        "network": "main",
        "prev_checkpoint_id": prev_sid,
        "prev_log_outpoint": prev_op,
        "role": "notary",
        "seq": 5,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    cp_eol = sl.sign_envelope(p_eol, [kn1["sk"]])
    t_eol = h32("f01-eol")
    ch_eol["txs"][prev_op["txid"]]["outputs"]["1"]["spent_by_txid"] = t_eol
    add_tx(
        ch_eol,
        t_eol,
        749670,
        {"1": {"script_pubkey_hex": "51024e73", "value_sat": 240}},  # P2A anyone-can-spend
        inputs=[winp(ch_eol, prev_op["txid"], 1, key=ks)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_eol)).hex(),
    )
    t_p2a_atk = h32("f01-p2a-atk")
    ch_eol["txs"][t_eol]["outputs"]["1"]["spent_by_txid"] = t_p2a_atk
    add_tx(
        ch_eol,
        t_p2a_atk,
        749675,
        {},
        inputs=[winp(ch_eol, t_eol, 1, key=ks)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_eol)).hex(),
    )
    f_p2a_raw = {
        "cp_next_raw_hex": sl.jcs_encode(cp_eol).hex(),
        "cp_next_txid": t_p2a_atk,
        "cp_prev": cp_eol,
        "cp_prev_txid": t_eol,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": GEN,
        "genesis_seal_outpoint": gen_op,
        "log_id": lid,
        "network": "main",
        "role": "notary",
        "type": "seallink-log-fraud/1",
    }
    r_p2a = v.verify_log_fraud(f_p2a_raw, clean(ch_eol))
    print(f"H4-02(1) Neg ctrl permanent-EOL P2A spend: {r_p2a.verdict} {r_p2a.refusal_code}")
    assert r_p2a.verdict == "REFUSE" and r_p2a.refusal_code == "CHAIN_FRAME_INVALID", r_p2a

    # --- (c) Class II negative control: H4-02(3) Honest handover L1 -> L2 defended in Python ---
    ch_hon_ho = copy.deepcopy(ch)
    ch_hon_ho["txs"][prev_op["txid"]]["outputs"]["1"]["spent_by_txid"] = t_ho_term
    add_tx(
        ch_hon_ho,
        t_ho_term,
        749670,
        {"1": {"script_pubkey_hex": k_h2["spk"], "value_sat": 1000}},
        inputs=[winp(ch_hon_ho, prev_op["txid"], 1, key=ks)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_ho_term)).hex(),
    )
    l2_gen = {"txid": t_ho_term, "vout": 1}
    l2_id = sl.compute_log_id(
        "main",
        GEN,
        "notary",
        "id/log1",
        reg,
        l2_gen,
        predecessor_log_id=lid,
        predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    p_l2_1 = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": l2_gen,
        "issuer": iss_pin,
        "log_id": l2_id,
        "network": "main",
        "next_log_policy": k_h2["pol"],
        "next_log_vout": 1,
        "predecessor_log_id": lid,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "prev_log_outpoint": l2_gen,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l2_1 = sl.sign_envelope(p_l2_1, [kn1["sk"]])
    t_l2_1 = h32("f01-l2-1")
    ch_hon_ho["txs"][t_ho_term]["outputs"]["1"]["spent_by_txid"] = t_l2_1
    add_tx(
        ch_hon_ho,
        t_l2_1,
        749675,
        {"1": {"script_pubkey_hex": k_h2["spk"], "value_sat": 1000}},
        inputs=[winp(ch_hon_ho, t_ho_term, 1, key=k_h2)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_l2_1)).hex(),
    )
    honest_ho_cases = [
        (
            "raw(L1)",
            {
                "cp_next_raw_hex": sl.jcs_encode(cp_l2_1).hex(),
                "cp_next_txid": t_l2_1,
                "cp_prev": cp_ho_term,
                "cp_prev_txid": t_ho_term,
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GEN,
                "genesis_seal_outpoint": gen_op,
                "log_id": lid,
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        ),
        (
            "raw(L2)",
            {
                "cp_next_raw_hex": sl.jcs_encode(cp_l2_1).hex(),
                "cp_next_txid": t_l2_1,
                "cp_prev": cp_ho_term,
                "cp_prev_txid": t_ho_term,
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GEN,
                "genesis_seal_outpoint": l2_gen,
                "log_id": l2_id,
                "network": "main",
                "predecessor_log_id": lid,
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        ),
        (
            "struct(L1)",
            {
                "cp_next": cp_l2_1,
                "cp_next_txid": t_l2_1,
                "cp_prev": cp_ho_term,
                "cp_prev_txid": t_ho_term,
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GEN,
                "genesis_seal_outpoint": gen_op,
                "log_id": lid,
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        ),
        (
            "struct(L2)",
            {
                "cp_next": cp_l2_1,
                "cp_next_txid": t_l2_1,
                "cp_prev": cp_ho_term,
                "cp_prev_txid": t_ho_term,
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GEN,
                "genesis_seal_outpoint": l2_gen,
                "log_id": l2_id,
                "network": "main",
                "predecessor_log_id": lid,
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
        ),
    ]
    for label, fraud_obj in honest_ho_cases:
        res = v.verify_log_fraud(fraud_obj, clean(ch_hon_ho))
        print(f"H4-02(3) Neg ctrl honest handover {label}: {res.verdict} {res.refusal_code}")
        assert res.verdict == "REFUSE" and res.refusal_code == "CHAIN_FRAME_INVALID", (label, res)

    print("PASS: poc_01_mode4_handover_frameup")


if __name__ == "__main__":
    main()
