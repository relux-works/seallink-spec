#!/usr/bin/env python3
"""PoC for F-36: Cold-Start peaks==[] History Rewrite & Unconditional seq > max_seq Monotonicity
(H4-01 + H4-04 Class II HIGH).

Demonstrates:
  1. H4-01 [Class II HIGH] (SPEC-05:194 vs seallink_verifier.py:11138-11157):
     When FencedJournal cold-starts at seq = 4 (popcount(3) == 2, so persisted
     checkpoints_peaks == []), a forged cp_5 rewriting leaf C_3 -> C_FAKE_3
     passes RFC 9162 consistency_proof(3, 4) (exploiting literal SPEC-05:194,
     which omits head_inclusion_proof for seq == max_seq + 1). Python defends
     this via need_catchup requiring head_inclusion_proof (REFUSE
     CHAIN_FRAME_INVALID), causing an interop break where an honest cp_5
     carrying only head_consistency_proof per SPEC-05:194 also fails
     (REFUSE CHAIN_FRAME_INVALID), while honest cp_5 with BOTH proofs ADMITs.
  2. H4-04 [Class II HIGH + Class I LOW direct API] (SPEC-05:189,199;
     seallink_verifier.py:11073 vs internal bypasses L10231,11589,12611):
     With journal at max_seq = 4, direct verify_log_checkpoint(cp_2, ...,
     is_head=False) refuses CHAIN_FRAME_INVALID (unconditional seq > max_seq),
     while internal verify_log_fraud over seq 2 -> 3 bypasses via private
     kwargs and returns ADMIT (LOG_COMPROMISED). Negative control: direct
     verify_log_checkpoint(cp_2, ..., is_head=False) on a fresh journal ADMITs.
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
    fk = kp("f36-funder")
    ftx = h32("f36-fund-tx")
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

    # ==================== PART 1: H4-01 Cold-start peaks == [] at seq = 4 ====================
    ch = make_chain(GEN)
    ko, kn1, ks = kp("f36-o"), kp("f36-n1"), kp("f36-s")
    reg = {"txid": h32("f36-reg"), "vout": 0}
    add_name(ch, "id/log36", reg, ko, {"link": {"notary": kn1["xonly"]}})
    iss_pin = {
        "name": "id/log36",
        "owner_policy": ko["pol"],
        "registration": reg,
        "role_policy": {"m": 1, "pks": [kn1["xonly"]]},
    }
    gen_tx = h32("f36-gen")
    add_tx(ch, gen_tx, 749650, {"0": {"script_pubkey_hex": ks["spk"], "value_sat": 1000}})
    gen_op = {"txid": gen_tx, "vout": 0}
    lid = sl.compute_log_id("main", GEN, "notary", "id/log36", reg, gen_op)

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
        tid = h32(f"f36-cp-{seq}")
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

    j401 = sv.FencedJournal(h32("j401"), chain_scope=("main", GEN))
    r4 = v.verify_log_checkpoint(cps[3], txids[3], clean(ch), journal=j401)
    assert r4.verdict == "ADMIT", r4
    assert j401.log_heads[lid]["checkpoints_peaks"] == [], j401.log_heads[lid]

    # Forged cp_5 rewrites leaf C_3 (seq=4 leaf at index 3) -> C_FAKE_3
    fake_leaves = leaves[:3] + [sl.ckpt_leaf(4, h32("FORGED-SID-4"))]
    p5_fake = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth(fake_leaves).hex(),
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": gen_op,
        "issuer": iss_pin,
        "log_id": lid,
        "network": "main",
        "next_log_policy": ks["pol"],
        "next_log_vout": 1,
        "prev_checkpoint_id": prev_sid,
        "prev_log_outpoint": prev_op,
        "role": "notary",
        "seq": 5,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp5_fake = sl.sign_envelope(p5_fake, [kn1["sk"]])
    t5_fake = h32("f36-cp5-fake")
    ch_fake = copy.deepcopy(ch)
    ch_fake["txs"][prev_op["txid"]]["outputs"]["1"]["spent_by_txid"] = t5_fake
    add_tx(
        ch_fake,
        t5_fake,
        749665,
        {"1": {"script_pubkey_hex": ks["spk"], "value_sat": 1000}},
        inputs=[winp(ch_fake, prev_op["txid"], 1, key=ks)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp5_fake)).hex(),
    )
    cproof_3_4 = sl.rfc9162_consistency_proof(fake_leaves, 3, 4)
    # Key SPEC-05:194 vulnerability: forged checkpoints_root passes RFC 9162 consistency_proof(3, 4)!
    assert sl.rfc9162_verify_consistency(
        3, 4, cps[3]["payload"]["checkpoints_root"], p5_fake["checkpoints_root"], cproof_3_4["hashes"]
    ), "Forged cp_5 MUST satisfy RFC 9162 consistency_proof(3, 4)"
    assert p5_fake["checkpoints_root"] != sl.rfc9162_mth(leaves).hex()

    # Defended in Python via need_catchup requiring head_inclusion_proof
    r5_fake = v.verify_log_checkpoint(
        cp5_fake, t5_fake, clean(ch_fake), journal=copy.deepcopy(j401), head_consistency_proof=cproof_3_4
    )
    # Honest cp_5 with ONLY head_consistency_proof per literal SPEC-05:194 ALSO fails in Python
    p5_hon = {**p5_fake, "checkpoints_root": sl.rfc9162_mth(leaves).hex()}
    cp5_hon = sl.sign_envelope(p5_hon, [kn1["sk"]])
    t5_hon = h32("f36-cp5-hon")
    ch_hon = copy.deepcopy(ch)
    ch_hon["txs"][prev_op["txid"]]["outputs"]["1"]["spent_by_txid"] = t5_hon
    add_tx(
        ch_hon,
        t5_hon,
        749665,
        {"1": {"script_pubkey_hex": ks["spk"], "value_sat": 1000}},
        inputs=[winp(ch_hon, prev_op["txid"], 1, key=ks)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp5_hon)).hex(),
    )
    cproof_hon = sl.rfc9162_consistency_proof(leaves, 3, 4)
    iproof_hon = sl.rfc9162_inclusion_proof(leaves, 3)
    r5_hon_cons_only = v.verify_log_checkpoint(
        cp5_hon, t5_hon, clean(ch_hon), journal=copy.deepcopy(j401), head_consistency_proof=cproof_hon
    )
    r5_hon_both = v.verify_log_checkpoint(
        cp5_hon,
        t5_hon,
        clean(ch_hon),
        journal=copy.deepcopy(j401),
        head_consistency_proof=cproof_hon,
        head_inclusion_proof=iproof_hon,
    )
    print(f"H4-01 forged cp_5 (consistency_proof(3,4) valid, Python need_catchup): {r5_fake.verdict} {r5_fake.refusal_code}")
    print(f"H4-01 honest cp_5 (SPEC-05:194 cons-only interop break):               {r5_hon_cons_only.verdict} {r5_hon_cons_only.refusal_code}")
    print(f"H4-01 neg ctrl honest cp_5 (cons + inc proofs):                        {r5_hon_both.verdict} {r5_hon_both.refusal_code}")
    assert r5_fake.verdict == "REFUSE" and r5_fake.refusal_code == "CHAIN_FRAME_INVALID", r5_fake
    assert r5_hon_cons_only.verdict == "REFUSE" and r5_hon_cons_only.refusal_code == "CHAIN_FRAME_INVALID", r5_hon_cons_only
    assert r5_hon_both.verdict == "ADMIT", r5_hon_both

    # ==================== PART 2: H4-04 Unconditional seq > max_seq check ====================
    # Direct API call on cp_2 (is_head=False) when journal is already at max_seq=4 -> REFUSE CHAIN_FRAME_INVALID
    r404_direct = v.verify_log_checkpoint(cps[1], txids[1], clean(ch), journal=copy.deepcopy(j401), is_head=False)
    # Negative control: same cp_2 on a fresh journal ADMITs
    j_fresh = sv.FencedJournal(h32("j-fresh"), chain_scope=("main", GEN))
    r404_fresh = v.verify_log_checkpoint(cps[1], txids[1], clean(ch), journal=j_fresh, is_head=False)

    # Internal verify_log_fraud over seq 2 -> 3 with journal@seq4 bypasses via private kwargs -> ADMIT
    ch404 = make_chain(GEN)
    add_name(ch404, "id/log36", reg, ko, {"link": {"notary": kn1["xonly"]}})
    add_tx(ch404, gen_tx, 749650, {"0": {"script_pubkey_hex": ks["spk"], "value_sat": 1000}})
    c4_cps, c4_tids, c4_lvs = [], [], []
    po4, psid4 = gen_op, None
    for sq in range(1, 5):
        cr4 = sl.EMPTY_CHECKPOINTS_ROOT if sq == 1 else sl.rfc9162_mth(c4_lvs).hex()
        p4 = {
            "batch_count": 0,
            "batch_root": sl.EMPTY_BATCH_ROOT,
            "checkpoints_root": cr4,
            "cumulative_entries_count": 99 if sq == 3 else 0,  # fraud at seq 2 -> 3
            "denials_root": sl.SMT_EMPTY_ROOT,
            "genesis": GEN,
            "genesis_seal_outpoint": gen_op,
            "issuer": iss_pin,
            "log_id": lid,
            "network": "main",
            "next_log_policy": ks["pol"],
            "next_log_vout": 1,
            "prev_log_outpoint": po4,
            "role": "notary",
            "seq": sq,
            "terminal": False,
            "type": "seallink-log-checkpoint/1",
        }
        if sq >= 2:
            p4["prev_checkpoint_id"] = psid4
        e4 = sl.sign_envelope(p4, [kn1["sk"]])
        t4 = h32(f"f36-404-cp-{sq}")
        ch404["txs"][po4["txid"]]["outputs"][str(po4["vout"])]["spent_by_txid"] = t4
        add_tx(
            ch404,
            t4,
            749660 + sq,
            {"1": {"script_pubkey_hex": ks["spk"], "value_sat": 1000}},
            inputs=[winp(ch404, po4["txid"], po4["vout"], key=ks)],
            opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(e4)).hex(),
        )
        c4_cps.append(e4)
        c4_tids.append(t4)
        psid4 = sl.checkpoint_state_id(p4)
        c4_lvs.append(sl.ckpt_leaf(sq, psid4))
        po4 = {"txid": t4, "vout": 1}

    j404 = sv.FencedJournal(h32("j404"), chain_scope=("main", GEN))
    assert v.verify_log_checkpoint(c4_cps[3], c4_tids[3], clean(ch404), journal=j404).verdict == "ADMIT"
    f404 = {
        "cp_next": c4_cps[2],
        "cp_next_txid": c4_tids[2],
        "cp_prev": c4_cps[1],
        "cp_prev_txid": c4_tids[1],
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": GEN,
        "genesis_seal_outpoint": gen_op,
        "log_id": lid,
        "network": "main",
        "role": "notary",
        "type": "seallink-log-fraud/1",
    }
    r404_fraud = v.verify_log_fraud(f404, clean(ch404), journal=j404)
    print(f"H4-04 direct verify_log_checkpoint(cp_2, is_head=False, journal@seq4): {r404_direct.verdict} {r404_direct.refusal_code}")
    print(f"H4-04 neg ctrl verify_log_checkpoint(cp_2, is_head=False, fresh j):    {r404_fresh.verdict} {r404_fresh.refusal_code}")
    print(f"H4-04 internal verify_log_fraud(seq 2->3, journal@seq4):               {r404_fraud.verdict} {r404_fraud.refusal_code}")
    assert r404_direct.verdict == "REFUSE" and r404_direct.refusal_code == "CHAIN_FRAME_INVALID", r404_direct
    assert r404_fresh.verdict == "ADMIT", r404_fresh
    assert r404_fraud.verdict == "ADMIT" and r404_fraud.details.get("closure_cause") == "LOG_COMPROMISED", r404_fraud

    print("PASS: poc_36_log_peaks_rewrite_and_seq_monotonicity")


if __name__ == "__main__":
    main()
