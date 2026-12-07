#!/usr/bin/env python3
"""PoC for F-22: Log Fraud 0x0b Smuggling Dead Zone & Same-Block Honest-Log False Conviction
(H4-03(1, 2) Class I HIGH).

Demonstrates:
  1. H4-03(1) [Class I HIGH] (SPEC-05:218(iv); seallink_verifier.py:11776-11801):
     Retired + 0x0b-broken K1 smuggling dead zone. cp_a confirms at 749660
     under K1; K1 -> K2 rotation plus 0x0b(notary, K1, h_c=749665) confirms at
     749670; dishonest cp_b at h_intro=749680 smuggles rec3b signed by retired/
     broken K1. Live verification at 749680 rejects rec3b (WIRE_SIGNATURE), yet
     verify_log_fraud returns REFUSE CHAIN_FRAME_INVALID both WITHOUT and WITH
     rec_b_inclusion proving h_intro = 749680 > h_c.
     Negative control: smuggling a record signed by an unrelated unauthorized
     key K_unauth returns ADMIT LOG_COMPROMISED.
  2. H4-03(2) [Class I HIGH] (SPEC-05:218(iii); seallink_verifier.py:3667):
     Same-block 0x0b (inc_h == h_intro = 749660) falsely convicts an honest log
     as ADMIT LOG_COMPROMISED, permanently killing all pre-compromise history.
     Negative control: moving the identical 0x0b confirmation to inc_h =
     h_intro + 1 (749661) returns REFUSE CHAIN_FRAME_INVALID.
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
    fk = kp("f22-funder")
    ftx = h32("f22-fund-tx")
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


def add_name(
    ch: dict,
    name: str,
    reg: dict,
    owner_k: dict,
    val_obj: dict,
    first_h: int = 749600,
    upd_h: int = 749610,
    extra: list = None,
) -> dict:
    rec = sv.make_name_history(
        name, reg, owner_k["pol"], val_obj, first_height=first_h, update_height=upd_h, extra_updates=extra
    )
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
    dk3 = "target:" + h32("f22-tgt") + "|*"

    # ==================== PART 1: H4-03(1) Retired + 0x0b-broken K1 smuggling dead zone ====================
    ch3 = make_chain(GEN)
    ko3, k1, k2, ks3 = kp("f22-o"), kp("f22-k1"), kp("f22-k2"), kp("f22-s")
    reg3 = {"txid": h32("f22-reg"), "vout": 0}
    iss3_k1 = {"name": "id/log3", "owner_policy": ko3["pol"], "registration": reg3, "role_policy": {"m": 1, "pks": [k1["xonly"]]}}
    iss3_k2 = {"name": "id/log3", "owner_policy": ko3["pol"], "registration": reg3, "role_policy": {"m": 1, "pks": [k2["xonly"]]}}
    rec3_init = add_name(ch3, "id/log3", reg3, ko3, {"link": {"notary": k1["xonly"]}}, first_h=749600, upd_h=749610)
    u1_tx = rec3_init["updates"][1]["txid"]
    brk_payload = {
        "compromised_policy": {"m": 1, "pks": [k1["xonly"]]},
        "genesis": GEN,
        "h_c": 749665,
        "issuer": {"name": "id/log3", "registration": reg3},
        "name_input": {"txid": u1_tx, "vout": 0},
        "role": "notary",
        "type": "seallink-credential-break/1",
    }
    brk_frame = sl.encode_opreturn(0x0b, sl.signing_digest(brk_payload).hex(), h_c=749665).hex()
    add_name(
        ch3,
        "id/log3",
        reg3,
        ko3,
        {"link": {"notary": k1["xonly"]}},
        first_h=749600,
        upd_h=749610,
        extra=[
            {
                "txid": h32("f22-rot"),
                "confirmed_height": 749670,
                "value": {"link": {"notary": k2["xonly"]}},
                "opreturn_hex": brk_frame,
            },
        ],
    )
    g3_tx = h32("f22-gen")
    add_tx(ch3, g3_tx, 749650, {"0": {"script_pubkey_hex": ks3["spk"], "value_sat": 1000}})
    g3_op = {"txid": g3_tx, "vout": 0}
    lid3 = sl.compute_log_id("main", GEN, "notary", "id/log3", reg3, g3_op)
    p3a = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": g3_op,
        "issuer": iss3_k1,
        "log_id": lid3,
        "network": "main",
        "next_log_policy": ks3["pol"],
        "next_log_vout": 1,
        "prev_log_outpoint": g3_op,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp3a = sl.sign_envelope(p3a, [k1["sk"]])
    t3a = h32("f22-cpa")
    ch3["txs"][g3_tx]["outputs"]["0"]["spent_by_txid"] = t3a
    add_tx(
        ch3,
        t3a,
        749660,
        {"1": {"script_pubkey_hex": ks3["spk"], "value_sat": 1000}},
        inputs=[winp(ch3, g3_tx, 0, key=ks3)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp3a)).hex(),
    )

    # Dishonest cp_b at h_intro = 749680 (> h_c = 749665) smuggles rec3b signed by retired + 0x0b-broken K1.
    rec3b = sl.sign_envelope(
        {
            "denial_key": dk3,
            "genesis": GEN,
            "issued_at": ch3["now"],
            "issuer": iss3_k1,
            "log_id": lid3,
            "network": "main",
            "reason_code": "malware",
            "role": "notary",
            "state_seq": 1,
            "type": "seallink-log-revocation/1",
        },
        [k1["sk"]],
    )
    rec3b_ca = sl.content_addr(rec3b)
    dr3b = sl.smt_root({dk3: rec3b_ca})
    b3b_leaf = sl.log_entry_digest(0x02, rec3b_ca)
    b3b_root, b3b_proofs = sl.build_log_batch_root([b3b_leaf])
    sid3a = sl.checkpoint_state_id(p3a)
    p3b = {
        "batch_count": 1,
        "batch_root": b3b_root,
        "checkpoints_root": sl.ckpt_leaf(1, sid3a).hex(),
        "cumulative_entries_count": 1,
        "denials_root": dr3b,
        "genesis": GEN,
        "genesis_seal_outpoint": g3_op,
        "issuer": iss3_k2,
        "log_id": lid3,
        "network": "main",
        "next_log_policy": ks3["pol"],
        "next_log_vout": 1,
        "prev_checkpoint_id": sid3a,
        "prev_log_outpoint": {"txid": t3a, "vout": 1},
        "role": "notary",
        "seq": 2,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp3b = sl.sign_envelope(p3b, [k2["sk"]])
    t3b = h32("f22-cpb")
    ch3["txs"][t3a]["outputs"]["1"]["spent_by_txid"] = t3b
    add_tx(
        ch3,
        t3b,
        749680,
        {"1": {"script_pubkey_hex": ks3["spk"], "value_sat": 1000}},
        inputs=[winp(ch3, t3a, 1, key=ks3)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp3b)).hex(),
    )
    f3_no_inc = {
        "cp_a": cp3a,
        "cp_a_txid": t3a,
        "cp_b": cp3b,
        "cp_b_txid": t3b,
        "fraud_mode": "illegal_reversion",
        "genesis": GEN,
        "genesis_seal_outpoint": g3_op,
        "log_id": lid3,
        "network": "main",
        "rec_b": rec3b,
        "role": "notary",
        "smt_proof_a": sl.smt_prove({}, dk3),
        "smt_proof_b": sl.smt_prove({dk3: rec3b_ca}, dk3),
        "type": "seallink-log-fraud/1",
    }
    f3_with_inc = {
        **f3_no_inc,
        "rec_b_inclusion": {"batch_proof": b3b_proofs[b3b_leaf], "checkpoint": cp3b, "checkpoint_txid": t3b},
    }

    r3_live = v.verify_issuer_role_at_height(iss3_k1, rec3b, "notary", 749680, clean(ch3))
    r3_no_inc = v.verify_log_fraud(f3_no_inc, clean(ch3))
    r3_with_inc = v.verify_log_fraud(f3_with_inc, clean(ch3))
    print(f"H4-03(1) live verify_issuer_role_at_height(h=749680): {r3_live}")
    print(f"H4-03(1) verify_log_fraud (without rec_b_inclusion): {r3_no_inc.verdict} {r3_no_inc.refusal_code}")
    print(f"H4-03(1) verify_log_fraud (with rec_b_inclusion):    {r3_with_inc.verdict} {r3_with_inc.refusal_code}")
    assert r3_live == "WIRE_SIGNATURE", f"Expected live refusal WIRE_SIGNATURE, got {r3_live}"
    assert r3_no_inc.verdict == "REFUSE" and r3_no_inc.refusal_code == "CHAIN_FRAME_INVALID", r3_no_inc
    assert r3_with_inc.verdict == "REFUSE" and r3_with_inc.refusal_code == "CHAIN_FRAME_INVALID", r3_with_inc

    # Negative control for H4-03(1): smuggling a record signed by an unauthorized key IS caught as fraud.
    k_unauth = kp("f22-unauth")
    rec3_unauth = sl.sign_envelope(
        {
            "denial_key": dk3,
            "genesis": GEN,
            "issued_at": ch3["now"],
            "issuer": iss3_k2,
            "log_id": lid3,
            "network": "main",
            "reason_code": "malware",
            "role": "notary",
            "state_seq": 1,
            "type": "seallink-log-revocation/1",
        },
        [k_unauth["sk"]],
    )
    rec3_unauth_ca = sl.content_addr(rec3_unauth)
    b_un_leaf = sl.log_entry_digest(0x02, rec3_unauth_ca)
    b_un_root, b_un_proofs = sl.build_log_batch_root([b_un_leaf])
    p3b_un = {**p3b, "batch_root": b_un_root, "denials_root": sl.smt_root({dk3: rec3_unauth_ca})}
    cp3b_un = sl.sign_envelope(p3b_un, [k2["sk"]])
    t3b_un = h32("f22-cpb-unauth")
    ch3_un = copy.deepcopy(ch3)
    ch3_un["txs"][t3a]["outputs"]["1"]["spent_by_txid"] = t3b_un
    add_tx(
        ch3_un,
        t3b_un,
        749680,
        {"1": {"script_pubkey_hex": ks3["spk"], "value_sat": 1000}},
        inputs=[winp(ch3_un, t3a, 1, key=ks3)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp3b_un)).hex(),
    )
    f3_unauth = {
        **f3_no_inc,
        "cp_b": cp3b_un,
        "cp_b_txid": t3b_un,
        "rec_b": rec3_unauth,
        "rec_b_inclusion": {"batch_proof": b_un_proofs[b_un_leaf], "checkpoint": cp3b_un, "checkpoint_txid": t3b_un},
        "smt_proof_b": sl.smt_prove({dk3: rec3_unauth_ca}, dk3),
    }
    r3_unauth = v.verify_log_fraud(f3_unauth, clean(ch3_un))
    print(f"H4-03(1) Neg ctrl unauthorized signer smuggling:     {r3_unauth.verdict} {r3_unauth.refusal_code}")
    assert r3_unauth.verdict == "ADMIT" and r3_unauth.details.get("closure_cause") == "LOG_COMPROMISED", r3_unauth

    # ==================== PART 2: H4-03(2) Same-block 0x0b false conviction of honest log ====================
    ch3s = make_chain(GEN)
    ko3s, k1s, ks3s = kp("f22s-o"), kp("f22s-k1"), kp("f22s-s")
    reg3s = {"txid": h32("f22s-reg"), "vout": 0}
    iss3s = {"name": "id/log3s", "owner_policy": ko3s["pol"], "registration": reg3s, "role_policy": {"m": 1, "pks": [k1s["xonly"]]}}
    rec3s_init = add_name(ch3s, "id/log3s", reg3s, ko3s, {"link": {"notary": k1s["xonly"]}}, first_h=749600, upd_h=749610)
    u1s_tx = rec3s_init["updates"][1]["txid"]
    brk_s = {
        "compromised_policy": {"m": 1, "pks": [k1s["xonly"]]},
        "genesis": GEN,
        "h_c": 749655,
        "issuer": {"name": "id/log3s", "registration": reg3s},
        "name_input": {"txid": u1s_tx, "vout": 0},
        "role": "notary",
        "type": "seallink-credential-break/1",
    }
    # 0x0b confirms in the EXACT SAME block as honest cp_b (inc_h == h_intro == 749660)
    add_name(
        ch3s,
        "id/log3s",
        reg3s,
        ko3s,
        {"link": {"notary": k1s["xonly"]}},
        first_h=749600,
        upd_h=749610,
        extra=[
            {
                "txid": h32("f22s-brk"),
                "confirmed_height": 749660,
                "value": {"link": {"notary": k1s["xonly"]}},
                "opreturn_hex": sl.encode_opreturn(0x0b, sl.signing_digest(brk_s).hex(), h_c=749655).hex(),
            },
        ],
    )
    g3s_tx = h32("f22s-gen")
    add_tx(ch3s, g3s_tx, 749650, {"0": {"script_pubkey_hex": ks3s["spk"], "value_sat": 1000}})
    g3s_op = {"txid": g3s_tx, "vout": 0}
    lid3s = sl.compute_log_id("main", GEN, "notary", "id/log3s", reg3s, g3s_op)
    rec3s = sl.sign_envelope(
        {
            "denial_key": dk3,
            "genesis": GEN,
            "issued_at": ch3s["now"],
            "issuer": iss3s,
            "log_id": lid3s,
            "network": "main",
            "reason_code": "malware",
            "role": "notary",
            "state_seq": 1,
            "type": "seallink-log-revocation/1",
        },
        [k1s["sk"]],
    )
    rec3s_ca = sl.content_addr(rec3s)
    dr3s = sl.smt_root({dk3: rec3s_ca})
    b3s_l = sl.log_entry_digest(0x02, rec3s_ca)
    b3s_r, b3s_p = sl.build_log_batch_root([b3s_l])
    p3sa = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": g3s_op,
        "issuer": iss3s,
        "log_id": lid3s,
        "network": "main",
        "next_log_policy": ks3s["pol"],
        "next_log_vout": 1,
        "prev_log_outpoint": g3s_op,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp3sa = sl.sign_envelope(p3sa, [k1s["sk"]])
    t3sa = h32("f22s-cpa")
    ch3s["txs"][g3s_tx]["outputs"]["0"]["spent_by_txid"] = t3sa
    add_tx(
        ch3s,
        t3sa,
        749656,
        {"1": {"script_pubkey_hex": ks3s["spk"], "value_sat": 1000}},
        inputs=[winp(ch3s, g3s_tx, 0, key=ks3s)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp3sa)).hex(),
    )
    sid3sa = sl.checkpoint_state_id(p3sa)
    p3sb = {
        "batch_count": 1,
        "batch_root": b3s_r,
        "checkpoints_root": sl.ckpt_leaf(1, sid3sa).hex(),
        "cumulative_entries_count": 1,
        "denials_root": dr3s,
        "genesis": GEN,
        "genesis_seal_outpoint": g3s_op,
        "issuer": iss3s,
        "log_id": lid3s,
        "network": "main",
        "next_log_policy": ks3s["pol"],
        "next_log_vout": 1,
        "prev_checkpoint_id": sid3sa,
        "prev_log_outpoint": {"txid": t3sa, "vout": 1},
        "role": "notary",
        "seq": 2,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp3sb = sl.sign_envelope(p3sb, [k1s["sk"]])
    t3sb = h32("f22s-cpb")
    ch3s["txs"][t3sa]["outputs"]["1"]["spent_by_txid"] = t3sb
    add_tx(
        ch3s,
        t3sb,
        749660,
        {"1": {"script_pubkey_hex": ks3s["spk"], "value_sat": 1000}},
        inputs=[winp(ch3s, t3sa, 1, key=ks3s)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp3sb)).hex(),
    )
    f3s = {
        "cp_a": cp3sa,
        "cp_a_txid": t3sa,
        "cp_b": cp3sb,
        "cp_b_txid": t3sb,
        "fraud_mode": "illegal_reversion",
        "genesis": GEN,
        "genesis_seal_outpoint": g3s_op,
        "log_id": lid3s,
        "network": "main",
        "rec_b": rec3s,
        "role": "notary",
        "rec_b_inclusion": {"batch_proof": b3s_p[b3s_l], "checkpoint": cp3sb, "checkpoint_txid": t3sb},
        "smt_proof_a": sl.smt_prove({}, dk3),
        "smt_proof_b": sl.smt_prove({dk3: rec3s_ca}, dk3),
        "type": "seallink-log-fraud/1",
    }
    r3s = v.verify_log_fraud(f3s, clean(ch3s))
    print(f"H4-03(2) Same-block 0x0b (inc_h==h_intro==749660): {r3s.verdict} {r3s.refusal_code} {r3s.details}")
    assert r3s.verdict == "ADMIT", f"Expected false conviction ADMIT, got {r3s}"
    assert r3s.details.get("closure_cause") == "LOG_COMPROMISED"
    assert r3s.details.get("fraud_proven") is True

    # Negative control: 0x0b confirmed 1 block later (inc_h == h_intro + 1 == 749661) refuses CHAIN_FRAME_INVALID
    ch3s_neg = copy.deepcopy(ch3s)
    ch3s_neg["names"]["id/log3s"]["updates"][2]["confirmed_height"] = 749661
    ch3s_neg["names"]["id/log3s"]["updates"][2]["block_hash"] = bh(749661)
    ch3s_neg["names"]["id/log3s"]["updates"][2]["block_time"] = ch3s_neg["block_times"]["749661"]
    r3s_neg = v.verify_log_fraud(f3s, clean(ch3s_neg))
    print(f"H4-03(2) Neg ctrl (inc_h==h_intro+1==749661):      {r3s_neg.verdict} {r3s_neg.refusal_code}")
    assert r3s_neg.verdict == "REFUSE" and r3s_neg.refusal_code == "CHAIN_FRAME_INVALID", r3s_neg

    print("PASS: poc_22_log_fraud_0x0b_smuggle_and_false_convict")


if __name__ == "__main__":
    main()
