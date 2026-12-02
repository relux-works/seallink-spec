#!/usr/bin/env python3
"""
PoC 10: Four Interlocking `0x14` Unlimited Stateful Handover (`D18-DEC-3`) Bugs:
  1. `verify_log_fraud` (`L8392`) passes `journal=None` whenever `predecessor_chain`
     is supplied -> fraud escape across unpersisted handover (permanent past 64 handovers).
  2. `_authenticate_predecessor_chain` Pass 2 (`L7623`) calls `verify_log_checkpoint`
     with `is_head=False` and NEVER persists intermediate terminal logs (`L2`) into
     `journal.log_heads` -> permanent journal-gap handover deadlock (`L4` without
     `predecessor_chain` fails `CHAIN_FRAME_INVALID`, and breaks at >64 hops).
  3. Mode 3 `illegal_reversion` schema-vs-verifier Catch-22 against a journaled
     predecessor terminal (`schemas/log.schema.json:464-466` requires `checkpoints_proof`,
     while `seallink_verifier.py:8736` forbids `checkpoints_proof`!).
  4. `_resolve_rec_b_height` (`L8547`) passes `journal=None` -> Mode 3 with
     `rec_b_inclusion` fails `CHAIN_FRAME_INVALID` on stateful handover logs when
     `predecessor_chain` is omitted (while succeeding with `predecessor_chain`).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ALL_OPTIONAL_MODULES,
    ChainView,
    FencedJournal,
    Tier1Verifier,
    make_segwit_input,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(label: str) -> str:
    return sl.sha256(f"poc10:{label}".encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc10:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    owner_pol = {"kind": "key", "pk": pk33}
    spk = sl.compile_script_policy(owner_pol)[0].hex()
    return {"sk": sk, "pk33": pk33, "xonly": xonly, "owner_pol": owner_pol, "spk": spk}


def make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    tip_hash = bh(tip_h)
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": now - 60,
        "tip_median_time_past": now - 120,
        "tip_first_sight": now - 30,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "now": now,
        "clock_watermark": now - 100,
        "observation_bracket": {
            "consistent": True,
            "start": {"hash": tip_hash, "height": tip_h},
            "end": {"hash": tip_hash, "height": tip_h},
        },
        "comparison_peers": [{"id": "peer-1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "blocks": {bh(h): h for h in range(tip_h - 3000, tip_h + 1)},
        "block_times": {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)},
        "names": {},
        "name_registrations": {},
        "txs": {},
    }


def add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int, upd_h: int) -> None:
    spk = sl.compile_script_policy(owner_pol)[0]
    val_b = sl.jcs_encode(val_obj)
    fu = sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=name.encode(), rand=b"\x55" * 20, value=val_b).hex()
    u = sl.encode_name_output("NAME_UPDATE", spk, name=name.encode(), value=val_b).hex()
    rec = {
        "registration": reg,
        "history_truncated": False,
        "updates": [
            {"txid": reg["txid"], "vout": 0, "op": "NAME_FIRSTUPDATE", "confirmed_height": first_h, "block_hash": bh(first_h), "block_time": ch["block_times"][str(first_h)], "output_script_hex": fu, "owner_policy": owner_pol, "firstupdate_self_funded": True},
            {"txid": h32(f"{name}-u"), "vout": 0, "op": "NAME_UPDATE", "confirmed_height": upd_h, "block_hash": bh(upd_h), "block_time": ch["block_times"][str(upd_h)], "output_script_hex": u, "owner_policy": owner_pol, "prev_input": {"txid": reg["txid"], "vout": 0, "witness_policy": owner_pol, "sighash_bytes": [0x01]}},
        ],
    }
    ch["names"][name] = rec
    ch["name_registrations"][name] = [rec]


def w_input(prev_txid: str, prev_vout: int, k: dict[str, Any]) -> dict[str, Any]:
    return make_segwit_input(prev_txid, prev_vout, witness_extra=[k["pk33"]], prevout_script_pubkey_hex=k["spk"])


def add_tx(ch: dict[str, Any], txid: str, height: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "txid": txid, "version": 2, "confirmed_height": height, "block_hash": bh(height),
        "block_time": ch["block_times"][str(height)], "in_mempool": False,
        "inputs": inputs or [], "outputs": outs,
    }


def make_cp(
    *,
    lid: str,
    gen_op: dict[str, Any],
    prev_op: dict[str, Any],
    seq: int,
    terminal: bool,
    n_pin: dict[str, Any],
    k_seal: dict[str, Any],
    k_notary: dict[str, Any],
    denials_root: str = sl.SMT_EMPTY_ROOT,
    batch_root: str = sl.EMPTY_BATCH_ROOT,
    batch_count: int = 0,
    cum_count: int = 0,
    checkpoints_root: str = sl.EMPTY_CHECKPOINTS_ROOT,
    prev_checkpoint_id: str | None = None,
    pred_lid: str | None = None,
    pred_dr: str | None = None,
) -> dict[str, Any]:
    p: dict[str, Any] = {
        "batch_count": batch_count,
        "batch_root": batch_root,
        "checkpoints_root": checkpoints_root,
        "cumulative_entries_count": cum_count,
        "denials_root": denials_root,
        "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op,
        "issuer": n_pin,
        "log_id": lid,
        "network": "main",
        "prev_log_outpoint": prev_op,
        "role": "notary",
        "seq": seq,
        "terminal": terminal,
        "type": "seallink-log-checkpoint/1",
    }
    if prev_checkpoint_id is not None:
        p["prev_checkpoint_id"] = prev_checkpoint_id
    if pred_lid is not None:
        p["predecessor_log_id"] = pred_lid
    if pred_dr is not None and seq == 1:
        p["predecessor_terminal_denials_root"] = pred_dr
    if terminal:
        p["handover_next_policy"] = k_seal["owner_pol"]
        p["handover_next_vout"] = 1
    else:
        p["next_log_policy"] = k_seal["owner_pol"]
        p["next_log_vout"] = 1
    return sl.sign_envelope(p, [k_notary["sk"]])


def main() -> None:
    ch = make_chain(tip_h=750000)
    k_o, k_n, k_s, k_rogue = kp("n-o"), kp("n-r"), kp("n-s"), kp("rogue")
    n_reg = {"txid": h32("n-fu"), "vout": 0}
    n_pin = {"name": "id/notary", "owner_policy": k_o["owner_pol"], "registration": n_reg, "role_policy": {"m": 1, "pks": [k_n["xonly"]]}}
    add_name(ch, "id/notary", n_reg, k_o["owner_pol"], {"link": {"notary": k_n["xonly"]}}, first_h=748000, upd_h=748100)

    fund_tx = h32("fund")
    gen_l1_tx = h32("gen-l1")
    add_tx(ch, fund_tx, 748900, {"0": {"script_pubkey_hex": k_s["spk"], "value_sat": 2000, "spent_by_txid": gen_l1_tx}})
    add_tx(ch, gen_l1_tx, 749000, {"0": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000}}, inputs=[w_input(fund_tx, 0, k_s)])

    # Build L1 (terminal, seq=1) with an active revocation R1 on target_key
    t_key = f"target:{h32('art-1')}|*"
    rev1_p = {
        "denial_key": t_key, "genesis": GENESIS, "issued_at": ch["now"] - 50000, "issuer": n_pin,
        "log_id": sl.compute_log_id("main", GENESIS, "notary", "id/notary", n_reg, {"txid": gen_l1_tx, "vout": 0}),
        "network": "main", "reason_code": "compromised", "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1",
    }
    rev1_env = sl.sign_envelope(rev1_p, [k_n["sk"]])
    rev1_ca = sl.content_addr(rev1_env)
    dr1 = sl.smt_root({t_key: rev1_ca})
    smt_rev1 = sl.smt_prove({t_key: rev1_ca}, t_key)

    gen_l1 = {"txid": gen_l1_tx, "vout": 0}
    l1_id = rev1_p["log_id"]
    d_r1 = sl.log_entry_digest(0x02, rev1_ca)
    b1_root, _ = sl.build_merkle_tree([d_r1])
    cp_l1 = make_cp(lid=l1_id, gen_op=gen_l1, prev_op=gen_l1, seq=1, terminal=True, n_pin=n_pin, k_seal=k_s, k_notary=k_n, denials_root=dr1, batch_root=b1_root, batch_count=1, cum_count=1)
    tx_l1 = h32("tx-l1")
    ch["txs"][gen_l1_tx]["outputs"]["0"]["spent_by_txid"] = tx_l1
    add_tx(ch, tx_l1, 749010, {"1": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000}}, inputs=[w_input(gen_l1_tx, 0, k_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_l1)).hex())

    # Persist L1 terminal in journal j_base!
    v = Tier1Verifier(enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)
    j_base = FencedJournal(h32("j-base"), chain_scope=("main", GENESIS))
    r_l1 = v.verify_log_checkpoint(cp_l1, tx_l1, ChainView(ch), journal=j_base)
    assert r_l1.verdict == "ADMIT" and l1_id in j_base.log_heads

    # Handover L1 -> L2 (terminal, seq=1) -> L3 (seq=1) -> L4 (seq=1)
    gen_l2 = {"txid": tx_l1, "vout": 1}
    l2_id = sl.compute_log_id("main", GENESIS, "notary", "id/notary", n_reg, gen_l2, predecessor_log_id=l1_id, predecessor_terminal_denials_root=dr1)
    cp_l2 = make_cp(lid=l2_id, gen_op=gen_l2, prev_op=gen_l2, seq=1, terminal=True, n_pin=n_pin, k_seal=k_s, k_notary=k_n, denials_root=dr1, pred_lid=l1_id, pred_dr=dr1)
    tx_l2 = h32("tx-l2")
    ch["txs"][tx_l1]["outputs"]["1"]["spent_by_txid"] = tx_l2
    add_tx(ch, tx_l2, 749020, {"1": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000}}, inputs=[w_input(tx_l1, 1, k_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_l2)).hex())

    gen_l3 = {"txid": tx_l2, "vout": 1}
    l3_id = sl.compute_log_id("main", GENESIS, "notary", "id/notary", n_reg, gen_l3, predecessor_log_id=l2_id, predecessor_terminal_denials_root=dr1)

    # ------------------------------------------------------------------
    # BUG 1 (6a): verify_log_fraud L8392 passes journal=None when predecessor_chain is given!
    # ------------------------------------------------------------------
    print("=== 1. Bug 6a: verify_log_fraud ignores journal when predecessor_chain=[L2] is supplied ===")
    ch_6a = copy.deepcopy(ch)
    # L3#1 commits Mode 4 fraud (wrong denials_root = SMT_EMPTY_ROOT != dr1)
    cp_l3_bad = make_cp(lid=l3_id, gen_op=gen_l3, prev_op=gen_l3, seq=1, terminal=False, n_pin=n_pin, k_seal=k_s, k_notary=k_n, denials_root=sl.SMT_EMPTY_ROOT, pred_lid=l2_id, pred_dr=dr1)
    tx_l3_bad = h32("tx-l3-bad")
    ch_6a["txs"][tx_l2]["outputs"]["1"]["spent_by_txid"] = tx_l3_bad
    add_tx(ch_6a, tx_l3_bad, 749030, {"1": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000}}, inputs=[w_input(tx_l2, 1, k_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_l3_bad)).hex())

    # Control: verify_log_checkpoint for a GOOD L3#1 with predecessor_chain=[L2] + journal={L1} SUCCEEDS!
    cp_l3_good = make_cp(lid=l3_id, gen_op=gen_l3, prev_op=gen_l3, seq=1, terminal=True, n_pin=n_pin, k_seal=k_s, k_notary=k_n, denials_root=dr1, pred_lid=l2_id, pred_dr=dr1)
    tx_l3_good = h32("tx-l3-good")
    ch_good = copy.deepcopy(ch)
    ch_good["txs"][tx_l2]["outputs"]["1"]["spent_by_txid"] = tx_l3_good
    add_tx(ch_good, tx_l3_good, 749030, {"1": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000}}, inputs=[w_input(tx_l2, 1, k_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_l3_good)).hex())

    j_6a = copy.deepcopy(j_base)
    fraud_6a = {
        "cp_next": cp_l3_bad,
        "cp_next_txid": tx_l3_bad,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": GENESIS,
        "genesis_seal_outpoint": gen_l3,
        "log_id": l3_id,
        "network": "main",
        "predecessor_chain": [{"checkpoint": cp_l2, "checkpoint_txid": tx_l2}],
        "predecessor_log_id": l2_id,
        "role": "notary",
        "type": "seallink-log-fraud/1",
    }
    r_f6a = v.verify_log_fraud(fraud_6a, ChainView(ch_6a), journal=j_6a)
    # Also trying to manually persist L2 terminal fails because L2:vout=1 is already spent by L3!
    r_pers_l2 = v.verify_log_checkpoint(cp_l2, tx_l2, ChainView(ch_6a), journal=j_6a, is_head=True)
    print(f"1a. verify_log_fraud(L3_bad, pred=[L2], journal={{L1}}): verdict={r_f6a.verdict} refusal={r_f6a.refusal_code}")
    print(f"1b. Manually persisting spent L2 terminal (is_head=True): verdict={r_pers_l2.verdict} refusal={r_pers_l2.refusal_code}")
    assert (r_f6a.verdict, r_f6a.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID")
    assert (r_pers_l2.verdict, r_pers_l2.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID")

    # ------------------------------------------------------------------
    # BUG 2 (6b): Journal-gap handover deadlock (L2 never persisted when L3 verified!)
    # ------------------------------------------------------------------
    print("\n=== 2. Bug 6b: Journal-Gap Handover Deadlock (L2 omitted from journal.log_heads breaks L4!) ===")
    j_6b = copy.deepcopy(j_base)
    r_l3 = v.verify_log_checkpoint(
        cp_l3_good, tx_l3_good, ChainView(ch_good),
        predecessor_chain=[{"checkpoint": cp_l2, "checkpoint_txid": tx_l2}],
        journal=j_6b,
    )
    assert r_l3.verdict == "ADMIT", r_l3
    print(f"2a. Verified L3 (terminal) via pred=[L2] + journal={{L1}}: L3 in journal={l3_id in j_6b.log_heads}, L2 in journal={l2_id in j_6b.log_heads}")
    assert l3_id in j_6b.log_heads and l2_id not in j_6b.log_heads

    # Now L3 hands over to L4! Caller omits predecessor_chain because L3 terminal IS in journal.log_heads!
    gen_l4 = {"txid": tx_l3_good, "vout": 1}
    l4_id = sl.compute_log_id("main", GENESIS, "notary", "id/notary", n_reg, gen_l4, predecessor_log_id=l3_id, predecessor_terminal_denials_root=dr1)
    cp_l4 = make_cp(lid=l4_id, gen_op=gen_l4, prev_op=gen_l4, seq=1, terminal=False, n_pin=n_pin, k_seal=k_s, k_notary=k_n, denials_root=dr1, pred_lid=l3_id, pred_dr=dr1)
    tx_l4 = h32("tx-l4")
    ch_good["txs"][tx_l3_good]["outputs"]["1"]["spent_by_txid"] = tx_l4
    add_tx(ch_good, tx_l4, 749040, {"1": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000}}, inputs=[w_input(tx_l3_good, 1, k_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_l4)).hex())
    r_l4 = v.verify_log_checkpoint(cp_l4, tx_l4, ChainView(ch_good), journal=j_6b)
    print(f"2b. Subsequent L4 (predecessor L3 IS persisted in journal!) without predecessor_chain: verdict={r_l4.verdict} refusal={r_l4.refusal_code}")
    assert (r_l4.verdict, r_l4.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID")

    # ------------------------------------------------------------------
    # BUG 3 (6c): Mode 3 schema-vs-verifier Catch-22 against journaled predecessor L1
    # ------------------------------------------------------------------
    print("\n=== 3. Bug 6c: Mode 3 Schema-vs-Verifier Catch-22 Against Journaled Predecessor L1 ===")
    # L2#1 (non-terminal) -> L2#2 deletes t_key back to absent!
    ch_6c = copy.deepcopy(ch)
    cp_l2_1 = make_cp(lid=l2_id, gen_op=gen_l2, prev_op=gen_l2, seq=1, terminal=False, n_pin=n_pin, k_seal=k_s, k_notary=k_n, denials_root=dr1, pred_lid=l1_id, pred_dr=dr1)
    cp_l2_1_sid = sl.checkpoint_state_id(cp_l2_1["payload"])
    tx_l2_1 = h32("tx-l2-1-6c")
    cp_l2_2_croot = sl.rfc9162_mth([sl.ckpt_leaf(1, cp_l2_1_sid)]).hex()
    cp_l2_2 = make_cp(lid=l2_id, gen_op=gen_l2, prev_op={"txid": tx_l2_1, "vout": 1}, seq=2, terminal=False, n_pin=n_pin, k_seal=k_s, k_notary=k_n, denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=cp_l2_2_croot, prev_checkpoint_id=cp_l2_1_sid, pred_lid=l1_id)
    tx_l2_2 = h32("tx-l2-2-6c")
    ch_6c["txs"][tx_l1]["outputs"]["1"]["spent_by_txid"] = tx_l2_1
    add_tx(ch_6c, tx_l2_1, 749020, {"1": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000, "spent_by_txid": tx_l2_2}}, inputs=[w_input(tx_l1, 1, k_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_l2_1)).hex())
    add_tx(ch_6c, tx_l2_2, 749030, {"1": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000}}, inputs=[w_input(tx_l2_1, 1, k_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_l2_2)).hex())

    fraud_6c_no_cpr = {
        "cp_a": cp_l1,
        "cp_a_txid": tx_l1,
        "cp_b": cp_l2_2,
        "cp_b_txid": tx_l2_2,
        "fraud_mode": "illegal_reversion",
        "genesis": GENESIS,
        "genesis_seal_outpoint": gen_l2,
        "log_id": l2_id,
        "network": "main",
        "predecessor_log_id": l1_id,
        "rec_a": rev1_env,
        "role": "notary",
        "smt_proof_a": smt_rev1,
        "smt_proof_b": sl.smt_prove({}, t_key),
        "type": "seallink-log-fraud/1",
    }
    r_6c_a = v.verify_log_fraud(fraud_6c_no_cpr, ChainView(ch_6c), journal=copy.deepcopy(j_base))
    fraud_6c_with_cpr = {**fraud_6c_no_cpr, "checkpoints_proof": {"hashes": [], "leaf_index": 0, "tree_size": 1}}
    r_6c_b = v.verify_log_fraud(fraud_6c_with_cpr, ChainView(ch_6c), journal=copy.deepcopy(j_base))
    print(f"3a. Mode 3 stateful (no predecessor_chain) OMITTING checkpoints_proof: verdict={r_6c_a.verdict} refusal={r_6c_a.refusal_code}")
    print(f"3b. Mode 3 stateful (no predecessor_chain) SUPPLYING checkpoints_proof: verdict={r_6c_b.verdict} refusal={r_6c_b.refusal_code}")
    assert (r_6c_a.verdict, r_6c_a.refusal_code) == ("REFUSE", "WIRE_MEMBER")
    assert (r_6c_b.verdict, r_6c_b.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID")

    # ------------------------------------------------------------------
    # BUG 4 (6d): _resolve_rec_b_height L8547 passes journal=None -> stateful rec_b_inclusion fails!
    # ------------------------------------------------------------------
    print("\n=== 4. Bug 6d: _resolve_rec_b_height passes journal=None -> stateful rec_b_inclusion fails ===")
    ch_6d = copy.deepcopy(ch)
    # L2#1 (carries dr1), L2#2 introduces a FORGED reinstatement (signed by k_rogue!), L2#3 preserves it
    forged_rein_p = {
        "denial_key": t_key, "genesis": GENESIS, "issued_at": ch["now"] - 40000, "issuer": n_pin,
        "log_id": l2_id, "network": "main", "prev_record_id": rev1_ca, "reason_code": "false_positive",
        "role": "notary", "state_seq": 2, "type": "seallink-log-reinstatement/1",
    }
    forged_rein_env = sl.sign_envelope(forged_rein_p, [k_rogue["sk"]])  # FORGED SIGNATURE!
    forged_rein_ca = sl.content_addr(forged_rein_env)
    dr_forged = sl.smt_root({t_key: forged_rein_ca})
    smt_forged = sl.smt_prove({t_key: forged_rein_ca}, t_key)
    d_fr = sl.log_entry_digest(0x03, forged_rein_ca)
    b2_root, b2_proofs = sl.build_merkle_tree([d_fr])

    cp2_1 = make_cp(lid=l2_id, gen_op=gen_l2, prev_op=gen_l2, seq=1, terminal=False, n_pin=n_pin, k_seal=k_s, k_notary=k_n, denials_root=dr1, pred_lid=l1_id, pred_dr=dr1)
    sid2_1 = sl.checkpoint_state_id(cp2_1["payload"])
    tx2_1 = h32("tx2-1-6d")

    l2_leaves_2 = [sl.ckpt_leaf(1, sid2_1)]
    cp2_2 = make_cp(lid=l2_id, gen_op=gen_l2, prev_op={"txid": tx2_1, "vout": 1}, seq=2, terminal=False, n_pin=n_pin, k_seal=k_s, k_notary=k_n, denials_root=dr_forged, batch_root=b2_root, batch_count=1, cum_count=1, checkpoints_root=sl.rfc9162_mth(l2_leaves_2).hex(), prev_checkpoint_id=sid2_1, pred_lid=l1_id)
    sid2_2 = sl.checkpoint_state_id(cp2_2["payload"])
    tx2_2 = h32("tx2-2-6d")

    l2_leaves_3 = [sl.ckpt_leaf(1, sid2_1), sl.ckpt_leaf(2, sid2_2)]
    cpr_1_in_3 = sl.rfc9162_inclusion_proof(l2_leaves_3, 0)
    cpr_2_in_3 = sl.rfc9162_inclusion_proof(l2_leaves_3, 1)
    cp2_3 = make_cp(lid=l2_id, gen_op=gen_l2, prev_op={"txid": tx2_2, "vout": 1}, seq=3, terminal=False, n_pin=n_pin, k_seal=k_s, k_notary=k_n, denials_root=dr_forged, cum_count=1, checkpoints_root=sl.rfc9162_mth(l2_leaves_3).hex(), prev_checkpoint_id=sid2_2, pred_lid=l1_id)
    tx2_3 = h32("tx2-3-6d")

    ch_6d["txs"][tx_l1]["outputs"]["1"]["spent_by_txid"] = tx2_1
    add_tx(ch_6d, tx2_1, 749020, {"1": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000, "spent_by_txid": tx2_2}}, inputs=[w_input(tx_l1, 1, k_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp2_1)).hex())
    add_tx(ch_6d, tx2_2, 749030, {"1": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000, "spent_by_txid": tx2_3}}, inputs=[w_input(tx2_1, 1, k_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp2_2)).hex())
    add_tx(ch_6d, tx2_3, 749040, {"1": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000}}, inputs=[w_input(tx2_2, 1, k_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp2_3)).hex())

    fraud_6d_base = {
        "checkpoints_proof": cpr_1_in_3,
        "cp_a": cp2_1,
        "cp_a_txid": tx2_1,
        "cp_b": cp2_3,
        "cp_b_txid": tx2_3,
        "fraud_mode": "illegal_reversion",
        "genesis": GENESIS,
        "genesis_seal_outpoint": gen_l2,
        "log_id": l2_id,
        "network": "main",
        "predecessor_log_id": l1_id,
        "rec_a": rev1_env,
        "rec_b": forged_rein_env,
        "rec_b_inclusion": {
            "batch_proof": b2_proofs[d_fr],
            "checkpoint": cp2_2,
            "checkpoint_txid": tx2_2,
            "checkpoints_proof": cpr_2_in_3,
        },
        "role": "notary",
        "smt_proof_a": smt_rev1,
        "smt_proof_b": smt_forged,
        "type": "seallink-log-fraud/1",
    }
    # Cold with predecessor_chain=[L1] -> ADMIT!
    r_6d_cold = v.verify_log_fraud({**fraud_6d_base, "predecessor_chain": [{"checkpoint": cp_l1, "checkpoint_txid": tx_l1}]}, ChainView(ch_6d))
    # Stateful omitting predecessor_chain (with L1 in journal!) -> REFUSE CHAIN_FRAME_INVALID!
    r_6d_stateful = v.verify_log_fraud(fraud_6d_base, ChainView(ch_6d), journal=copy.deepcopy(j_base))
    print(f"4a. Mode 3 + rec_b_inclusion WITH predecessor_chain=[L1]: verdict={r_6d_cold.verdict} refusal={r_6d_cold.refusal_code}")
    print(f"4b. Mode 3 + rec_b_inclusion STATEFUL (L1 in journal, no pred_chain): verdict={r_6d_stateful.verdict} refusal={r_6d_stateful.refusal_code}")
    assert r_6d_cold.verdict == "ADMIT"
    assert (r_6d_stateful.verdict, r_6d_stateful.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID")

    print("\nPOC 10 CONFIRMED: all 4 interlocking D18-DEC-3 0x14 stateful handover bugs reproduced!")


if __name__ == "__main__":
    main()
