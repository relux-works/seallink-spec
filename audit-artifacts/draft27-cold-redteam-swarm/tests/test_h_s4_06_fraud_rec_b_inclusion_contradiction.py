#!/usr/bin/env python3
"""H-S4-06 Counterexample: Mode 2c/3 rec_b_inclusion honest-rotation false conviction & cross-epoch deadlock (Badge I, tier-1).

Demonstrates BOTH live Badge I bugs on unmodified tools/seallink_verifier.py:
  1. Cross-epoch rec_b_inclusion deadlock (UNPROVABLE real operator over-jump fraud):
     - Operator commits an illegal state_seq=2 over-jump from absent slot in L_0 seq 2 (delta=1!),
       then terminates L_0 at seq 3 and hands over to L_1 seq 1 (where policy pins TEA in L_1!).
     - Without rec_b_inclusion, delta(L_0 seq 1 -> L_1 seq 1) == 2 >= state_seq(2) -> fraud REFUSED.
     - With rec_b_inclusion pointing to cp_intro = L_0 seq 2 (proving delta == 1 < 2!),
       verify_log_fraud L14770 (`if inc_b_lid != log_id: return CHAIN_FRAME_INVALID`) REFUSES
       because cp_intro.log_id (L_0) != cp_b.log_id (L_1) — making real cross-handover fraud UNPROVABLE!
  2. Honest queued-rotation false LOG_COMPROMISED conviction (contradicting SPEC-05 §6(4) L219):
     - Honest operator queues validly signed rec_b (reinstatement state_seq=2 under active K_1 at h_a=100),
       then link.cred rotates K_1 -> K_2 at h_intro=102 when cp_intro (seq 2, signed under K_2) confirms.
     - Without rec_b_inclusion, verify_log_fraud checks [h_a=100, h_b=102] and acquits the honest log.
     - With rec_b_inclusion=cp_intro, verify_log_fraud L14907 passes h_lo_incl=None (checking strictly
       h_intro=102) -> ADMITS the fraud proof and permanently closes the honest log LOG_COMPROMISED!
"""
from __future__ import annotations

import copy
import os
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env_r = os.environ.get("SEALLINK_REPO_ROOT")
    if env_r and (Path(env_r) / "tools" / "seallink_verifier.py").is_file():
        return Path(env_r)
    for parent in Path(__file__).resolve().parents:
        if (parent / "tools" / "seallink_verifier.py").is_file():
            return parent
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd()
    return Path("/home/agent/seallink-spec")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"h-s4-06:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-06:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _must_schema(schema_ref: str, obj: Any, label: str) -> None:
    err = sv.validate_against_schema(schema_ref, obj, require_jsonschema=True)
    assert err is None, f"Draft 2020-12 schema failure on {label} ({schema_ref}): {err}"


def _make_chain(tip: int, now: int) -> dict[str, Any]:
    blocks: dict[str, int] = {}
    block_times: dict[str, int] = {}
    for h in range(90, tip + 1):
        bh = _h32(f"blk:{h}")
        blocks[bh] = h
        block_times[str(h)] = (now - 15) - (tip - h) * 600
    tip_hash = _h32(f"blk:{tip}")
    return {
        "best_header_height": tip,
        "block_times": block_times,
        "blocks": blocks,
        "clock_watermark": now - 100,
        "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip, "id": "peer-1"}],
        "genesis": GENESIS_MAIN,
        "in_ibd": False,
        "names": {},
        "network": "main",
        "node_reachable": True,
        "now": now,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": tip_hash, "height": tip},
            "start": {"hash": tip_hash, "height": tip},
        },
        "tip_first_sight": now - 5,
        "tip_hash": tip_hash,
        "tip_header_time": now - 10,
        "tip_height": tip,
        "tip_median_time_past": now - 15,
        "txindex": True,
        "txs": {},
    }


def _add_0x14_tx(
    chain_d: dict[str, Any],
    txid: str,
    height: int,
    prev_txid: str,
    prev_vout: int,
    cp_env: dict[str, Any],
    v1_pol: dict[str, Any],
    *,
    spent_by: str | None = None,
) -> None:
    opret = sl.encode_opreturn(0x14, sl.content_addr(cp_env)).hex()
    v1_out: dict[str, Any] = {"script_pubkey_hex": _spk_hex(v1_pol), "value_sat": 1000}
    if spent_by is not None:
        v1_out["spent_by_txid"] = spent_by
    chain_d["txs"][txid] = {
        "block_hash": _h32(f"blk:{height}"),
        "block_time": chain_d["block_times"][str(height)],
        "confirmed_height": height,
        "inputs": [sv.make_segwit_input(prev_txid, prev_vout, witness_extra=[v1_pol["pk"]])],
        "opreturns": [{"script_pubkey_hex": opret, "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": opret, "value_sat": 0}, "1": v1_out},
    }


def _build_cross_epoch_fixture() -> dict[str, Any]:
    """Cross-epoch illegal state_seq=2 over-jump in L_0 seq 2, handed over to L_1 seq 1 (TEA in L_1)."""
    now = 1750000000
    ch = _make_chain(120, now)
    k_own, k_c, k_seal = _kp("ce-own"), _kp("ce-cred"), _kp("ce-seal")
    own_pol = {"kind": "key", "pk": k_own["comp"]}
    seal_pol = {"kind": "key", "pk": k_seal["comp"]}
    reg = {"txid": _h32("ce-reg"), "vout": 0}
    nh = sv.make_name_history("id/ce", reg, own_pol, {"link": {"cred": k_c["xonly"]}}, first_height=92, update_height=95)
    for u in nh["updates"]:
        u["block_hash"] = _h32(f"blk:{u['confirmed_height']}")
    ch["names"]["id/ce"] = nh
    iss_pin = {"name": "id/ce", "owner_policy": own_pol, "registration": reg, "role_policy": {"m": 1, "pks": [k_c["xonly"]]}}

    gen_tx = _h32("ce-gen")
    gen_op = {"txid": gen_tx, "vout": 1}
    tx_l0_1, tx_l0_2, tx_l0_3, tx_l1_1 = _h32("ce-l0-1"), _h32("ce-l0-2"), _h32("ce-l0-3"), _h32("ce-l1-1")
    ch["txs"][gen_tx] = {
        "block_hash": _h32("blk:99"),
        "block_time": ch["block_times"]["99"],
        "confirmed_height": 99,
        "inputs": [sv.make_segwit_input(_h32("ce-fund"), 0)],
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(seal_pol), "spent_by_txid": tx_l0_1, "value_sat": 1000}},
    }
    lid_0 = sl.compute_log_id("main", GENESIS_MAIN, "cred", "id/ce", reg, gen_op)
    dk = f"cred:{_h32('target-cred')}|*"

    # L_0 seq 1: absent slot
    cp1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": gen_op, "issuer": iss_pin, "log_id": lid_0, "network": "main",
        "next_log_policy": seal_pol, "next_log_vout": 1, "prev_log_outpoint": gen_op,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp1 = sl.sign_envelope(cp1_p, [k_c["sk"]])
    sid1 = sl.checkpoint_state_id(cp1_p)

    # L_0 seq 2: ILLEGAL over-jump absent -> state_seq=2 in 1 step!
    rec_bad_p = {
        "denial_key": dk, "genesis": GENESIS_MAIN, "issued_at": now - 5000, "issuer": iss_pin,
        "log_id": lid_0, "network": "main", "prev_record_id": _h32("phantom-seq1"),
        "reason_code": "compromise", "role": "cred", "state_seq": 2, "type": "seallink-log-revocation/1",
    }
    rec_bad = sl.sign_envelope(rec_bad_p, [k_c["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogRevocation", rec_bad, "rec_bad")
    d_rb = sl.log_entry_digest(0x02, sl.content_addr(rec_bad))
    b2_root, b2_pfs = sl.build_log_batch_root([d_rb])
    kv2 = {dk: sl.content_addr(rec_bad)}
    dr2 = sl.smt_root(kv2)
    leaves2 = [sl.ckpt_leaf(1, sid1)]
    cp2_p = {
        "batch_count": 1, "batch_root": b2_root, "checkpoints_root": sl.rfc9162_mth(leaves2).hex(),
        "cumulative_entries_count": 1, "denials_root": dr2, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": gen_op, "issuer": iss_pin, "log_id": lid_0, "network": "main",
        "next_log_policy": seal_pol, "next_log_vout": 1, "prev_checkpoint_id": sid1,
        "prev_log_outpoint": {"txid": tx_l0_1, "vout": 1}, "role": "cred", "seq": 2,
        "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp2 = sl.sign_envelope(cp2_p, [k_c["sk"]])
    sid2 = sl.checkpoint_state_id(cp2_p)

    # L_0 seq 3: terminal handover -> L_1
    leaves3 = [sl.ckpt_leaf(1, sid1), sl.ckpt_leaf(2, sid2)]
    cp3_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth(leaves3).hex(),
        "cumulative_entries_count": 1, "denials_root": dr2, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": gen_op, "handover_next_policy": seal_pol, "handover_next_vout": 1,
        "issuer": iss_pin, "log_id": lid_0, "network": "main", "prev_checkpoint_id": sid2,
        "prev_log_outpoint": {"txid": tx_l0_2, "vout": 1}, "role": "cred", "seq": 3,
        "terminal": True, "type": "seallink-log-checkpoint/1",
    }
    cp3 = sl.sign_envelope(cp3_p, [k_c["sk"]])

    # L_1 seq 1: carries dr2 forward!
    l1_gen_op = {"txid": tx_l0_3, "vout": 1}
    lid_1 = sl.compute_log_id(
        "main", GENESIS_MAIN, "cred", "id/ce", reg, l1_gen_op,
        predecessor_log_id=lid_0, predecessor_terminal_denials_root=dr2,
    )
    cp_l1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": dr2, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": l1_gen_op, "issuer": iss_pin, "log_id": lid_1, "network": "main",
        "next_log_policy": seal_pol, "next_log_vout": 1, "predecessor_log_id": lid_0,
        "predecessor_terminal_denials_root": dr2, "prev_log_outpoint": l1_gen_op,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp_l1 = sl.sign_envelope(cp_l1_p, [k_c["sk"]])

    _add_0x14_tx(ch, tx_l0_1, 100, gen_tx, 1, cp1, seal_pol, spent_by=tx_l0_2)
    _add_0x14_tx(ch, tx_l0_2, 101, tx_l0_1, 1, cp2, seal_pol, spent_by=tx_l0_3)
    _add_0x14_tx(ch, tx_l0_3, 102, tx_l0_2, 1, cp3, seal_pol, spent_by=tx_l1_1)
    _add_0x14_tx(ch, tx_l1_1, 103, tx_l0_3, 1, cp_l1, seal_pol, spent_by=None)

    fraud_same_epoch = {
        "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves2, 0),
        "cp_a": cp1, "cp_a_txid": tx_l0_1,
        "cp_b": cp2, "cp_b_txid": tx_l0_2,
        "fraud_mode": "illegal_reversion",
        "genesis": GENESIS_MAIN, "genesis_seal_outpoint": gen_op,
        "log_id": lid_0, "network": "main",
        "rec_b": rec_bad, "role": "cred",
        "smt_proof_a": sl.smt_prove({}, dk),
        "smt_proof_b": sl.smt_prove(kv2, dk),
        "type": "seallink-log-fraud/1",
    }
    _must_schema("schemas/log.schema.json#/$defs/LogFraudProof", fraud_same_epoch, "fraud_same_epoch")

    fraud_cross_epoch = {
        "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves3, 0),
        "cp_a": cp1, "cp_a_txid": tx_l0_1,
        "cp_b": cp_l1, "cp_b_txid": tx_l1_1,
        "fraud_mode": "illegal_reversion",
        "genesis": GENESIS_MAIN, "genesis_seal_outpoint": l1_gen_op,
        "log_id": lid_1, "network": "main",
        "predecessor_chain": [{"checkpoint": cp3, "checkpoint_txid": tx_l0_3}],
        "predecessor_log_id": lid_0,
        "rec_b": rec_bad,
        "rec_b_inclusion": {
            "batch_proof": b2_pfs[d_rb],
            "checkpoint": cp2,
            "checkpoint_txid": tx_l0_2,
            "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves3, 1),
        },
        "role": "cred",
        "smt_proof_a": sl.smt_prove({}, dk),
        "smt_proof_b": sl.smt_prove(kv2, dk),
        "type": "seallink-log-fraud/1",
    }
    _must_schema("schemas/log.schema.json#/$defs/LogFraudProof", fraud_cross_epoch, "fraud_cross_epoch")

    fraud_cross_no_inc = copy.deepcopy(fraud_cross_epoch)
    del fraud_cross_no_inc["rec_b_inclusion"]
    _must_schema("schemas/log.schema.json#/$defs/LogFraudProof", fraud_cross_no_inc, "fraud_cross_no_inc")

    return {
        "ch": ch,
        "fraud_cross_epoch": fraud_cross_epoch,
        "fraud_cross_no_inc": fraud_cross_no_inc,
        "fraud_same_epoch": fraud_same_epoch,
    }


def _build_queued_rotation_fixture() -> dict[str, Any]:
    """Honest queued key rotation: rec_b signed under K_1 at h_a=100, K_1->K_2 rotated at h_intro=102."""
    now = 1750000000
    ch = _make_chain(120, now)
    k_own, k_c1, k_c2, k_seal = _kp("qr-own"), _kp("qr-c1"), _kp("qr-c2"), _kp("qr-seal")
    own_pol = {"kind": "key", "pk": k_own["comp"]}
    seal_pol = {"kind": "key", "pk": k_seal["comp"]}
    reg = {"txid": _h32("qr-reg"), "vout": 0}
    u1_tx, u2_tx = _h32("qr-u1"), _h32("qr-u2")
    nh = sv.make_name_history("id/qr", reg, own_pol, {"link": {"cred": k_c1["xonly"]}}, first_height=92, update_height=95, update_txid=u1_tx)
    spk_o = sl.compile_script_policy(own_pol)[0]
    nh["updates"].append({
        "block_hash": _h32("blk:102"),
        "confirmed_height": 102,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_o, name=b"id/qr", value=sl.jcs_encode({"link": {"cred": k_c2["xonly"]}})).hex(),
        "owner_policy": own_pol,
        "prev_input": {"sighash_bytes": [0x01], "txid": u1_tx, "vout": 0, "witness_policy": own_pol},
        "txid": u2_tx,
        "vout": 0,
    })
    for u in nh["updates"]:
        u["block_hash"] = _h32(f"blk:{u['confirmed_height']}")
    ch["names"]["id/qr"] = nh

    iss_pin1 = {"name": "id/qr", "owner_policy": own_pol, "registration": reg, "role_policy": {"m": 1, "pks": [k_c1["xonly"]]}}
    iss_pin2 = {"name": "id/qr", "owner_policy": own_pol, "registration": reg, "role_policy": {"m": 1, "pks": [k_c2["xonly"]]}}

    gen_tx = _h32("qr-gen")
    gen_op = {"txid": gen_tx, "vout": 1}
    tx_1, tx_2 = _h32("qr-cp1"), _h32("qr-cp2")
    ch["txs"][gen_tx] = {
        "block_hash": _h32("blk:99"), "block_time": ch["block_times"]["99"], "confirmed_height": 99,
        "inputs": [sv.make_segwit_input(_h32("qr-fund"), 0)],
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(seal_pol), "spent_by_txid": tx_1, "value_sat": 1000}},
    }
    lid_0 = sl.compute_log_id("main", GENESIS_MAIN, "cred", "id/qr", reg, gen_op)
    dk = f"cred:{_h32('qr-cred')}|*"

    # cp1 at h=100 (K_1 active): rev state_seq=1
    rev_p = {
        "denial_key": dk, "genesis": GENESIS_MAIN, "issued_at": now - 6000, "issuer": iss_pin1,
        "log_id": lid_0, "network": "main", "reason_code": "review", "role": "cred",
        "state_seq": 1, "type": "seallink-log-revocation/1",
    }
    rev_env = sl.sign_envelope(rev_p, [k_c1["sk"]])
    d_rev = sl.log_entry_digest(0x02, sl.content_addr(rev_env))
    b1_root, b1_pfs = sl.build_log_batch_root([d_rev])
    kv1 = {dk: sl.content_addr(rev_env)}
    cp1_p = {
        "batch_count": 1, "batch_root": b1_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.smt_root(kv1), "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": gen_op, "issuer": iss_pin1, "log_id": lid_0, "network": "main",
        "next_log_policy": seal_pol, "next_log_vout": 1, "prev_log_outpoint": gen_op,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp1 = sl.sign_envelope(cp1_p, [k_c1["sk"]])
    sid1 = sl.checkpoint_state_id(cp1_p)

    # Honest queued reinstatement rec_b signed under K_1 (active at h=100..101), committed in cp2 at h=102 (when K_2 rotated!)
    reinst_p = {
        "denial_key": dk, "genesis": GENESIS_MAIN, "issued_at": now - 5500, "issuer": iss_pin1,
        "log_id": lid_0, "network": "main", "prev_record_id": sl.content_addr(rev_env),
        "reason_code": "cleared", "role": "cred", "state_seq": 2, "type": "seallink-log-reinstatement/1",
    }
    reinst_env = sl.sign_envelope(reinst_p, [k_c1["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogReinstatement", reinst_env, "reinst_env")
    d_reinst = sl.log_entry_digest(0x03, sl.content_addr(reinst_env))
    b2_root, b2_pfs = sl.build_log_batch_root([d_reinst])
    kv2 = {dk: sl.content_addr(reinst_env)}
    leaves2 = [sl.ckpt_leaf(1, sid1)]
    cp2_p = {
        "batch_count": 1, "batch_root": b2_root, "checkpoints_root": sl.rfc9162_mth(leaves2).hex(),
        "cumulative_entries_count": 2, "denials_root": sl.smt_root(kv2), "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": gen_op, "issuer": iss_pin2, "log_id": lid_0, "network": "main",
        "next_log_policy": seal_pol, "next_log_vout": 1, "prev_checkpoint_id": sid1,
        "prev_log_outpoint": {"txid": tx_1, "vout": 1}, "role": "cred", "seq": 2,
        "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp2 = sl.sign_envelope(cp2_p, [k_c2["sk"]])
    _add_0x14_tx(ch, tx_1, 100, gen_tx, 1, cp1, seal_pol, spent_by=tx_2)
    _add_0x14_tx(ch, tx_2, 102, tx_1, 1, cp2, seal_pol, spent_by=None)

    fraud_no_inc = {
        "batch_proof": b1_pfs[d_rev],
        "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves2, 0),
        "cp_a": cp1, "cp_a_txid": tx_1,
        "cp_b": cp2, "cp_b_txid": tx_2,
        "fraud_mode": "revocation_omission",
        "genesis": GENESIS_MAIN, "genesis_seal_outpoint": gen_op,
        "log_id": lid_0, "network": "main",
        "rec_b": reinst_env,
        "revocation": rev_env,
        "role": "cred",
        "smt_proof": sl.smt_prove(kv2, dk),
        "type": "seallink-log-fraud/1",
    }
    _must_schema("schemas/log.schema.json#/$defs/LogFraudProof", fraud_no_inc, "fraud_no_inc")

    fraud_with_inc = {
        **copy.deepcopy(fraud_no_inc),
        "rec_b_inclusion": {
            "batch_proof": b2_pfs[d_reinst],
            "checkpoint": cp2,
            "checkpoint_txid": tx_2,
        },
    }
    _must_schema("schemas/log.schema.json#/$defs/LogFraudProof", fraud_with_inc, "fraud_with_inc")
    return {"ch": ch, "fraud_no_inc": fraud_no_inc, "fraud_with_inc": fraud_with_inc}


def test_regression_control() -> None:
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)

    # 1. Same-epoch over-jump fraud (L_0 seq 1 -> L_0 seq 2) IS cleanly convicted!
    fx_ce = _build_cross_epoch_fixture()
    r_same = ver.verify_log_fraud(fx_ce["fraud_same_epoch"], sv.ChainView(fx_ce["ch"]))
    assert r_same.verdict == "ADMIT", f"Same-epoch over-jump control failed: {r_same}"

    # 2. Honest queued rotation WITHOUT rec_b_inclusion IS cleanly acquitted (CHAIN_FRAME_INVALID)!
    fx_qr = _build_queued_rotation_fixture()
    r_acq = ver.verify_log_fraud(fx_qr["fraud_no_inc"], sv.ChainView(fx_qr["ch"]))
    assert r_acq.verdict == "REFUSE" and r_acq.refusal_code == "CHAIN_FRAME_INVALID", (
        f"Honest queued rotation acquittal control failed: {r_acq}"
    )


def test_demonstration_gap() -> None:
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)

    # Gap A: Same illegal state_seq=2 over-jump in L_0 seq 2 CANNOT be proven against L_1 seq 1:
    # without rec_b_inclusion delta=2 looks legal; WITH rec_b_inclusion=L_0 seq 2, L14770 rejects inc_b_lid != log_id!
    fx_ce = _build_cross_epoch_fixture()
    r_ce_no = ver.verify_log_fraud(fx_ce["fraud_cross_no_inc"], sv.ChainView(fx_ce["ch"]))
    r_ce_inc = ver.verify_log_fraud(fx_ce["fraud_cross_epoch"], sv.ChainView(fx_ce["ch"]))

    # Gap B: Attacker adding rec_b_inclusion=cp2 to the exact honest queued-rotation scenario FALSELY CONVICTS
    # the honest log LOG_COMPROMISED (directly contradicting SPEC-05 §6(4) L219's closed interval [h_a, h_intro])!
    fx_qr = _build_queued_rotation_fixture()
    r_qr_inc = ver.verify_log_fraud(fx_qr["fraud_with_inc"], sv.ChainView(fx_qr["ch"]))

    assert r_ce_inc.verdict == "ADMIT" and r_qr_inc.verdict == "REFUSE", (
        f"H-S4-06 GAP: (A) Cross-epoch over-jump fraud in L_0 seq 2 targeting L_1 seq 1 is UNPROVABLE: "
        f"without rec_b_inclusion={r_ce_no.verdict}({r_ce_no.refusal_code}), with rec_b_inclusion="
        f"{r_ce_inc.verdict}({r_ce_inc.refusal_code}); AND (B) Honest queued key rotation with rec_b_inclusion "
        f"was FALSELY CONVICTED LOG_COMPROMISED: {r_qr_inc.verdict}({r_qr_inc.details})!"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"DEMONSTRATION GAP REPRODUCED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED ERROR IN DEMONSTRATION GAP: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: test_demonstration_gap did not fail!", file=sys.stderr)
    sys.exit(3)
