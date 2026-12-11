#!/usr/bin/env python3
"""H-S4-10 Counterexample: sp_cands unconditionally includes prev_head > cp.seq, breaking 0x0b rollback & is_head=False TEA proofs (Badge I + II, tier-2).

Demonstrates:
  1. Badge I (`verify_log_checkpoint` L14062-14065):
     When `journal.log_heads[L_0]` holds `prev_head` at `max_seq = 4` (confirmed at h = 103,
     tea_verified_at = TEA.sid), and non-terminal `TEA` is at `seq = 1` (h = 100):
     - Owner confirms `0x0b(role="log_seal", h_c = 103)` freezing `L_0` at `h < 103`, so `cp_seq3`
       (h = 102) is the valid frozen head (`is_head = True`, `allow_freeze_rollback = True`).
     - A presenter calling `verify_log_checkpoint(cp_seq3, ..., is_head=True, journal=j,
       trusted_epoch_anchor=TEA, head_inclusion_proof=hip_1_to_3)` (attaching the exact valid TEA
       catch-up proof required on cold verifiers!) hits L14062 which unconditionally appends
       `prev_head` (`max_seq = 4 > 3`) to `sp_cands`. `max(sp_cands)` selects `sp_base_seq = 4`
       (`sp_prev_sz = 3 > sp_new_sz = 2`) and REFUSES `CHAIN_FRAME_INVALID` — breaking the 0x0b
       rollback ratchet!
     - Identical refusal occurs on `verify_log_checkpoint(cp_seq3, ..., is_head=False, ...)` with
       valid TEA `head_inclusion_proof` whenever `TEA.seq < cp.seq < prev_head.max_seq`.
  2. Badge II (`SPEC-05 §6(1)` L162): `anchor_target_cp` omits defining the non-terminal predecessor
     TEA case when `head_checkpoint` is in a later epoch `L_1` (tools/ uses `pred_cps_map[L_0]`).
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
    return sl.sha256(f"h-s4-10:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-10:{label}")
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


def _build_fixture() -> dict[str, Any]:
    now = 1750000000
    tip = 120
    k_own, k_c, k_seal = _kp("own"), _kp("cred"), _kp("seal")
    own_pol = {"kind": "key", "pk": k_own["comp"]}
    seal_pol = {"kind": "key", "pk": k_seal["comp"]}
    reg = {"txid": _h32("reg"), "vout": 0}
    u1_tx = _h32("u1")
    u2_tx = _h32("u2-0x0b-log-seal")

    iss_pin = {"name": "id/iss", "owner_policy": own_pol, "registration": reg, "role_policy": {"m": 1, "pks": [k_c["xonly"]]}}
    gen_tx = _h32("gen")
    gen_op = {"txid": gen_tx, "vout": 1}
    txs = [_h32(f"cp{i}") for i in range(1, 5)]
    lid_0 = sl.compute_log_id("main", GENESIS_MAIN, "cred", "id/iss", reg, gen_op)

    cps: list[dict[str, Any]] = []
    sids: list[str] = []
    leaves: list[bytes] = []
    for seq in range(1, 5):
        cr = sl.EMPTY_CHECKPOINTS_ROOT if seq == 1 else sl.rfc9162_mth(leaves).hex()
        p: dict[str, Any] = {
            "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": cr,
            "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": gen_op, "issuer": iss_pin, "log_id": lid_0, "network": "main",
            "next_log_policy": seal_pol, "next_log_vout": 1,
            "prev_log_outpoint": gen_op if seq == 1 else {"txid": txs[seq - 2], "vout": 1},
            "role": "cred", "seq": seq, "terminal": False, "type": "seallink-log-checkpoint/1",
        }
        if seq >= 2:
            p["prev_checkpoint_id"] = sids[-1]
        env = sl.sign_envelope(p, [k_c["sk"]])
        _must_schema("schemas/log.schema.json#/$defs/LogCheckpoint", env, f"cp_{seq}")
        sid = sl.checkpoint_state_id(p)
        cps.append(env)
        sids.append(sid)
        leaves.append(sl.ckpt_leaf(seq, sid))

    tea = {
        "checkpoint_state_id": sids[0],
        "checkpoint_txid": txs[0],
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": gen_op,
        "issuer_name": "id/iss",
        "issuer_registration": reg,
        "log_id": lid_0,
        "log_root_height": 100,
        "next_log_policy": seal_pol,
        "next_log_vout": 1,
        "root_log_id": lid_0,
        "seq": 1,
        "terminal": False,
    }
    _must_schema("schemas/log.schema.json#/$defs/TrustedEpochAnchor", tea, "tea")

    hip_1_to_3 = sl.rfc9162_inclusion_proof(leaves[:2], 0)  # seq=1 leaf inside seq=3 checkpoints_root (tree_size=2)
    hip_1_to_4 = sl.rfc9162_inclusion_proof(leaves[:3], 0)  # seq=1 leaf inside seq=4 checkpoints_root (tree_size=3)

    # Chain BEFORE 0x0b(log_seal)
    ch_pre = _make_chain(tip, now)
    nh_pre = sv.make_name_history("id/iss", reg, own_pol, {"link": {"cred": k_c["xonly"]}}, first_height=92, update_height=95, update_txid=u1_tx)
    for u in nh_pre["updates"]:
        u["block_hash"] = _h32(f"blk:{u['confirmed_height']}")
    ch_pre["names"]["id/iss"] = nh_pre
    ch_pre["txs"][gen_tx] = {
        "block_hash": _h32("blk:99"), "block_time": ch_pre["block_times"]["99"], "confirmed_height": 99,
        "inputs": [sv.make_segwit_input(_h32("fund"), 0)],
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(seal_pol), "spent_by_txid": txs[0], "value_sat": 1000}},
    }
    for i in range(4):
        _add_0x14_tx(
            ch_pre, txs[i], 100 + i,
            gen_tx if i == 0 else txs[i - 1], 1, cps[i], seal_pol,
            spent_by=txs[i + 1] if i < 3 else None,
        )

    # Chain AFTER 0x0b(role="log_seal", h_c=103) at h=104 (freezing seq 4 at h=103, making seq 3 at h=102 the frozen head!)
    ch_frozen = copy.deepcopy(ch_pre)
    ls_break = {
        "genesis": GENESIS_MAIN, "h_c": 103, "issuer": {"name": "id/iss", "registration": reg},
        "name_input": {"txid": u1_tx, "vout": 0}, "role": "log_seal", "type": "seallink-credential-break/1",
    }
    op_0x0b_ls = sl.encode_opreturn(0x0B, sl.signing_digest(ls_break).hex(), h_c=103).hex()
    spk_o = sl.compile_script_policy(own_pol)[0]
    ch_frozen["names"]["id/iss"]["updates"].append({
        "block_hash": _h32("blk:104"),
        "confirmed_height": 104,
        "op": "NAME_UPDATE",
        "opreturn_hex": op_0x0b_ls,
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_o, name=b"id/iss", value=sl.jcs_encode({"link": {"cred": k_c["xonly"]}})).hex(),
        "owner_policy": own_pol,
        "prev_input": {"sighash_bytes": [0x01], "txid": u1_tx, "vout": 0, "witness_policy": own_pol},
        "txid": u2_tx,
        "vout": 0,
    })

    return {
        "ch_frozen": ch_frozen,
        "ch_pre": ch_pre,
        "cps": cps,
        "hip_1_to_3": hip_1_to_3,
        "hip_1_to_4": hip_1_to_4,
        "lid_0": lid_0,
        "tea": tea,
        "txs": txs,
    }


def _persist_seq4(fx: dict[str, Any], ver: sv.Tier1Verifier) -> sv.FencedJournal:
    j = sv.FencedJournal(_h32("j-seq4"), chain_scope=("main", GENESIS_MAIN))
    r4 = ver.verify_log_checkpoint(
        fx["cps"][3], fx["txs"][3], sv.ChainView(fx["ch_pre"]),
        journal=j, trusted_epoch_anchor=fx["tea"], head_inclusion_proof=fx["hip_1_to_4"],
    )
    assert r4.verdict == "ADMIT", f"Failed to persist seq 4: {r4}"
    assert j.log_heads[fx["lid_0"]]["max_seq"] == 4
    return j


def test_regression_control() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)

    # 1. Cold verifier (journal=None) ADMITs frozen head cp_seq3 with valid TEA head_inclusion_proof!
    r_cold = ver.verify_log_checkpoint(
        fx["cps"][2], fx["txs"][2], sv.ChainView(fx["ch_frozen"]),
        is_head=True, trusted_epoch_anchor=fx["tea"], head_inclusion_proof=fx["hip_1_to_3"],
    )
    assert r_cold.verdict == "ADMIT", f"Cold frozen-head TEA proof control failed: {r_cold}"

    # 2. Warm verifier at seq=4 ADMITs frozen head cp_seq3 when head_inclusion_proof is omitted!
    j_omit = _persist_seq4(fx, ver)
    r_omit = ver.verify_log_checkpoint(
        fx["cps"][2], fx["txs"][2], sv.ChainView(fx["ch_frozen"]),
        is_head=True, journal=j_omit, trusted_epoch_anchor=fx["tea"],
    )
    assert r_omit.verdict == "ADMIT" and j_omit.log_heads[fx["lid_0"]]["max_seq"] == 3, (
        f"Warm 0x0b rollback without hip control failed: {r_omit}"
    )


def test_demonstration_gap() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)

    # Gap 1: Warm verifier at seq=4 receiving frozen head cp_seq3 WITH the exact valid TEA
    # head_inclusion_proof (hip_1_to_3) REFUSES CHAIN_FRAME_INVALID because L14062 unconditionally
    # adds prev_head (seq=4 > 3) into sp_cands!
    j_rb = _persist_seq4(fx, ver)
    r_rb_hip = ver.verify_log_checkpoint(
        fx["cps"][2], fx["txs"][2], sv.ChainView(fx["ch_frozen"]),
        is_head=True, journal=j_rb, trusted_epoch_anchor=fx["tea"], head_inclusion_proof=fx["hip_1_to_3"],
    )

    # Gap 2: Same failure on historical is_head=False verification of cp_seq3 (TEA.seq=1 < 3 < max_seq=4)
    j_hist = _persist_seq4(fx, ver)
    r_hist_hip = ver.verify_log_checkpoint(
        fx["cps"][2], fx["txs"][2], sv.ChainView(fx["ch_pre"]),
        is_head=False, journal=j_hist, trusted_epoch_anchor=fx["tea"], head_inclusion_proof=fx["hip_1_to_3"],
    )

    assert r_rb_hip.verdict == "ADMIT" and r_hist_hip.verdict == "ADMIT", (
        f"H-S4-10 GAP: sp_cands (L14062) unconditionally includes prev_head (max_seq=4 > cp.seq=3), "
        f"refusing valid TEA head_inclusion_proof on BOTH 0x0b rollback is_head=True "
        f"({r_rb_hip.verdict}/{r_rb_hip.refusal_code}) AND historical is_head=False "
        f"({r_hist_hip.verdict}/{r_hist_hip.refusal_code})!"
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
