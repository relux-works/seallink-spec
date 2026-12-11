#!/usr/bin/env python3
"""H-S4-03 Counterexample: Warm handover persisted-ancestor walk bypasses TrustedEpochAnchor (Badge I, tier-1).

Demonstrates:
  A verifier previously cold-started on an equivocating fork of L_0 (same log_id & log_root_height,
  persisting terminal L_0 at max_seq=1 with denials_root=SMT_EMPTY_ROOT and NO tea_verified_at).
  Later, the verifier pins an operator-independent TrustedEpochAnchor (TEA) for L_0 at seq=2
  (with a revocation in denials_root!). When the attacker presents L_1 handing over from the rogue
  persisted L_0 terminal head, `_authenticate_predecessor_chain` (L12400 -> `_join_warm_tea()`
  L12381-12396) stops the warm walk as soon as `cur_pred_lid == TEA["log_id"]` WITHOUT verifying
  `ex_pred.tea_verified_at == TEA.checkpoint_state_id`, `ex_pred.max_seq >= TEA.seq`, or exact
  6-field TEA identity match — returning ADMIT for L_1 and completely bypassing TrustedEpochAnchor!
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
    return sl.sha256(f"h-s4-03:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-03:{label}")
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
        "outputs": {
            "0": {"script_pubkey_hex": opret, "value_sat": 0},
            "1": v1_out,
        },
    }


def _build_fixture() -> dict[str, Any]:
    now = 1750000000
    ch_d = _make_chain(120, now)
    k_own = _kp("owner")
    k_not = _kp("notary")
    k_seal = _kp("seal")
    own_pol = {"kind": "key", "pk": k_own["comp"]}
    seal_pol = {"kind": "key", "pk": k_seal["comp"]}
    reg = {"txid": _h32("reg"), "vout": 0}
    nh = sv.make_name_history(
        "id/notary", reg, own_pol, {"link": {"notary": k_not["xonly"]}}, first_height=92, update_height=95
    )
    for u in nh["updates"]:
        u["block_hash"] = _h32(f"blk:{u['confirmed_height']}")
    ch_d["names"]["id/notary"] = nh
    iss_pin = {
        "name": "id/notary",
        "owner_policy": own_pol,
        "registration": reg,
        "role_policy": {"m": 1, "pks": [k_not["xonly"]]},
    }

    gen_tx = _h32("gen-tx")
    gen_op = {"txid": gen_tx, "vout": 1}
    tx_l0_rogue = _h32("l0-rogue-seq1-term")
    tx_l1_rogue = _h32("l1-rogue-seq1")
    lid_0 = sl.compute_log_id("main", GENESIS_MAIN, "notary", "id/notary", reg, gen_op)

    # Rogue fork L_0: terminates immediately at seq=1 with denials_root=SMT_EMPTY_ROOT
    cp_l0_rogue_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": gen_op,
        "handover_next_policy": seal_pol,
        "handover_next_vout": 1,
        "issuer": iss_pin,
        "log_id": lid_0,
        "network": "main",
        "prev_log_outpoint": gen_op,
        "role": "notary",
        "seq": 1,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l0_rogue = sl.sign_envelope(cp_l0_rogue_p, [k_not["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp_l0_rogue, "cp_l0_rogue")

    # Rogue L_1 hands over from rogue L_0 seq 1
    l1_gen_op = {"txid": tx_l0_rogue, "vout": 1}
    lid_1 = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", "id/notary", reg, l1_gen_op,
        predecessor_log_id=lid_0, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    cp_l1_rogue_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": l1_gen_op,
        "issuer": iss_pin,
        "log_id": lid_1,
        "network": "main",
        "next_log_policy": seal_pol,
        "next_log_vout": 1,
        "predecessor_log_id": lid_0,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "prev_log_outpoint": l1_gen_op,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l1_rogue = sl.sign_envelope(cp_l1_rogue_p, [k_not["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp_l1_rogue, "cp_l1_rogue")

    ch_d["txs"][gen_tx] = {
        "block_hash": _h32("blk:99"),
        "block_time": ch_d["block_times"]["99"],
        "confirmed_height": 99,
        "inputs": [sv.make_segwit_input(_h32("fund"), 0)],
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(seal_pol), "spent_by_txid": tx_l0_rogue, "value_sat": 1000}},
    }
    _add_0x14_tx(ch_d, tx_l0_rogue, 100, gen_tx, 1, cp_l0_rogue, seal_pol, spent_by=tx_l1_rogue)
    _add_0x14_tx(ch_d, tx_l1_rogue, 102, tx_l0_rogue, 1, cp_l1_rogue, seal_pol, spent_by=None)

    # Policy-pinned operator-independent TEA on L_0 at seq=2 (DIFFERENT state/denials_root from rogue L_0 seq=1!)
    tea_honest = {
        "checkpoint_state_id": _h32("honest-l0-seq2-sid"),
        "checkpoint_txid": _h32("honest-l0-seq2-tx"),
        "checkpoints_root": _h32("honest-l0-seq2-cr"),
        "denials_root": _h32("honest-l0-seq2-dr-with-revocation"),
        "genesis_seal_outpoint": gen_op,
        "issuer_name": "id/notary",
        "issuer_registration": reg,
        "log_id": lid_0,
        "log_root_height": 100,
        "next_log_policy": seal_pol,
        "next_log_vout": 1,
        "root_log_id": lid_0,
        "seq": 2,
        "terminal": False,
    }
    _must_schema("schemas/log.schema.json#/$defs/TrustedEpochAnchor", tea_honest, "tea_honest")

    return {
        "chain": ch_d,
        "cp_l0_rogue": cp_l0_rogue,
        "cp_l1_rogue": cp_l1_rogue,
        "lid_0": lid_0,
        "tea_honest": tea_honest,
        "tx_l0_rogue": tx_l0_rogue,
        "tx_l1_rogue": tx_l1_rogue,
    }


def _persist_rogue_l0_pre_tea(fx: dict[str, Any], ver: sv.Tier1Verifier) -> sv.FencedJournal:
    """Simulate cold-start verifier persisting rogue L_0 terminal head BEFORE TEA was pinned."""
    j = sv.FencedJournal(_h32("warm-pre-tea-j"), chain_scope=("main", GENESIS_MAIN))
    ch_pre = copy.deepcopy(fx["chain"])
    ch_pre["txs"][fx["tx_l0_rogue"]]["outputs"]["1"].pop("spent_by_txid", None)
    del ch_pre["txs"][fx["tx_l1_rogue"]]
    r0 = ver.verify_log_checkpoint(fx["cp_l0_rogue"], fx["tx_l0_rogue"], sv.ChainView(ch_pre), journal=j)
    assert r0.verdict == "ADMIT", f"Pre-TEA cold persist of L_0 failed: {r0}"
    assert "tea_verified_at" not in j.log_heads[fx["lid_0"]]
    assert j.log_heads[fx["lid_0"]]["max_seq"] == 1
    return j


def test_regression_control() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)

    # On a cold verifier (journal=None), presenting L_1_rogue with predecessor_chain=[L_0_rogue]
    # against tea_honest (seq=2) REFUSES CHAIN_FRAME_INVALID!
    r_cold = ver.verify_log_checkpoint(
        fx["cp_l1_rogue"],
        fx["tx_l1_rogue"],
        sv.ChainView(fx["chain"]),
        predecessor_chain=[{"checkpoint": fx["cp_l0_rogue"], "checkpoint_txid": fx["tx_l0_rogue"]}],
        trusted_epoch_anchor=fx["tea_honest"],
    )
    assert r_cold.verdict == "REFUSE" and r_cold.refusal_code == "CHAIN_FRAME_INVALID", (
        f"Cold TEA enforcement control failed: {r_cold}"
    )


def test_demonstration_gap() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    j_warm = _persist_rogue_l0_pre_tea(fx, ver)

    # Now policy pins tea_honest (L_0 seq=2 with revocations).
    # Presenting rogue L_1 (handing over from rogue L_0 seq=1, which NEVER passed through TEA seq=2!)
    # hits _authenticate_predecessor_chain L12400 -> _join_warm_tea(), bypassing TEA completely!
    r_warm = ver.verify_log_checkpoint(
        fx["cp_l1_rogue"],
        fx["tx_l1_rogue"],
        sv.ChainView(fx["chain"]),
        journal=j_warm,
        trusted_epoch_anchor=fx["tea_honest"],
    )
    assert r_warm.verdict == "REFUSE" and r_warm.refusal_code == "CHAIN_FRAME_INVALID", (
        f"H-S4-03 GAP: Warm handover persisted-ancestor walk bypassed TrustedEpochAnchor (L_0 seq=2) "
        f"using unverified pre-TEA persisted head (max_seq=1, no tea_verified_at): got "
        f"{r_warm.verdict}({r_warm.refusal_code}) instead of REFUSE(CHAIN_FRAME_INVALID)!"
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
