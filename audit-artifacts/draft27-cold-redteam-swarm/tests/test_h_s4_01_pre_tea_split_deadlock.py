#!/usr/bin/env python3
"""H-S4-01 Counterexample: Pre-TEA predecessor_chain split deadlock (Badge I warm + Badge II cold, tier-1).

Demonstrates:
  1. Badge II (cold rulebook self-deadlock): SPEC-05 §6(1) Branch (ii) requires cold verifiers to
     authenticate a pre-TEA epoch L_0's terminal checkpoint from a pre-TEA predecessor_chain suffix,
     while SPEC-05 §6(1) Item 2 ("Strict stop-at-TEA") unconditionally mandates terminating Pass 1 at
     TEA and rejecting any trailing predecessor_chain entry below TEA with CHAIN_FRAME_INVALID.
     Unmodified tools/seallink_verifier.py only survives the cold case via an undocumented helper
     `_split_predecessor_chain_at_tea` (L11903-11925) absent from the specification.
  2. Badge I (real implementation bug in `_split_predecessor_chain_at_tea` L11919): Even tools/
     breaks on a warm verifier where non-terminal TEA epoch L_1's terminal checkpoint L_1_term is
     already persisted in FencedJournal (with tea_verified_at == TEA.checkpoint_state_id), head is
     in L_2, and the presenter supplies predecessor_chain = [L_0_term] strictly for pre-TEA L_0
     (omitting already-warm L_1_term). Because L11919 gates matching `tea.predecessor_log_id`
     strictly on `tea.get("terminal") is True`, `_split_predecessor_chain_at_tea` returns
     `([L_0_term], None)` instead of `(None, [L_0_term])` and refuses CHAIN_FRAME_INVALID.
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
    return sl.sha256(f"h-s4-01:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-01:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _must_schema(schema_ref: str, obj: Any, label: str) -> None:
    err = sv.validate_against_schema(schema_ref, obj, require_jsonschema=True)
    assert err is None, f"Draft 2020-12 schema failure on {label} ({schema_ref}): {err}"


def _make_base_chain(tip_height: int, now: int) -> dict[str, Any]:
    blocks: dict[str, int] = {}
    block_times: dict[str, int] = {}
    for h in range(90, tip_height + 1):
        bh = _h32(f"blk:{h}")
        blocks[bh] = h
        block_times[str(h)] = (now - 15) - (tip_height - h) * 600
    tip_hash = _h32(f"blk:{tip_height}")
    return {
        "best_header_height": tip_height,
        "block_times": block_times,
        "blocks": blocks,
        "clock_watermark": now - 100,
        "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip_height, "id": "peer-1"}],
        "genesis": GENESIS_MAIN,
        "in_ibd": False,
        "names": {},
        "network": "main",
        "node_reachable": True,
        "now": now,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": tip_hash, "height": tip_height},
            "start": {"hash": tip_hash, "height": tip_height},
        },
        "tip_first_sight": now - 5,
        "tip_hash": tip_hash,
        "tip_header_time": now - 10,
        "tip_height": tip_height,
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
    bh = _h32(f"blk:{height}")
    opret = sl.encode_opreturn(0x14, sl.content_addr(cp_env)).hex()
    v1_out: dict[str, Any] = {"script_pubkey_hex": _spk_hex(v1_pol), "value_sat": 1000}
    if spent_by is not None:
        v1_out["spent_by_txid"] = spent_by
    chain_d["txs"][txid] = {
        "block_hash": bh,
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
    tip = 130
    ch_d = _make_base_chain(tip, now)

    k_own = _kp("issuer-owner")
    k_cred = _kp("issuer-cred")
    k_subj = _kp("subj-key")
    k_seal = _kp("seal")

    own_pol = {"kind": "key", "pk": k_own["comp"]}
    seal_pol = {"kind": "key", "pk": k_seal["comp"]}
    reg = {"txid": _h32("iss-reg"), "vout": 0}
    nh = sv.make_name_history(
        "id/issuer",
        reg,
        own_pol,
        {"link": {"cred": k_cred["xonly"]}},
        first_height=92,
        update_height=95,
    )
    for u in nh["updates"]:
        u["block_hash"] = _h32(f"blk:{u['confirmed_height']}")
    ch_d["names"]["id/issuer"] = nh
    iss_pin = {
        "name": "id/issuer",
        "owner_policy": own_pol,
        "registration": reg,
        "role_policy": {"m": 1, "pks": [k_cred["xonly"]]},
    }

    # Genesis funding tx for L_0
    gen_tx = _h32("l0-gen-tx")
    gen_op = {"txid": gen_tx, "vout": 1}
    tx_l0_1 = _h32("l0-cp1")
    tx_l0_2 = _h32("l0-cp2-term")
    tx_l1_1 = _h32("l1-cp1-tea")
    tx_l1_2 = _h32("l1-cp2-term")
    tx_l2_1 = _h32("l2-cp1-head")

    ch_d["txs"][gen_tx] = {
        "block_hash": _h32("blk:99"),
        "block_time": ch_d["block_times"]["99"],
        "confirmed_height": 99,
        "inputs": [sv.make_segwit_input(_h32("l0-fund"), 0)],
        "outputs": {
            "1": {"script_pubkey_hex": _spk_hex(seal_pol), "spent_by_txid": tx_l0_1, "value_sat": 1000}
        },
    }

    lid_0 = sl.compute_log_id("main", GENESIS_MAIN, "cred", "id/issuer", reg, gen_op)

    # Credential committed in pre-TEA epoch L_0 seq 1
    cred_p = {
        "claims": {"tier": "gold"},
        "credential_kind": "org.example/membership",
        "genesis": GENESIS_MAIN,
        "issued_at": now - 10000,
        "issuer": iss_pin,
        "lifecycle": "log_tracked",
        "log_id": lid_0,
        "network": "main",
        "not_before_height": 100,
        "subject": {"key": k_subj["xonly"], "mode": "key"},
        "type": "seallink-credential/1",
    }
    cred_env = sl.sign_envelope(cred_p, [k_cred["sk"]])
    _must_schema("schemas/credential.schema.json#/$defs/Credential", cred_env, "cred_env")
    cred_id = sl.object_id(cred_p)
    d_cred = sl.log_entry_digest(0x01, sl.content_addr(cred_env))
    l0_b1_root, l0_b1_pfs = sl.build_log_batch_root([d_cred])

    # L_0 seq 1 (contains cred_env)
    cp_l0_1_p = {
        "batch_count": 1,
        "batch_root": l0_b1_root,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": gen_op,
        "issuer": iss_pin,
        "log_id": lid_0,
        "network": "main",
        "next_log_policy": seal_pol,
        "next_log_vout": 1,
        "prev_log_outpoint": gen_op,
        "role": "cred",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l0_1 = sl.sign_envelope(cp_l0_1_p, [k_cred["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp_l0_1, "cp_l0_1")
    sid_l0_1 = sl.checkpoint_state_id(cp_l0_1_p)
    l0_leaves = [sl.ckpt_leaf(1, sid_l0_1)]
    l0_cr2 = sl.rfc9162_mth(l0_leaves).hex()

    # L_0 seq 2 (terminal handover -> L_1)
    cp_l0_2_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": l0_cr2,
        "cumulative_entries_count": 1,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": gen_op,
        "handover_next_policy": seal_pol,
        "handover_next_vout": 1,
        "issuer": iss_pin,
        "log_id": lid_0,
        "network": "main",
        "prev_checkpoint_id": sid_l0_1,
        "prev_log_outpoint": {"txid": tx_l0_1, "vout": 1},
        "role": "cred",
        "seq": 2,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l0_2 = sl.sign_envelope(cp_l0_2_p, [k_cred["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp_l0_2, "cp_l0_2")
    l0_cpr = sl.rfc9162_inclusion_proof(l0_leaves, 0)

    # L_1 (predecessor = L_0); seq 1 is non-terminal TEA, seq 2 is terminal handover -> L_2
    l1_gen_op = {"txid": tx_l0_2, "vout": 1}
    lid_1 = sl.compute_log_id(
        "main", GENESIS_MAIN, "cred", "id/issuer", reg, l1_gen_op,
        predecessor_log_id=lid_0, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    cp_l1_1_p = {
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
        "role": "cred",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l1_1 = sl.sign_envelope(cp_l1_1_p, [k_cred["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp_l1_1, "cp_l1_1")
    sid_l1_1 = sl.checkpoint_state_id(cp_l1_1_p)
    l1_cr2 = sl.rfc9162_mth([sl.ckpt_leaf(1, sid_l1_1)]).hex()

    cp_l1_2_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": l1_cr2,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": l1_gen_op,
        "handover_next_policy": seal_pol,
        "handover_next_vout": 1,
        "issuer": iss_pin,
        "log_id": lid_1,
        "network": "main",
        "predecessor_log_id": lid_0,
        "prev_checkpoint_id": sid_l1_1,
        "prev_log_outpoint": {"txid": tx_l1_1, "vout": 1},
        "role": "cred",
        "seq": 2,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l1_2 = sl.sign_envelope(cp_l1_2_p, [k_cred["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp_l1_2, "cp_l1_2")

    # L_2 (predecessor = L_1); seq 1 is active head
    l2_gen_op = {"txid": tx_l1_2, "vout": 1}
    lid_2 = sl.compute_log_id(
        "main", GENESIS_MAIN, "cred", "id/issuer", reg, l2_gen_op,
        predecessor_log_id=lid_1, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    cp_l2_1_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": l2_gen_op,
        "issuer": iss_pin,
        "log_id": lid_2,
        "network": "main",
        "next_log_policy": seal_pol,
        "next_log_vout": 1,
        "predecessor_log_id": lid_1,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "prev_log_outpoint": l2_gen_op,
        "role": "cred",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l2_1 = sl.sign_envelope(cp_l2_1_p, [k_cred["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp_l2_1, "cp_l2_1")

    _add_0x14_tx(ch_d, tx_l0_1, 100, gen_tx, 1, cp_l0_1, seal_pol, spent_by=tx_l0_2)
    _add_0x14_tx(ch_d, tx_l0_2, 102, tx_l0_1, 1, cp_l0_2, seal_pol, spent_by=tx_l1_1)
    _add_0x14_tx(ch_d, tx_l1_1, 104, tx_l0_2, 1, cp_l1_1, seal_pol, spent_by=tx_l1_2)
    _add_0x14_tx(ch_d, tx_l1_2, 106, tx_l1_1, 1, cp_l1_2, seal_pol, spent_by=tx_l2_1)
    _add_0x14_tx(ch_d, tx_l2_1, 108, tx_l1_2, 1, cp_l2_1, seal_pol, spent_by=None)

    tea = {
        "checkpoint_state_id": sid_l1_1,
        "checkpoint_txid": tx_l1_1,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": l1_gen_op,
        "issuer_name": "id/issuer",
        "issuer_registration": reg,
        "log_id": lid_1,
        "log_root_height": 100,
        "next_log_policy": seal_pol,
        "next_log_vout": 1,
        "predecessor_log_id": lid_0,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "root_log_id": lid_0,
        "seq": 1,
        "terminal": False,
    }
    _must_schema("schemas/log.schema.json#/$defs/TrustedEpochAnchor", tea, "tea")

    smt_pf = sl.smt_prove({}, f"cred:{cred_id}|*")
    base_log_ctx = {
        "batch_proof": l0_b1_pfs[d_cred],
        "checkpoint": cp_l0_1,
        "checkpoint_txid": tx_l0_1,
        "checkpoints_proof": l0_cpr,
        "head_checkpoint": cp_l2_1,
        "head_checkpoint_txid": tx_l2_1,
        "smt_proof": smt_pf,
    }
    l0_ent = {"checkpoint": cp_l0_2, "checkpoint_txid": tx_l0_2}
    l1_ent = {"checkpoint": cp_l1_2, "checkpoint_txid": tx_l1_2}

    return {
        "base_log_ctx": base_log_ctx,
        "chain": ch_d,
        "cp_l1_2": cp_l1_2,
        "cred_env": cred_env,
        "l0_ent": l0_ent,
        "l1_ent": l1_ent,
        "tea": tea,
        "tx_l1_2": tx_l1_2,
    }


def _make_warm_journal(fx: dict[str, Any], ver: sv.Tier1Verifier) -> sv.FencedJournal:
    """Warm verifier starting from non-terminal TEA in L_1, advancing cleanly to L_1_term."""
    j = sv.FencedJournal(_h32("warm-j"), chain_scope=("main", GENESIS_MAIN))
    ch = sv.ChainView(copy.deepcopy(fx["chain"]))
    # First verify L_1_term (non-head check via direct verify_log_checkpoint with is_head=True on a pre-L2 chain view)
    ch_pre_l2 = copy.deepcopy(fx["chain"])
    ch_pre_l2["txs"][fx["tx_l1_2"]]["outputs"]["1"].pop("spent_by_txid", None)
    del ch_pre_l2["txs"][fx["base_log_ctx"]["head_checkpoint_txid"]]
    r1 = ver.verify_log_checkpoint(
        fx["cp_l1_2"], fx["tx_l1_2"], sv.ChainView(ch_pre_l2), journal=j, trusted_epoch_anchor=fx["tea"]
    )
    assert r1.verdict == "ADMIT", f"Failed to warm-persist L_1_term: {r1}"
    assert j.log_heads[fx["tea"]["log_id"]].get("tea_verified_at") == fx["tea"]["checkpoint_state_id"]
    return j


def test_regression_control() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)

    # Full cold predecessor_chain = [L_1_term, L_0_term] passes schema and ADMITs in tools/
    # (via undocumented _split_predecessor_chain_at_tea, contradicting SPEC-05 §6(1) Item 2!)
    ctx_full = {**copy.deepcopy(fx["base_log_ctx"]), "predecessor_chain": [fx["l1_ent"], fx["l0_ent"]]}
    _must_schema("schemas/runner-contract.schema.json#/$defs/LogCtx", ctx_full, "ctx_full")
    res_cold = ver.verify_credential(
        fx["cred_env"], None, sv.ChainView(fx["chain"]), log_ctx=ctx_full, trusted_epoch_anchor=fx["tea"]
    )
    assert res_cold.verdict == "ADMIT", f"Cold regression control failed: {res_cold}"

    # Same full [L_1_term, L_0_term] also ADMITs on warm journal
    j_warm = _make_warm_journal(fx, ver)
    res_warm_full = ver.verify_credential(
        fx["cred_env"], None, sv.ChainView(fx["chain"]), log_ctx=ctx_full, journal=j_warm, trusted_epoch_anchor=fx["tea"]
    )
    assert res_warm_full.verdict == "ADMIT", f"Warm full-chain control failed: {res_warm_full}"


def test_demonstration_gap() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    j_warm = _make_warm_journal(fx, ver)

    # Warm verifier already holds verified terminal L_1_term in journal.log_heads[L_1] (with tea_verified_at == TEA),
    # so L_2 -> L_1 handover requires 0 cold hops; presenter passes ONLY pre-TEA [L_0_term] for L_0 binding.
    ctx_warm_pre_tea = {**copy.deepcopy(fx["base_log_ctx"]), "predecessor_chain": [fx["l0_ent"]]}
    _must_schema("schemas/runner-contract.schema.json#/$defs/LogCtx", ctx_warm_pre_tea, "ctx_warm_pre_tea")

    res = ver.verify_credential(
        fx["cred_env"],
        None,
        sv.ChainView(fx["chain"]),
        log_ctx=ctx_warm_pre_tea,
        journal=j_warm,
        trusted_epoch_anchor=fx["tea"],
    )
    assert res.verdict == "ADMIT", (
        f"H-S4-01 GAP: Warm verifier with persisted terminal L_1 (non-terminal TEA) refused valid pre-TEA "
        f"L_0 credential with predecessor_chain=[L_0_term]: got {res.verdict}({res.refusal_code}) because "
        f"_split_predecessor_chain_at_tea (L11919) gates matching tea.predecessor_log_id strictly on "
        f"tea.terminal == True (AND SPEC-05 §6(1) Item 2 forbids trailing entries below TEA altogether)."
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
