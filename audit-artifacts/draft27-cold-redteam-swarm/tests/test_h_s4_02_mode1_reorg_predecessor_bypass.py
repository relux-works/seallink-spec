#!/usr/bin/env python3
"""H-S4-02 Counterexample: Mode-1 equivocation & revocation-erasure bypass via reorged terminal predecessor (Badge I, tier-1).

Demonstrates:
  On a shallow reorg, an equivocating log operator who previously published L_0 seq 1 -> seq 2
  (terminal=False) -> seq 3 (revoking cred_bad, persisted in FencedJournal as max_seq=3) mines
  Fork B replacing L_0 seq 2 with a terminal handover checkpoint (seq=2 < prev_head.max_seq=3,
  terminal=True, denials_root=SMT_EMPTY_ROOT — erasing seq 3's revocation!) and immediately
  hands over to fresh epoch L_1 seq 1.
  Because _authenticate_predecessor_chain Pass 2 (L12549) verifies L_0 seq 2 with is_head=False
  and verify_log_checkpoint (L13797) gates `p["seq"] < ex_head["max_seq"]` strictly on
  `is_head == True`, ALL Mode-1 equivocation checks are bypassed: unmodified
  tools/seallink_verifier.py returns ADMIT for BOTH L_1 seq 1 AND the revoked credential cred_bad
  with ZERO LOG_COMPROMISED closure!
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
    return sl.sha256(f"h-s4-02:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-02:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _must_schema(schema_ref: str, obj: Any, label: str) -> None:
    err = sv.validate_against_schema(schema_ref, obj, require_jsonschema=True)
    assert err is None, f"Draft 2020-12 schema failure on {label} ({schema_ref}): {err}"


def _make_chain(tip: int, now: int, fork_tag: str, split_h: int) -> dict[str, Any]:
    blocks: dict[str, int] = {}
    block_times: dict[str, int] = {}
    for h in range(90, tip + 1):
        tag = "common" if h < split_h else fork_tag
        bh = _h32(f"blk:{tag}:{h}")
        blocks[bh] = h
        block_times[str(h)] = (now - 15) - (tip - h) * 600
    tip_hash = _h32(f"blk:{fork_tag}:{tip}")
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
    block_hash: str,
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
        "block_hash": block_hash,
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
    k_own = _kp("owner")
    k_cred = _kp("cred")
    k_subj = _kp("subj")
    k_seal = _kp("seal")
    own_pol = {"kind": "key", "pk": k_own["comp"]}
    seal_pol = {"kind": "key", "pk": k_seal["comp"]}
    reg = {"txid": _h32("reg"), "vout": 0}
    iss_pin = {
        "name": "id/issuer",
        "owner_policy": own_pol,
        "registration": reg,
        "role_policy": {"m": 1, "pks": [k_cred["xonly"]]},
    }
    name_hist = sv.make_name_history(
        "id/issuer", reg, own_pol, {"link": {"cred": k_cred["xonly"]}}, first_height=92, update_height=95
    )
    for u in name_hist["updates"]:
        u["block_hash"] = _h32(f"blk:common:{u['confirmed_height']}")

    gen_tx = _h32("gen-tx")
    gen_op = {"txid": gen_tx, "vout": 1}
    tx_l0_1 = _h32("l0-cp1")
    tx_l0_2a = _h32("l0-cp2-forkA")
    tx_l0_3a = _h32("l0-cp3-forkA")
    tx_l0_2b = _h32("l0-cp2-forkB-term")
    tx_l1_1b = _h32("l1-cp1-forkB")

    lid_0 = sl.compute_log_id("main", GENESIS_MAIN, "cred", "id/issuer", reg, gen_op)

    cred_p = {
        "claims": {"role": "admin"},
        "credential_kind": "org.example/access",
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
    b1_root, b1_pfs = sl.build_log_batch_root([d_cred])

    # Common L_0 seq 1 at h=100 (issues cred_env)
    cp_l0_1_p = {
        "batch_count": 1,
        "batch_root": b1_root,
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
    cr_2 = sl.rfc9162_mth([sl.ckpt_leaf(1, sid_l0_1)]).hex()

    # Fork A: L_0 seq 2 (terminal=False, h=101) -> L_0 seq 3 (REVOKES cred_env!, h=102)
    cp_l0_2a_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": cr_2,
        "cumulative_entries_count": 1,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": gen_op,
        "issuer": iss_pin,
        "log_id": lid_0,
        "network": "main",
        "next_log_policy": seal_pol,
        "next_log_vout": 1,
        "prev_checkpoint_id": sid_l0_1,
        "prev_log_outpoint": {"txid": tx_l0_1, "vout": 1},
        "role": "cred",
        "seq": 2,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l0_2a = sl.sign_envelope(cp_l0_2a_p, [k_cred["sk"]])
    sid_l0_2a = sl.checkpoint_state_id(cp_l0_2a_p)
    cr_3a = sl.rfc9162_mth([sl.ckpt_leaf(1, sid_l0_1), sl.ckpt_leaf(2, sid_l0_2a)]).hex()

    rev_p = {
        "denial_key": f"cred:{cred_id}|*",
        "genesis": GENESIS_MAIN,
        "issued_at": now - 5000,
        "issuer": iss_pin,
        "log_id": lid_0,
        "network": "main",
        "reason_code": "key_compromise",
        "role": "cred",
        "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }
    rev_env = sl.sign_envelope(rev_p, [k_cred["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogRevocation", rev_env, "rev_env")
    d_rev = sl.log_entry_digest(0x02, sl.content_addr(rev_env))
    b3_root, _ = sl.build_log_batch_root([d_rev])
    dr_3a = sl.smt_root({f"cred:{cred_id}|*": sl.content_addr(rev_env)})

    cp_l0_3a_p = {
        "batch_count": 1,
        "batch_root": b3_root,
        "checkpoints_root": cr_3a,
        "cumulative_entries_count": 2,
        "denials_root": dr_3a,
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": gen_op,
        "issuer": iss_pin,
        "log_id": lid_0,
        "network": "main",
        "next_log_policy": seal_pol,
        "next_log_vout": 1,
        "prev_checkpoint_id": sid_l0_2a,
        "prev_log_outpoint": {"txid": tx_l0_2a, "vout": 1},
        "role": "cred",
        "seq": 3,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l0_3a = sl.sign_envelope(cp_l0_3a_p, [k_cred["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp_l0_3a, "cp_l0_3a")

    # Fork A chain (tip = 110)
    ch_a = _make_chain(110, now, "forkA", split_h=101)
    ch_a["names"]["id/issuer"] = copy.deepcopy(name_hist)
    ch_a["txs"][gen_tx] = {
        "block_hash": _h32("blk:common:99"),
        "block_time": ch_a["block_times"]["99"],
        "confirmed_height": 99,
        "inputs": [sv.make_segwit_input(_h32("fund"), 0)],
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(seal_pol), "spent_by_txid": tx_l0_1, "value_sat": 1000}},
    }
    _add_0x14_tx(ch_a, tx_l0_1, 100, _h32("blk:common:100"), gen_tx, 1, cp_l0_1, seal_pol, spent_by=tx_l0_2a)
    _add_0x14_tx(ch_a, tx_l0_2a, 101, _h32("blk:forkA:101"), tx_l0_1, 1, cp_l0_2a, seal_pol, spent_by=tx_l0_3a)
    _add_0x14_tx(ch_a, tx_l0_3a, 102, _h32("blk:forkA:102"), tx_l0_2a, 1, cp_l0_3a, seal_pol, spent_by=None)

    # Fork B: Equivocating operator replaces L_0 seq 2 with terminal=True (denials_root = SMT_EMPTY_ROOT)
    # and hands over directly to L_1 seq 1, ERASING seq 3's revocation!
    cp_l0_2b_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": cr_2,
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
    cp_l0_2b = sl.sign_envelope(cp_l0_2b_p, [k_cred["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp_l0_2b, "cp_l0_2b")

    l1_gen_op = {"txid": tx_l0_2b, "vout": 1}
    lid_1 = sl.compute_log_id(
        "main", GENESIS_MAIN, "cred", "id/issuer", reg, l1_gen_op,
        predecessor_log_id=lid_0, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    cp_l1_1b_p = {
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
    cp_l1_1b = sl.sign_envelope(cp_l1_1b_p, [k_cred["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp_l1_1b, "cp_l1_1b")

    ch_b = _make_chain(115, now, "forkB", split_h=101)
    ch_b["names"]["id/issuer"] = copy.deepcopy(name_hist)
    ch_b["txs"][gen_tx] = {
        "block_hash": _h32("blk:common:99"),
        "block_time": ch_b["block_times"]["99"],
        "confirmed_height": 99,
        "inputs": [sv.make_segwit_input(_h32("fund"), 0)],
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(seal_pol), "spent_by_txid": tx_l0_1, "value_sat": 1000}},
    }
    _add_0x14_tx(ch_b, tx_l0_1, 100, _h32("blk:common:100"), gen_tx, 1, cp_l0_1, seal_pol, spent_by=tx_l0_2b)
    _add_0x14_tx(ch_b, tx_l0_2b, 101, _h32("blk:forkB:101"), tx_l0_1, 1, cp_l0_2b, seal_pol, spent_by=tx_l1_1b)
    _add_0x14_tx(ch_b, tx_l1_1b, 102, _h32("blk:forkB:102"), tx_l0_2b, 1, cp_l1_1b, seal_pol, spent_by=None)

    l0_cpr = sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, sid_l0_1)], 0)
    smt_absent = sl.smt_prove({}, f"cred:{cred_id}|*")
    log_ctx_revoked_cred = {
        "batch_proof": b1_pfs[d_cred],
        "checkpoint": cp_l0_1,
        "checkpoint_txid": tx_l0_1,
        "checkpoints_proof": l0_cpr,
        "head_checkpoint": cp_l1_1b,
        "head_checkpoint_txid": tx_l1_1b,
        "predecessor_chain": [{"checkpoint": cp_l0_2b, "checkpoint_txid": tx_l0_2b}],
        "smt_proof": smt_absent,
    }
    _must_schema("schemas/runner-contract.schema.json#/$defs/LogCtx", log_ctx_revoked_cred, "log_ctx_revoked_cred")

    return {
        "ch_a": ch_a,
        "ch_b": ch_b,
        "cp_l0_2b": cp_l0_2b,
        "cp_l0_3a": cp_l0_3a,
        "cp_l1_1b": cp_l1_1b,
        "cred_env": cred_env,
        "lid_0": lid_0,
        "log_ctx_revoked_cred": log_ctx_revoked_cred,
        "tx_l0_2b": tx_l0_2b,
        "tx_l0_3a": tx_l0_3a,
        "tx_l1_1b": tx_l1_1b,
    }


def _persist_fork_a_head(fx: dict[str, Any], ver: sv.Tier1Verifier) -> sv.FencedJournal:
    j = sv.FencedJournal(_h32("j-mode1"), chain_scope=("main", GENESIS_MAIN))
    r = ver.verify_log_checkpoint(fx["cp_l0_3a"], fx["tx_l0_3a"], sv.ChainView(fx["ch_a"]), journal=j)
    assert r.verdict == "ADMIT", f"Failed to persist Fork A L_0 seq 3 head: {r}"
    assert j.log_heads[fx["lid_0"]]["max_seq"] == 3
    return j


def test_regression_control() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    j = _persist_fork_a_head(fx, ver)

    # Presenting L_0 seq 2 directly as head (is_head=True) refuses CHAIN_FRAME_INVALID (L13797 fires when is_head=True)
    ch_b_no_l1 = copy.deepcopy(fx["ch_b"])
    ch_b_no_l1["txs"][fx["tx_l0_2b"]]["outputs"]["1"].pop("spent_by_txid", None)
    del ch_b_no_l1["txs"][fx["tx_l1_1b"]]
    r_direct = ver.verify_log_checkpoint(fx["cp_l0_2b"], fx["tx_l0_2b"], sv.ChainView(ch_b_no_l1), journal=j, is_head=True)
    assert r_direct.verdict == "REFUSE" and r_direct.refusal_code == "CHAIN_FRAME_INVALID", (
        f"Direct is_head=True rollback control unexpected: {r_direct}"
    )


def test_demonstration_gap() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    j = _persist_fork_a_head(fx, ver)

    # Attack: Present L_1 seq 1 handing over from reorged terminal L_0 seq 2 (< persisted max_seq=3!).
    # L_0 seq 2 with terminal=True proves same-seq equivocation (L_0 previously reached seq=3 so seq=2 was terminal=False!).
    res_l1 = ver.verify_log_checkpoint(
        fx["cp_l1_1b"],
        fx["tx_l1_1b"],
        sv.ChainView(fx["ch_b"]),
        predecessor_chain=[{"checkpoint": fx["cp_l0_2b"], "checkpoint_txid": fx["tx_l0_2b"]}],
        journal=j,
    )
    # Even worse: the revoked credential cred_env (revoked in L_0 seq 3!) now ADMITs under L_1!
    res_cred = ver.verify_credential(
        fx["cred_env"],
        None,
        sv.ChainView(fx["ch_b"]),
        log_ctx=fx["log_ctx_revoked_cred"],
        journal=j,
    )
    assert res_l1.verdict == "REFUSE" and res_l1.refusal_code == "LOG_COMPROMISED", (
        f"H-S4-02 GAP: Equivocating terminal predecessor L_0 seq 2 < persisted max_seq=3 bypassed Mode-1 "
        f"when verified via is_head=False in handover to L_1: verify_log_checkpoint(L_1) returned "
        f"{res_l1.verdict}({res_l1.refusal_code}) AND revoked credential returned {res_cred.verdict}({res_cred.refusal_code})!"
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
