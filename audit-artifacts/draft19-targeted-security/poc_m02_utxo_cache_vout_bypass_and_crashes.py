#!/usr/bin/env python3
"""PoC M-02 (MEDIUM): `_verify_0x14_utxo_chain` `_verified_nodes` Memoization Runs BEFORE
`vout != 1` Check + Three Unhandled Remote DoS Crashes on Untrusted 0x14 Inputs.

Proves:
  (a) `_verified_nodes` cache hit at `seallink_verifier.py:8716` precedes `cur_op.get("vout") != 1`
      at line 8722: a `seq=2` checkpoint spending `vout=2` (fee change instead of canonical log seal `vout=1`)
      fails standalone (`CHAIN_FRAME_INVALID`) but ADMITS when `_verified_nodes` is warm!
  (b) Unhandled `AssertionError` at `seallink_verifier.py:10195` (`assert anchor_target_cp is not None`);
  (c) Unhandled `TypeError` at `seallink_verifier.py:10130` (`seq: None` before wire validation);
  (d) Unhandled `TypeError` at `seallink_ref.py:3419` (`hashes: None` in `rfc9162_verify_inclusion`).

Refs:
  - tools/seallink_verifier.py:8715-8724, 10130, 10195
  - tools/seallink_ref.py:3419

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def main() -> int:
    v = sv.Tier1Verifier(require_jsonschema=True)

    # ------------------------------------------------------------------
    # (a) _verified_nodes memoization bypasses cur_op.get("vout") != 1!
    # ------------------------------------------------------------------
    eco = bd11._build_log_ecosystem("poc-m02-vout", role="notary", with_4_checkpoints=True)
    spk_s = sl.compile_script_policy(eco["seal_pol"])[0].hex()
    cp2_v2_p = copy.deepcopy(eco["cp2_env"]["payload"])
    cp2_v2_p["prev_log_outpoint"] = {"txid": eco["cp1_tx"], "vout": 2}  # NON-CANONICAL vout=2!
    cp2_v2_env = sl.sign_envelope(cp2_v2_p, [eco["iss_role"]["sk"]])
    cp2_v2_tx = rm._h32("poc-m02-cp2-vout2")

    ch = copy.deepcopy(eco["chain_at_cp2"])
    ch["txs"][eco["cp1_tx"]]["outputs"]["2"] = {"script_pubkey_hex": spk_s, "spent_by_txid": cp2_v2_tx}
    ch["txs"][cp2_v2_tx] = {
        "confirmed_height": 749990,
        "inputs": [rm.make_policy_input(eco["cp1_tx"], 2, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_v2_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": spk_s}},
    }
    ch_v = sv.ChainView(rm.normalize_chain_fixture(ch))

    # Negative control: Fresh cold call rejects vout=2 with CHAIN_FRAME_INVALID!
    r_neg = v.verify_log_checkpoint(cp2_v2_env, cp2_v2_tx, ch_v)
    assert r_neg.verdict == "REFUSE" and r_neg.refusal_code == "CHAIN_FRAME_INVALID", r_neg
    print(f"[NEG-A] Standalone verify_log_checkpoint rejects prev_log_outpoint.vout==2: {r_neg.refusal_code}")

    # Positive control A: With shared `_verified_nodes` warmed by valid cp2 (seq=2 -> memoizes (cp1_tx, 1, gen_key)),
    # cp2_v2 spending vout=2 hits line 8716 cache BEFORE line 8722 vout!=1 check -> ADMIT!
    shared_cache: set = set()
    assert v.verify_log_checkpoint(eco["cp2_env"], eco["cp2_tx"], ch_v, is_head=False, _verified_nodes=shared_cache).verdict == "ADMIT"
    r_pos_a = v.verify_log_checkpoint(cp2_v2_env, cp2_v2_tx, ch_v, _verified_nodes=shared_cache)
    assert r_pos_a.verdict == "ADMIT", f"[POS-A] Expected cache bypass -> ADMIT for vout=2, got {r_pos_a}"
    print(f"[POS-A] Shared _verified_nodes cache BYPASSED vout!=1 check -> ADMITTED prev_log_outpoint.vout==2!")

    # ------------------------------------------------------------------
    # (b) Remote AssertionError at seallink_verifier.py:10195
    # ------------------------------------------------------------------
    eco_b = bd11._build_log_ecosystem("poc-m02-assert", role="release", with_4_checkpoints=False)
    l0 = eco_b["log_id"]
    art_dig = rm._h32("poc-m02-art")
    art_id = {"scheme": "sha256", "digest": art_dig}
    tid = sl.tagged_hash("seallink-artifact-id/1", sl.jcs_encode({"digest": art_dig, "scheme": "sha256"})).hex()
    rel_p = {
        "type": "seallink-release/1", "network": "main", "genesis": rm.GENESIS_MAIN,
        "issuer": eco_b["iss_role_pin"], "product_id": "acme/p", "version_str": "1.0.0",
        "release_seq": 1, "artifact_identity": art_id, "target_sha256": tid,
        "lifecycle": "log_tracked", "log_id": l0, "released_at": int(eco_b["chain"]["now"]) - 60,
    }
    rel_env = sl.sign_envelope(rel_p, [eco_b["iss_role"]["sk"]])
    rel_leaf = sl.log_entry_digest(0x01, sl.content_addr(rel_env))
    br, bp = sl.build_merkle_tree([rel_leaf])

    cp0_p = {**eco_b["cp1_env"]["payload"], "batch_count": 1, "batch_root": br, "cumulative_entries_count": 1, "terminal": True}
    cp0_p.pop("next_log_policy", None); cp0_p.pop("next_log_vout", None)
    cp0_p["handover_next_policy"] = eco_b["seal_pol"]; cp0_p["handover_next_vout"] = 1
    cp0_env = sl.sign_envelope(cp0_p, [eco_b["iss_role"]["sk"]])
    cp0_tx = eco_b["cp1_tx"]

    l1_gen = {"txid": cp0_tx, "vout": 1}
    l1 = sl.compute_log_id("main", rm.GENESIS_MAIN, "release", eco_b["iss_name"], eco_b["iss_reg"], l1_gen, predecessor_log_id=l0, predecessor_terminal_denials_root=cp0_p["denials_root"])
    cp1_p = {
        "type": "seallink-log-checkpoint/1", "network": "main", "genesis": rm.GENESIS_MAIN, "role": "release",
        "issuer": eco_b["iss_role_pin"], "log_id": l1, "genesis_seal_outpoint": l1_gen,
        "predecessor_log_id": l0, "predecessor_terminal_denials_root": cp0_p["denials_root"],
        "seq": 1, "prev_log_outpoint": l1_gen, "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "cumulative_entries_count": 0, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": cp0_p["denials_root"], "terminal": False, "next_log_vout": 1, "next_log_policy": eco_b["seal_pol"],
    }
    cp1_env = sl.sign_envelope(cp1_p, [eco_b["iss_role"]["sk"]])
    cp1_tx = rm._h32("poc-m02-l1-tx")
    spk_b = sl.compile_script_policy(eco_b["seal_pol"])[0].hex()
    ch_b = copy.deepcopy(eco_b["chain_at_cp1"])
    ch_b["txs"][cp0_tx]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp0_env)).hex()
    ch_b["txs"][cp0_tx]["outputs"]["1"]["spent_by_txid"] = cp1_tx
    ch_b["txs"][cp1_tx] = {"confirmed_height": 749990, "inputs": [rm.make_policy_input(cp0_tx, 1, eco_b["seal_pol"])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_b}}}
    ch_b_v = sv.ChainView(rm.normalize_chain_fixture(ch_b))

    tea_l1 = {
        "log_id": l1, "issuer_name": eco_b["iss_name"], "issuer_registration": eco_b["iss_reg"],
        "genesis_seal_outpoint": l1_gen, "predecessor_log_id": l0, "predecessor_terminal_denials_root": cp0_p["denials_root"],
        "checkpoint_txid": cp1_tx, "checkpoint_state_id": sl.checkpoint_state_id(cp1_p), "denials_root": cp1_p["denials_root"],
    }
    got_assert = False
    try:
        v.verify_release(
            rel_env, ch_b_v,
            trusted_epoch_anchor=tea_l1,
            log_ctx={
                "checkpoint": cp0_env, "checkpoint_txid": cp0_tx, "batch_proof": bp[rel_leaf],
                "head_checkpoint": cp1_env, "head_checkpoint_txid": cp1_tx,
                "smt_proof": sl.smt_prove({}, f"rel:{sl.object_id(rel_p)}|*"),
            },
        )
    except AssertionError:
        got_assert = True
    assert got_assert, "[POS-B] Expected AssertionError at seallink_verifier.py:10195"
    print("[POS-B] Remote AssertionError at seallink_verifier.py:10195 reproduced with policy TrustedEpochAnchor(L1) + L0 item!")

    # ------------------------------------------------------------------
    # (c) Remote TypeError at seallink_verifier.py:10130 (`seq: None` before wire validation)
    # ------------------------------------------------------------------
    got_te1 = False
    try:
        v.verify_release(
            rel_env, ch_b_v,
            log_ctx={
                "checkpoint": {"payload": {"log_id": l0, "seq": None}}, "checkpoint_txid": cp0_tx,
                "batch_proof": bp[rel_leaf], "head_checkpoint": {"payload": {"log_id": l0, "seq": 2}},
                "head_checkpoint_txid": cp1_tx, "smt_proof": sl.smt_prove({}, f"rel:{sl.object_id(rel_p)}|*"),
            },
        )
    except TypeError:
        got_te1 = True
    assert got_te1, "[POS-C] Expected TypeError at seallink_verifier.py:10130"
    print("[POS-C] Remote TypeError at seallink_verifier.py:10130 reproduced with untrusted log_ctx['checkpoint'].payload.seq=None!")

    # ------------------------------------------------------------------
    # (d) Remote TypeError at seallink_ref.py:3419 (`hashes: None` in rfc9162_verify_inclusion)
    # ------------------------------------------------------------------
    got_te2 = False
    try:
        sl.rfc9162_verify_inclusion(0, 2, b"\x00" * 32, None, "00" * 32)  # type: ignore[arg-type]
    except TypeError:
        got_te2 = True
    assert got_te2, "[POS-D] Expected TypeError at seallink_ref.py:3419"
    print("[POS-D] Remote TypeError at seallink_ref.py:3419 reproduced with hashes=None!")

    print("PASS: M-02 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
