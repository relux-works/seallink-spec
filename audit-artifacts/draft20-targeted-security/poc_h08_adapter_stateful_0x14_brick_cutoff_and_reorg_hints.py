#!/usr/bin/env python3
"""
PoC S4-03: ColdNamecoinObserver Three-Part Defect in `_collect_wire_hints` & Step 2b
(`tools/nc_rpc_adapter.py:397-434, 449-473, 1942-2029`):

  (A) Stateful Liveness Brick via `StateRecordInclusion` (`release_state_inclusion`,
      `act_state_inclusion`, `target_state_inclusion`):
      When a stateful Gatekeeper synced at `CP_3` (`trusted_log_heads=[CP_3]`) advances
      one checkpoint to `CP_4`, Step 2b properly stops at `CP_3` (not fetching `CP_2`).
      Because nested `StateRecordInclusion` has `("checkpoint", "checkpoint_txid")` without
      a sibling `"head_checkpoint"`, `_collect_wire_hints` leaks `(CP_1, 1)` into
      `log_outpoints`. Step 4 then calls `_find_spender_cold(CP_1, 1)` -> hits
      `SPENDER_SCAN_LIMIT_EXCEEDED` (>256 blocks between `CP_1` and `CP_2`) ->
      `node_reachable=False` -> `REFUSE(CHAIN_UNHEALTHY)` on a 100% valid ticket!

  (B) Stateful Liveness Brick via `PredecessorTerminalCheckpoint` (`release_predecessor_chain`,
      `predecessor_chain`):
      On a 4-checkpoint handover log (`LH0@h=100 -> LH1_1@h=450 -> LH1_2@h=500 -> LH1_3@h=790`)
      with `trusted_log_heads=[LH1_2]` advancing to `LH1_3`, `_collect_wire_hints` leaks
      `(LH0, 1)` into `log_outpoints` (and `gh0_op` into `log_genesis_outpoints`, uncovered
      by `covered_log_genesis_ops`). Step 4 hits `SPENDER_SCAN_LIMIT_EXCEEDED` ->
      `node_reachable=False` -> `REFUSE(CHAIN_UNHEALTHY)`!

  (C) `prev_log_outpoint` Defeats `trusted_log_heads` O(1) Backward-Walk Cutoff:
      When the ticket presents the SAME head `CP_4` that is already in `trusted_log_heads`,
      `_collect_wire_hints:471-473` puts `CP_4.prev_log_outpoint.txid` (`CP_3`) into
      `target_txids`; Step 2b seeds `CP_3` (not in `trusted_log_head_set`) and walks back
      through ALL historical ancestors (`CP_3 -> CP_2 -> CP_1 -> G0`) on every call!

  (D) Missing `reorg_prev_checkpoint_txid` / `release_reorg_prev_checkpoint_txid` Discovery:
      Omitted from `_collect_wire_hints:397-406, 449-454`; never fetched into `ChainView.txs`.

Runs against unmodified v1.0.0-draft.20 (e28f381) at 100% production mainnet defaults
(`network="main"`, `max_log_chain_hops=4096`, `max_spender_scan_blocks=256`,
strict Draft 2020-12 `enforce_schemas=True`, `require_jsonschema=True`).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

WORKTREE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WORKTREE / "tools"))

import nc_rpc_adapter as nca
import seallink_ref as sl
import seallink_verifier as sv

MAIN_GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(label: str) -> str:
    return sl.sha256(f"s4-03:{label}".encode("utf-8")).hex()


def make_kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"s4-03:{label}")
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    pol = {"kind": "key", "pk": pk33}
    spk = sl.compile_script_policy(pol)[0].hex()
    return {"sk": sk, "pk33": pk33, "xonly": xonly, "pol": pol, "spk": spk}


def fake_der_sighash_all() -> str:
    return "300602010102010101"


def make_rpc_tx(
    txid: str,
    blockhash: str,
    height: int,
    tip_h: int,
    vins: list[tuple[str, int, str]],
    vouts: list[tuple[int, int, str]],
) -> dict[str, Any]:
    return {
        "txid": txid,
        "version": 0x7100,
        "blockhash": blockhash,
        "confirmations": max(1, tip_h - height + 1),
        "vin": [
            {
                "txid": ptx,
                "vout": pv,
                "scriptSig": {"hex": ""},
                "txinwitness": [fake_der_sighash_all(), pk33],
                "sequence": 0xFFFFFFFF,
            }
            for ptx, pv, pk33 in vins
        ],
        "vout": [
            {"n": n, "value_sat": vs, "scriptPubKey": {"hex": spk}}
            for n, vs, spk in vouts
        ],
    }


def make_mock_rpc(
    *,
    genesis_hash: str,
    tip_h: int,
    txs_by_id: dict[str, dict[str, Any]],
    tx_heights: dict[str, int],
    unspent_ops: set[tuple[str, int]],
    name_histories: dict[str, list[dict[str, Any]]],
    base_time: int = 1700000000,
) -> tuple[Any, dict[int, str]]:
    block_hashes = {h: (genesis_hash if h == 0 else h32(f"blk-{h}")) for h in range(tip_h + 1)}
    hash_to_h = {bh: h for h, bh in block_hashes.items()}
    txs_by_h: dict[int, list[dict[str, Any]]] = {}
    for tid, h in tx_heights.items():
        txs_by_h.setdefault(h, []).append(txs_by_id[tid])

    def _rpc(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {
                "chain": "main",
                "blocks": tip_h,
                "headers": tip_h,
                "bestblockhash": block_hashes[tip_h],
                "mediantime": base_time + tip_h * 600,
                "initialblockdownload": False,
            }
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": tip_h}}
        if method == "getblockhash":
            h = int(args[0])
            if h < 0 or h > tip_h:
                raise RuntimeError("error code: -8\nBlock height out of range")
            return block_hashes[h]
        if method == "getblockheader":
            bh = str(args[0])
            if bh not in hash_to_h:
                raise RuntimeError("error code: -5\nBlock not found")
            h = hash_to_h[bh]
            return {
                "hash": bh,
                "height": h,
                "time": base_time + h * 600,
                "mediantime": base_time + h * 600,
                "confirmations": tip_h - h + 1,
            }
        if method == "getblock":
            bh = str(args[0])
            h = hash_to_h[bh]
            return {"hash": bh, "height": h, "tx": txs_by_h.get(h, [])}
        if method == "getrawmempool":
            return []
        if method == "gettxspendingprevout":
            return []
        if method == "getrawtransaction":
            tid = str(args[0])
            if tid not in txs_by_id:
                raise RuntimeError("error code: -5\nNo such mempool or blockchain transaction")
            return txs_by_id[tid]
        if method == "gettxout":
            tid, vout = str(args[0]), int(args[1])
            if (tid, vout) in unspent_ops:
                tx = txs_by_id[tid]
                vo = next(o for o in tx["vout"] if o["n"] == vout)
                return {"confirmations": tx["confirmations"], "scriptPubKey": vo["scriptPubKey"]}
            return None
        if method == "name_history":
            nm = str(args[0])
            if nm not in name_histories:
                raise RuntimeError("name not found")
            return name_histories[nm]
        raise RuntimeError(f"unexpected RPC {method}({args})")

    return _rpc, block_hashes


def main() -> None:
    tip_h = 800
    base_time = 1700000000
    now_ts = base_time + tip_h * 600 + 30
    bhashes = {h: (MAIN_GENESIS if h == 0 else h32(f"blk-{h}")) for h in range(tip_h + 1)}

    ko = make_kp("rel-owner")
    kr = make_kp("rel-role")
    ks = make_kp("rel-seal")

    name_str = "id/reliss"
    name_b = name_str.encode("utf-8")
    rand_b = b"\x22" * 20
    reg_txid = h32("name-reg-tx")
    upd_txid = h32("name-upd-tx")
    nn_txid = h32("name-nn-tx")
    reg_op = {"txid": reg_txid, "vout": 0}
    nn_spk = sl.encode_name_output("NAME_NEW", bytes.fromhex(ko["spk"]), hash20=sl.hash160(rand_b + name_b)).hex()
    fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(ko["spk"]), name=name_b, rand=rand_b, value=b"").hex()
    val_b = sl.jcs_encode({"link": {"release": kr["xonly"]}})
    upd_spk = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(ko["spk"]), name=name_b, value=val_b).hex()

    r_pin = {"name": name_str, "owner_policy": ko["pol"], "registration": reg_op, "role_policy": {"m": 1, "pks": [kr["xonly"]]}}
    r_pin_bare = {"name": name_str, "registration": reg_op}

    art_id = {"digest": h32("artifact-bin"), "scheme": "sha256"}
    target_id = sl.artifact_target_id(art_id)

    # ------------------------------------------------------------------
    # PART A & C: 4-checkpoint log L0:
    #   G0@50 -> CP1@100 -> CP2@450 (gap 350 > 256!) -> CP3@500 -> CP4@790 (head)
    # ------------------------------------------------------------------
    g0_txid = h32("g0-tx")
    g0_op = {"txid": g0_txid, "vout": 0}
    l0_id = sl.compute_log_id("main", MAIN_GENESIS, "release", name_str, reg_op, g0_op)

    rel_p = {
        "artifact_identity": art_id,
        "genesis": MAIN_GENESIS,
        "issuer": r_pin,
        "lifecycle": "log_tracked",
        "log_id": l0_id,
        "network": "main",
        "product_id": "acme/app",
        "release_seq": 1,
        "released_at": base_time + 100 * 600,
        "target_sha256": target_id,
        "type": "seallink-release/1",
        "version_str": "1.0.0",
    }
    rel_env = sl.sign_envelope(rel_p, [kr["sk"]])
    rel_id = sl.object_id(rel_p)
    rel_dk = f"rel:{rel_id}|*"

    reinst_p = {
        "denial_key": rel_dk,
        "genesis": MAIN_GENESIS,
        "issued_at": base_time + 100 * 600,
        "issuer": r_pin,
        "log_id": l0_id,
        "network": "main",
        "prev_record_id": h32("prev-rev-1"),
        "reason_code": "false_positive",
        "role": "release",
        "state_seq": 2,
        "type": "seallink-log-reinstatement/1",
    }
    reinst_env = sl.sign_envelope(reinst_p, [kr["sk"]])
    smt_map = {rel_dk: sl.content_addr(reinst_env)}
    denials_root = sl.smt_root(smt_map)
    smt_proof = sl.smt_prove(smt_map, rel_dk)

    leaf_rel = sl.log_entry_digest(0x01, sl.content_addr(rel_env))
    leaf_reinst = sl.log_entry_digest(0x03, sl.content_addr(reinst_env))
    b_root_1, b_proofs_1 = sl.build_merkle_tree([leaf_rel, leaf_reinst])

    cp1_p = {
        "batch_count": 2,
        "batch_root": b_root_1,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 2,
        "denials_root": denials_root,
        "genesis": MAIN_GENESIS,
        "genesis_seal_outpoint": g0_op,
        "issuer": r_pin,
        "log_id": l0_id,
        "network": "main",
        "next_log_policy": ks["pol"],
        "next_log_vout": 1,
        "prev_log_outpoint": g0_op,
        "role": "release",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp1_env = sl.sign_envelope(cp1_p, [kr["sk"]])
    cp1_txid = h32("cp1-tx")
    cp1_sid = sl.checkpoint_state_id(cp1_p)

    cp2_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, cp1_sid)]).hex(),
        "cumulative_entries_count": 2,
        "denials_root": denials_root,
        "genesis": MAIN_GENESIS,
        "genesis_seal_outpoint": g0_op,
        "issuer": r_pin,
        "log_id": l0_id,
        "network": "main",
        "next_log_policy": ks["pol"],
        "next_log_vout": 1,
        "prev_checkpoint_id": cp1_sid,
        "prev_log_outpoint": {"txid": cp1_txid, "vout": 1},
        "role": "release",
        "seq": 2,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp2_env = sl.sign_envelope(cp2_p, [kr["sk"]])
    cp2_txid = h32("cp2-tx")
    cp2_sid = sl.checkpoint_state_id(cp2_p)

    leaves_3 = [sl.ckpt_leaf(1, cp1_sid), sl.ckpt_leaf(2, cp2_sid)]
    cp1_in_cp3 = sl.rfc9162_inclusion_proof(leaves_3, 0)
    cp3_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth(leaves_3).hex(),
        "cumulative_entries_count": 2,
        "denials_root": denials_root,
        "genesis": MAIN_GENESIS,
        "genesis_seal_outpoint": g0_op,
        "issuer": r_pin,
        "log_id": l0_id,
        "network": "main",
        "next_log_policy": ks["pol"],
        "next_log_vout": 1,
        "prev_checkpoint_id": cp2_sid,
        "prev_log_outpoint": {"txid": cp2_txid, "vout": 1},
        "role": "release",
        "seq": 3,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp3_env = sl.sign_envelope(cp3_p, [kr["sk"]])
    cp3_txid = h32("cp3-tx")
    cp3_sid = sl.checkpoint_state_id(cp3_p)

    leaves_4 = [sl.ckpt_leaf(1, cp1_sid), sl.ckpt_leaf(2, cp2_sid), sl.ckpt_leaf(3, cp3_sid)]
    cp1_in_cp4 = sl.rfc9162_inclusion_proof(leaves_4, 0)
    cp4_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth(leaves_4).hex(),
        "cumulative_entries_count": 2,
        "denials_root": denials_root,
        "genesis": MAIN_GENESIS,
        "genesis_seal_outpoint": g0_op,
        "issuer": r_pin,
        "log_id": l0_id,
        "network": "main",
        "next_log_policy": ks["pol"],
        "next_log_vout": 1,
        "prev_checkpoint_id": cp3_sid,
        "prev_log_outpoint": {"txid": cp3_txid, "vout": 1},
        "role": "release",
        "seq": 4,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp4_env = sl.sign_envelope(cp4_p, [kr["sk"]])
    cp4_txid = h32("cp4-tx")

    # ------------------------------------------------------------------
    # PART B: 4-checkpoint handover chain:
    #   GH0@50 -> LH0@100 (terminal) -> LH1_1@450 (gap 350 > 256!) -> LH1_2@500 -> LH1_3@790 (head)
    # ------------------------------------------------------------------
    gh0_txid = h32("gh0-tx")
    gh0_op = {"txid": gh0_txid, "vout": 0}
    lh0_id = sl.compute_log_id("main", MAIN_GENESIS, "release", name_str, reg_op, gh0_op)
    lh0_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": MAIN_GENESIS,
        "genesis_seal_outpoint": gh0_op,
        "handover_next_policy": ks["pol"],
        "handover_next_vout": 1,
        "issuer": r_pin,
        "log_id": lh0_id,
        "network": "main",
        "prev_log_outpoint": gh0_op,
        "role": "release",
        "seq": 1,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    lh0_env = sl.sign_envelope(lh0_p, [kr["sk"]])
    lh0_txid = h32("lh0-tx")

    lh1_gen_op = {"txid": lh0_txid, "vout": 1}
    lh1_id = sl.compute_log_id(
        "main", MAIN_GENESIS, "release", name_str, reg_op, lh1_gen_op,
        predecessor_log_id=lh0_id, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    rel_ho_p = {**rel_p, "log_id": lh1_id}
    rel_ho_env = sl.sign_envelope(rel_ho_p, [kr["sk"]])
    rel_ho_leaf = sl.log_entry_digest(0x01, sl.content_addr(rel_ho_env))
    ho_b_root, ho_b_proofs = sl.build_merkle_tree([rel_ho_leaf])
    lh1_1_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": MAIN_GENESIS,
        "genesis_seal_outpoint": lh1_gen_op,
        "issuer": r_pin,
        "log_id": lh1_id,
        "network": "main",
        "next_log_policy": ks["pol"],
        "next_log_vout": 1,
        "predecessor_log_id": lh0_id,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "prev_log_outpoint": lh1_gen_op,
        "role": "release",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    lh1_1_env = sl.sign_envelope(lh1_1_p, [kr["sk"]])
    lh1_1_txid = h32("lh1-1-tx")
    lh1_1_sid = sl.checkpoint_state_id(lh1_1_p)

    lh1_2_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, lh1_1_sid)]).hex(),
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": MAIN_GENESIS,
        "genesis_seal_outpoint": lh1_gen_op,
        "issuer": r_pin,
        "log_id": lh1_id,
        "network": "main",
        "next_log_policy": ks["pol"],
        "next_log_vout": 1,
        "predecessor_log_id": lh0_id,
        "prev_checkpoint_id": lh1_1_sid,
        "prev_log_outpoint": {"txid": lh1_1_txid, "vout": 1},
        "role": "release",
        "seq": 2,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    lh1_2_env = sl.sign_envelope(lh1_2_p, [kr["sk"]])
    lh1_2_txid = h32("lh1-2-tx")
    lh1_2_sid = sl.checkpoint_state_id(lh1_2_p)

    # Fresh release issued in LH1_3 (the new head checkpoint; LH1_1 is NOT referenced in the ticket!)
    ho_leaves_3 = [sl.ckpt_leaf(1, lh1_1_sid), sl.ckpt_leaf(2, lh1_2_sid)]
    lh1_3_p = {
        "batch_count": 1,
        "batch_root": ho_b_root,
        "checkpoints_root": sl.rfc9162_mth(ho_leaves_3).hex(),
        "cumulative_entries_count": 1,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": MAIN_GENESIS,
        "genesis_seal_outpoint": lh1_gen_op,
        "issuer": r_pin,
        "log_id": lh1_id,
        "network": "main",
        "next_log_policy": ks["pol"],
        "next_log_vout": 1,
        "predecessor_log_id": lh0_id,
        "prev_checkpoint_id": lh1_2_sid,
        "prev_log_outpoint": {"txid": lh1_2_txid, "vout": 1},
        "role": "release",
        "seq": 3,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    lh1_3_env = sl.sign_envelope(lh1_3_p, [kr["sk"]])
    lh1_3_txid = h32("lh1-3-tx")

    # Populate mock blockchain
    fund_txid = h32("fund-tx")
    reorg_prev_txid = h32("reorg-prev-tx")
    txs_by_id: dict[str, dict[str, Any]] = {
        fund_txid: make_rpc_tx(fund_txid, bhashes[1], 1, tip_h, [(h32("cb0"), 0, ko["pk33"])], [(0, 10000, ko["spk"]), (1, 10000, ks["spk"]), (2, 10000, ks["spk"])]),
        nn_txid: make_rpc_tx(nn_txid, bhashes[5], 5, tip_h, [(fund_txid, 0, ko["pk33"])], [(0, 1000, nn_spk)]),
        reg_txid: make_rpc_tx(reg_txid, bhashes[10], 10, tip_h, [(nn_txid, 0, ko["pk33"])], [(0, 1000, fu_spk)]),
        upd_txid: make_rpc_tx(upd_txid, bhashes[20], 20, tip_h, [(reg_txid, 0, ko["pk33"])], [(0, 1000, upd_spk)]),
        # Part A/C: G0@50 -> CP1@100 -> CP2@450 -> CP3@500 -> CP4@790
        g0_txid: make_rpc_tx(g0_txid, bhashes[50], 50, tip_h, [(fund_txid, 1, ks["pk33"])], [(0, 1000, ks["spk"])]),
        cp1_txid: make_rpc_tx(cp1_txid, bhashes[100], 100, tip_h, [(g0_txid, 0, ks["pk33"])], [(0, 0, sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex()), (1, 1000, ks["spk"])]),
        cp2_txid: make_rpc_tx(cp2_txid, bhashes[450], 450, tip_h, [(cp1_txid, 1, ks["pk33"])], [(0, 0, sl.encode_opreturn(0x14, sl.content_addr(cp2_env)).hex()), (1, 1000, ks["spk"])]),
        cp3_txid: make_rpc_tx(cp3_txid, bhashes[500], 500, tip_h, [(cp2_txid, 1, ks["pk33"])], [(0, 0, sl.encode_opreturn(0x14, sl.content_addr(cp3_env)).hex()), (1, 1000, ks["spk"])]),
        cp4_txid: make_rpc_tx(cp4_txid, bhashes[790], 790, tip_h, [(cp3_txid, 1, ks["pk33"])], [(0, 0, sl.encode_opreturn(0x14, sl.content_addr(cp4_env)).hex()), (1, 1000, ks["spk"])]),
        # Part B: GH0@50 -> LH0@100 -> LH1_1@450 -> LH1_2@500 -> LH1_3@790
        gh0_txid: make_rpc_tx(gh0_txid, bhashes[50], 50, tip_h, [(fund_txid, 2, ks["pk33"])], [(0, 1000, ks["spk"])]),
        lh0_txid: make_rpc_tx(lh0_txid, bhashes[100], 100, tip_h, [(gh0_txid, 0, ks["pk33"])], [(0, 0, sl.encode_opreturn(0x14, sl.content_addr(lh0_env)).hex()), (1, 1000, ks["spk"])]),
        lh1_1_txid: make_rpc_tx(lh1_1_txid, bhashes[450], 450, tip_h, [(lh0_txid, 1, ks["pk33"])], [(0, 0, sl.encode_opreturn(0x14, sl.content_addr(lh1_1_env)).hex()), (1, 1000, ks["spk"])]),
        lh1_2_txid: make_rpc_tx(lh1_2_txid, bhashes[500], 500, tip_h, [(lh1_1_txid, 1, ks["pk33"])], [(0, 0, sl.encode_opreturn(0x14, sl.content_addr(lh1_2_env)).hex()), (1, 1000, ks["spk"])]),
        lh1_3_txid: make_rpc_tx(lh1_3_txid, bhashes[790], 790, tip_h, [(lh1_2_txid, 1, ks["pk33"])], [(0, 0, sl.encode_opreturn(0x14, sl.content_addr(lh1_3_env)).hex()), (1, 1000, ks["spk"])]),
        # Part D: reorg_prev_checkpoint_txid
        reorg_prev_txid: make_rpc_tx(reorg_prev_txid, bhashes[780], 780, tip_h, [(fund_txid, 0, ks["pk33"])], [(0, 0, sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex()), (1, 1000, ks["spk"])]),
    }
    tx_heights = {
        fund_txid: 1, nn_txid: 5, reg_txid: 10, upd_txid: 20,
        g0_txid: 50, cp1_txid: 100, cp2_txid: 450, cp3_txid: 500, cp4_txid: 790,
        gh0_txid: 50, lh0_txid: 100, lh1_1_txid: 450, lh1_2_txid: 500, lh1_3_txid: 790,
        reorg_prev_txid: 780,
    }
    unspent_ops = {(upd_txid, 0), (cp4_txid, 1), (lh1_3_txid, 1), (reorg_prev_txid, 1)}
    name_histories = {
        name_str: [
            {"name": name_str, "txid": reg_txid, "vout": 0, "height": 10, "value": ""},
            {"name": name_str, "txid": upd_txid, "vout": 0, "height": 20, "value": val_b.decode("utf-8")},
        ]
    }

    rpc_fn, _ = make_mock_rpc(
        genesis_hash=MAIN_GENESIS,
        tip_h=tip_h,
        txs_by_id=txs_by_id,
        tx_heights=tx_heights,
        unspent_ops=unspent_ops,
        name_histories=name_histories,
        base_time=base_time,
    )

    def make_obs() -> nca.ColdNamecoinObserver:
        return nca.ColdNamecoinObserver(
            rpc_fn,
            [("peer-1", rpc_fn)],
            network="main",
            clock_mode="operational",
            clock_now_fn=lambda: now_ts,
            credible_utc_interval_fn=lambda: (now_ts - 30, now_ts + 30),
        )

    v = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=MAIN_GENESIS,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )

    pol_a = {
        "allow_reinstatement": True,
        "mode": "standard",
        "quorum_m": 0,
        "require_release": True,
        "required_claims": [],
        "trusted_notaries": [],
        "trusted_release_issuers": [{"allowed_product_prefixes": ["acme/"], "issuer_pin": r_pin_bare, "log_id": l0_id}],
    }
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", pol_a, require_jsonschema=True) is None

    # Seed journal to CP3 (when CP3 was tip, simulated by first building at tip=510 or simply verifying CP3 ticket!)
    # Simpler: seed journal directly via a CP3-head ticket on a view at tip=510 (before CP4 existed)
    rpc_510, _ = make_mock_rpc(
        genesis_hash=MAIN_GENESIS,
        tip_h=510,
        txs_by_id={k: val for k, val in txs_by_id.items() if tx_heights[k] <= 510},
        tx_heights={k: val for k, val in tx_heights.items() if val <= 510},
        unspent_ops={(upd_txid, 0), (cp3_txid, 1), (lh1_2_txid, 1)},
        name_histories=name_histories,
        base_time=base_time,
    )
    now_510 = base_time + 510 * 600 + 30
    obs_510 = nca.ColdNamecoinObserver(
        rpc_510, [("peer-1", rpc_510)], network="main", clock_mode="operational",
        clock_now_fn=lambda: now_510, credible_utc_interval_fn=lambda: (now_510 - 30, now_510 + 30),
    )

    tkt_a_seed = {
        "artifact_identity": art_id,
        "genesis": MAIN_GENESIS,
        "network": "main",
        "notarizations": [],
        "release": rel_env,
        "release_batch_proof": b_proofs_1[leaf_rel],
        "release_checkpoint": cp1_env,
        "release_checkpoint_txid": cp1_txid,
        "release_checkpoints_proof": cp1_in_cp3,
        "release_head_checkpoint": cp3_env,
        "release_head_checkpoint_txid": cp3_txid,
        "release_smt_proof": smt_proof,
        "release_state_record": reinst_env,
        "target_sha256": target_id,
        "type": "seallink-ticket/1",
    }
    j_a = sv.FencedJournal(h32("journal-a"), chain_scope=("main", MAIN_GENESIS))
    cv_seed_a = obs_510.build_chain_view(wire_objects=[tkt_a_seed])
    r_seed_a = v.verify_artifact_ticket(tkt_a_seed, pol_a, sv.ChainView(cv_seed_a), journal=j_a)
    assert r_seed_a.verdict == "ADMIT" and j_a.log_heads[l0_id]["checkpoint_txid"] == cp3_txid, (r_seed_a, j_a.log_heads)

    # Now at tip=800, CP4 is published. Gatekeeper passes trusted_log_heads=[cp3_txid] (from j_a.log_heads)!
    tkt_a_ctrl = {
        **tkt_a_seed,
        "release_checkpoints_proof": cp1_in_cp4,
        "release_head_checkpoint": cp4_env,
        "release_head_checkpoint_txid": cp4_txid,
    }
    tkt_a_inc = {
        **tkt_a_ctrl,
        "release_state_inclusion": {
            "batch_proof": b_proofs_1[leaf_reinst],
            "checkpoint": cp1_env,
            "checkpoint_txid": cp1_txid,
            "checkpoints_proof": cp1_in_cp4,
        },
    }
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", tkt_a_ctrl, require_jsonschema=True) is None
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", tkt_a_inc, require_jsonschema=True) is None

    print("=== PART A: Stateful Gatekeeper (trusted_log_heads=[CP3] -> CP4) + release_state_inclusion ===")
    cv_a_ctrl = make_obs().build_chain_view(wire_objects=[tkt_a_ctrl], trusted_log_heads=[cp3_txid])
    r_a_ctrl = v.verify_artifact_ticket(tkt_a_ctrl, pol_a, sv.ChainView(cv_a_ctrl), journal=copy.deepcopy(j_a))
    assert cv_a_ctrl["node_reachable"] is True and r_a_ctrl.verdict == "ADMIT", (cv_a_ctrl["node_reachable"], r_a_ctrl)

    cv_a_exp = make_obs().build_chain_view(wire_objects=[tkt_a_inc], trusted_log_heads=[cp3_txid])
    r_a_exp = v.verify_artifact_ticket(tkt_a_inc, pol_a, sv.ChainView(cv_a_exp), journal=copy.deepcopy(j_a))
    assert cv_a_exp["node_reachable"] is False and (r_a_exp.verdict, r_a_exp.refusal_code) == ("REFUSE", "CHAIN_UNHEALTHY"), (cv_a_exp["node_reachable"], r_a_exp)
    print(f"  NEG_CTRL (no release_state_inclusion):     node_reachable={cv_a_ctrl['node_reachable']}, verdict={r_a_ctrl.verdict}")
    print(f"  EXPLOIT_A (+ valid release_state_inclusion): node_reachable={cv_a_exp['node_reachable']}, verdict={r_a_exp.verdict}, refusal={r_a_exp.refusal_code}")

    # ------------------------------------------------------------------
    # PART B: Handover log synced to LH1_2 (trusted_log_heads=[LH1_2]), advancing to LH1_3
    # ------------------------------------------------------------------
    print("\n=== PART B: Stateful Gatekeeper (trusted_log_heads=[LH1_2] -> LH1_3) + release_predecessor_chain ===")
    pol_b = {
        **pol_a,
        "trusted_release_issuers": [{"allowed_product_prefixes": ["acme/"], "issuer_pin": r_pin_bare, "log_id": lh0_id}],
    }
    # Seed journal to LH1_2 via verify_log_checkpoint (normal sync before LH1_3 is published)
    j_b = sv.FencedJournal(h32("journal-b"), chain_scope=("main", MAIN_GENESIS))
    cv_seed_b = obs_510.build_chain_view(wire_objects=[{
        "head_checkpoint": lh1_2_env,
        "head_checkpoint_txid": lh1_2_txid,
        "predecessor_chain": [{"checkpoint": lh0_env, "checkpoint_txid": lh0_txid}],
    }])
    r_seed_b = v.verify_log_checkpoint(
        lh1_2_env, lh1_2_txid, sv.ChainView(cv_seed_b), journal=j_b,
        predecessor_chain=[{"checkpoint": lh0_env, "checkpoint_txid": lh0_txid}],
    )
    assert r_seed_b.verdict == "ADMIT" and j_b.log_heads[lh1_id]["checkpoint_txid"] == lh1_2_txid, (r_seed_b, j_b.log_heads)

    # At tip=800, LH1_3 is published carrying the new release; Gatekeeper passes trusted_log_heads=[lh1_2_txid]
    tkt_b_ho = {
        "artifact_identity": art_id,
        "genesis": MAIN_GENESIS,
        "network": "main",
        "notarizations": [],
        "release": rel_ho_env,
        "release_batch_proof": ho_b_proofs[rel_ho_leaf],
        "release_checkpoint": lh1_3_env,
        "release_checkpoint_txid": lh1_3_txid,
        "release_head_checkpoint": lh1_3_env,
        "release_head_checkpoint_txid": lh1_3_txid,
        "release_predecessor_chain": [{"checkpoint": lh0_env, "checkpoint_txid": lh0_txid}],
        "release_smt_proof": sl.smt_prove({}, f"rel:{sl.object_id(rel_ho_p)}|*"),
        "target_sha256": target_id,
        "type": "seallink-ticket/1",
    }
    tkt_b_warm = {k: val for k, val in tkt_b_ho.items() if k != "release_predecessor_chain"}
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", tkt_b_ho, require_jsonschema=True) is None
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", tkt_b_warm, require_jsonschema=True) is None

    # Negative Control: warm ticket without release_predecessor_chain -> node_reachable=True, ADMIT
    cv_b_ctrl = make_obs().build_chain_view(wire_objects=[tkt_b_warm], trusted_log_heads=[lh1_2_txid])
    r_b_ctrl = v.verify_artifact_ticket(tkt_b_warm, pol_b, sv.ChainView(cv_b_ctrl), journal=copy.deepcopy(j_b))
    assert cv_b_ctrl["node_reachable"] is True and r_b_ctrl.verdict == "ADMIT", (cv_b_ctrl["node_reachable"], r_b_ctrl)

    # Positive Exploit: honest full ticket WITH release_predecessor_chain -> node_reachable=False -> CHAIN_UNHEALTHY!
    cv_b_exp = make_obs().build_chain_view(wire_objects=[tkt_b_ho], trusted_log_heads=[lh1_2_txid])
    r_b_exp = v.verify_artifact_ticket(tkt_b_ho, pol_b, sv.ChainView(cv_b_exp), journal=copy.deepcopy(j_b))
    assert cv_b_exp["node_reachable"] is False and (r_b_exp.verdict, r_b_exp.refusal_code) == ("REFUSE", "CHAIN_UNHEALTHY"), (cv_b_exp["node_reachable"], r_b_exp)
    print(f"  NEG_CTRL (warm ticket, no predecessor_chain):     node_reachable={cv_b_ctrl['node_reachable']}, verdict={r_b_ctrl.verdict}")
    print(f"  EXPLOIT_B (+ honest release_predecessor_chain):   node_reachable={cv_b_exp['node_reachable']}, verdict={r_b_exp.verdict}, refusal={r_b_exp.refusal_code}")

    # ------------------------------------------------------------------
    # PART C: prev_log_outpoint defeats trusted_log_heads O(1) backward cutoff on repeat head CP4
    # ------------------------------------------------------------------
    print("\n=== PART C: prev_log_outpoint Defeats trusted_log_heads=[CP4] Backward Cutoff ===")
    cv_c_walk = make_obs().build_chain_view(wire_objects=[tkt_a_ctrl], trusted_log_heads=[cp4_txid])
    # Negative control: when advancing CP3->CP4 with trusted_log_heads=[CP3], CP2 was NOT fetched!
    assert cp2_txid not in cv_a_ctrl["txs"]
    # Positive exploit: when ALREADY at CP4 (trusted_log_heads=[CP4]), CP4.prev_log_outpoint=CP3 bypasses trusted_log_head_set and fetches CP3 AND CP2!
    assert cp3_txid in cv_c_walk["txs"] and cp2_txid in cv_c_walk["txs"]
    print(f"  NEG_CTRL (trusted_log_heads=[CP3], ticket head=CP4): CP2 fetched={cp2_txid in cv_a_ctrl['txs']}")
    print(f"  EXPLOIT_C (trusted_log_heads=[CP4], ticket head=CP4): CP3 fetched={cp3_txid in cv_c_walk['txs']}, CP2 fetched={cp2_txid in cv_c_walk['txs']} (full history re-walked!)")

    # ------------------------------------------------------------------
    # PART D: Missing reorg_prev_checkpoint_txid / release_reorg_prev_checkpoint_txid discovery
    # ------------------------------------------------------------------
    print("\n=== PART D: Missing reorg_prev_checkpoint_txid / release_reorg_prev_checkpoint_txid ===")
    tkt_d = {
        **tkt_a_ctrl,
        "release_reorg_prev_checkpoint": cp1_env,
        "release_reorg_prev_checkpoint_txid": reorg_prev_txid,
        "release_reorg_prev_checkpoints_proof": cp1_in_cp4,
    }
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", tkt_d, require_jsonschema=True) is None
    cv_d = make_obs().build_chain_view(wire_objects=[tkt_d], trusted_log_heads=[cp3_txid])
    assert cp4_txid in cv_d["txs"]
    assert reorg_prev_txid not in cv_d["txs"]
    print(f"  NEG_CTRL (release_head_checkpoint_txid in ChainView.txs):       {cp4_txid in cv_d['txs']}")
    print(f"  EXPLOIT_D (release_reorg_prev_checkpoint_txid in ChainView.txs): {reorg_prev_txid in cv_d['txs']}")
    print("\nALL S4-03 ASSERTIONS PASSED!")


if __name__ == "__main__":
    main()
