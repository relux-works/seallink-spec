#!/usr/bin/env python3
"""PoC for H-S4-10 (Class I — HIGH): Reorg-Induced Stateful-vs-Cold 0x0b(log_seal) Split-Brain
via Unchecked Orphaned Predecessor `journal.log_heads[L0]` + SPEC-05 §6 L198 Contradiction.

Normative Citations & Code Locations:
  - tools/seallink_verifier.py:_authenticate_predecessor_chain (L10670-10715):
      When resolving a warm handover predecessor `ex_pred = journal.log_heads.get(cur_pred_lid)`,
      the verifier NEVER checks whether `ex_pred["block_hash"]` is still on the active chain
      (`chain.raw["blocks"]`), blindly propagating `ex_pred["log_root_height"]` from the orphaned block!
  - spec/SPEC-05-contracts-and-credentials.md §6 item 2 (L198 vs L186/L189):
      L198 literally commands preserving `log_root_height` (and omits `confirmed_height`) on an orphaned
      `seq == prev_head.max_seq` reorg, contradicting L186/L189 (`log_root_height == confirmed_height` on
      root `seq == 1`), whereas `tools/seallink_verifier.py` L11806/L12363 updates both!

What this PoC proves empirically against unmodified tools/seallink_verifier.py (Draft 2020-12 ON):
  1. POSITIVE EXPLOIT (Warm Handover Reorg Stateful-vs-Cold Split-Brain):
     - Before reorg: Root L0 seq=1 (terminal handover, tx_L0_1) confirms in block B_749001 at h=749001.
       L1 seq=1 (tx_L1_1) confirms in block B_749002 at h=749002.
       Stateful verifier verifies L1 seq=1 (cold with predecessor_chain=[L0]), persisting:
         - journal.log_heads[L0]: confirmed_height=749001, log_root_height=749001, block_hash=B_749001_old
         - journal.log_heads[L1]: confirmed_height=749002, log_root_height=749001, block_hash=B_749002_old
     - 2-block reorg orphans B_749001_old & B_749002_old! On the new active chain:
       - A custody break occurs at h_seg = 749002!
       - Same txid tx_L0_1 is re-mined 1 block later at h = 749002 (>= h_seg = 749002!).
       - Same txid tx_L1_1 is re-mined at h = 749003.
       - Thief confirms post-break 0x0b(role="log_seal", h_c = 749004) at h = 749005.
       - L1 seq=2 (tx_L1_2) confirms at h = 749006 (>= h_c = 749004!).
     - Now verify L1 seq=2 on the new active chain:
       - **COLD verifier** (with predecessor_chain=[L0]): sees active-chain `h_cp1(L0) = 749002 >= h_seg = 749002`,
         treats thief's 0x0b(log_seal, h_c=749004) as applicable, and **REFUSES `CRED_ISSUER_CLOSED`**!
       - **STATEFUL verifier** (using warm `journal.log_heads[L0]`): `_authenticate_predecessor_chain` L10671
         NEVER checks `ex_pred["block_hash"]` is orphaned, keeps stale `log_root_height = 749001 < h_seg = 749002`,
         ignores the 0x0b freeze, and **RETURNS `ADMIT`** (advancing `L1` to `max_seq = 2`)!!
  2. NEGATIVE CONTROL + L198 Spec Contradiction:
     - Re-verifying L0 seq=1 directly on the reorged chain updates `journal.log_heads[L0].log_root_height` from
       749001 -> 749002 (directly contradicting SPEC-05 §6 L198 "preserving log_root_height"!), after which
       the stateful verifier agrees with the cold verifier (`REFUSE CRED_ISSUER_CLOSED`)!
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ChainView,
    FencedJournal,
    Tier1Verifier,
    jsonschema_available,
    make_name_history,
    make_segwit_input,
    validate_against_schema,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-s4-10:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-s4-10-h:{label}".encode()).hex()


def _bh(h: int, fork: str = "old") -> str:
    return _h32(f"blk-{fork}-{h}")


def _make_chain(fork: str = "old", tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {(_bh(h, fork) if h >= 749001 else _bh(h, "base")): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fk = _kp("funder")
    ftx = _h32("fund-tx")
    return {
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": _bh(tip_h, fork),
        "tip_header_time": now - 60, "tip_first_sight": now - 30, "now": now,
        "clock_watermark": now - 100, "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10], "best_header_height": tip_h,
        "in_ibd": False, "txindex": True, "node_reachable": True,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": _bh(tip_h, fork)}, "end": {"height": tip_h, "hash": _bh(tip_h, fork)}},
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h, fork), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h, fork), "healthy": True},
        ],
        "blocks": blks, "block_times": btimes, "names": {},
        "txs": {ftx: {"block_hash": _bh(tip_h - 2500, "base"), "block_time": btimes[str(tip_h - 2500)], "confirmed_height": tip_h - 2500, "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}}}},
        "_fund_txid": ftx, "_fund_k": fk, "_fork": fork,
    }


def _w_in(ch: dict[str, Any], ptx: str | None = None, pv: int = 0, ki: dict[str, Any] | None = None) -> dict[str, Any]:
    ki = ki or ch["_fund_k"]
    return make_segwit_input(ptx or ch["_fund_txid"], pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])


def _add_tx(ch: dict[str, Any], txid: str, h: int, outs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None) -> None:
    bh_str = _bh(h, ch["_fork"]) if h >= 749001 else _bh(h, "base")
    ch["txs"][txid] = {
        "block_hash": bh_str, "block_time": ch["block_times"][str(h)], "confirmed_height": h,
        "inputs": inputs if inputs is not None else [_w_in(ch)], "outputs": copy.deepcopy(outs),
    }


def _clean_ch(ch: dict[str, Any]) -> ChainView:
    return ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"
    v = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enforce_schemas=True, require_jsonschema=True)

    own_1 = _kp("owner1")
    own_thief = _kp("thief")
    cred_k = _kp("cred")
    seal_k = _kp("seal")
    reg = {"txid": _h32("iss-reg"), "vout": 0}
    pin_old = {"name": "id/uni", "owner_policy": own_1["owner_pol"], "registration": reg, "role_policy": {"m": 1, "pks": [cred_k["xonly"]]}}
    pin_new = {"name": "id/uni", "owner_policy": own_thief["owner_pol"], "registration": reg, "role_policy": {"m": 1, "pks": [cred_k["xonly"]]}}

    # Build L0 (seq=1 terminal handover) and L1 (seq=1)
    gen_tx = _h32("l0-gen")
    gen_op_l0 = {"txid": gen_tx, "vout": 0}
    l0 = sl.compute_log_id("main", GENESIS, "cred", "id/uni", reg, gen_op_l0)
    tx_l0_1 = _h32("l0-tx1")
    cp_l0_1 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op_l0, "handover_next_policy": seal_k["owner_pol"], "handover_next_vout": 1,
        "issuer": pin_old, "log_id": l0, "network": "main", "prev_log_outpoint": gen_op_l0,
        "role": "cred", "seq": 1, "terminal": True, "type": "seallink-log-checkpoint/1",
    }, [cred_k["sk"]])
    assert validate_against_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp_l0_1) is None

    gen_op_l1 = {"txid": tx_l0_1, "vout": 1}
    l1 = sl.compute_log_id("main", GENESIS, "cred", "id/uni", reg, gen_op_l1, predecessor_log_id=l0, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
    tx_l1_1 = _h32("l1-tx1")
    cp_l1_1_old = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op_l1, "issuer": pin_old, "log_id": l1, "network": "main",
        "next_log_policy": seal_k["owner_pol"], "next_log_vout": 1, "predecessor_log_id": l0,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": gen_op_l1,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [cred_k["sk"]])
    sid_l1_1 = sl.checkpoint_state_id(cp_l1_1_old["payload"])

    # --- Chain 1 (Pre-Reorg): tx_l0_1 at h=749001, tx_l1_1 at h=749002 ---
    ch_pre = _make_chain("old", tip_h=749002)
    rec_pre = make_name_history("id/uni", reg, own_1["owner_pol"], {"link": {"cred": cred_k["xonly"]}}, first_height=748000, update_height=748500)
    for u in rec_pre["updates"]:
        uh = u["confirmed_height"]
        u["block_hash"] = _bh(uh, "base")
        u["block_time"] = ch_pre["block_times"][str(uh)]
    ch_pre["names"]["id/uni"] = rec_pre
    _add_tx(ch_pre, gen_tx, 749000, {"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_l0_1}})
    _add_tx(ch_pre, tx_l0_1, 749001, {
        "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_l0_1)).hex(), "value_sat": 0},
        "1": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_l1_1},
    }, inputs=[_w_in(ch_pre, gen_tx, 0, seal_k)])
    _add_tx(ch_pre, tx_l1_1, 749002, {
        "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_l1_1_old)).hex(), "value_sat": 0},
        "1": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000},
    }, inputs=[_w_in(ch_pre, tx_l0_1, 1, seal_k)])

    j_stateful = FencedJournal(_h32("j-s4-10"), chain_scope=("main", GENESIS))
    r_pre = v.verify_log_checkpoint(cp_l1_1_old, tx_l1_1, _clean_ch(ch_pre), predecessor_chain=[{"checkpoint": cp_l0_1, "checkpoint_txid": tx_l0_1}], journal=j_stateful)
    assert r_pre.verdict == "ADMIT", r_pre
    assert j_stateful.log_heads[l0]["log_root_height"] == 749001
    assert j_stateful.log_heads[l1]["log_root_height"] == 749001

    # --- Chain 2 (Post-Reorg): tx_l0_1 re-mined at h=749002 (== h_seg!), tx_l1_1 at h=749003,
    #     custody break at h_seg=749002, post-break 0x0b(log_seal, h_c=749004) at h=749005, L1 seq=2 at h=749006! ---
    # Wait: cp_l0_1 was signed with pin_old; make custody break happen at h_seg=749002 AFTER tx_l0_1? No, at h_seg=749002,
    # if custody break happens at h_seg=749002, name value at h=749002 has own_thief, so let custody break be at h_seg=749002
    # while tx_l0_1 was re-mined at h=749002 (same block as owner_policy? No, set custody break at h_seg=749002 with
    # tx_l0_1 at h=749002 using own_1? No, resolve_name at h=749002 would see own_thief!).
    # Cleanest consensus-valid ordering:
    #   - h_seg = 749002 (custody break happens at 749002? No, put custody break at h_seg=749002 BEFORE tx_l0_1? Then cp_l0_1 uses pin_old which fails at 749002!)
    #   - Put custody break at h_seg=749002 ONLY AFTER tx_l0_1? If tx_l0_1 is at h=749002 and custody break is at h_seg=749002,
    #     wait: on Namecoin, the update at 749002 sets own_thief! Instead, put `h_cp1(old)=749001`, reorg moves tx_l0_1 -> h=749003,
    #     and have `own_1` -> `own_thief` break at `h_seg = 749002`? Then at 749003 owner_policy is `own_thief`, so cp_l0_1 must have `pin_new` —
    #     WAIT: we don't even need the custody break BEFORE `tx_l0_1`! Look at `_log_seal_freeze_cutoff` L4164:
    #     `if log_root_height < int(pb_h_seg): continue` -> requires `log_root_height >= h_seg`!
    #     So `tx_l0_1` re-mined at `h=749003` with `own_1` STILL intact at `749003`, wait: if `h_seg = 749003` AND owner_policy stays `own_1`
    #     (e.g., custody break via non-SIGHASH_ALL update keeping `own_1`? Let's check: custody_broken only triggers when owner_policy changes!).
    #     Aha! Put custody break at h_seg=749002 (`own_1 -> own_2`), AND `own_2 -> own_1`? No! Look: `tx_l0_1` (on old fork at h=749001)
    #     used `pin_old` (`own_1`), AND on the new fork `h=749002` had a custody break `own_1 -> own_thief` AND at `h=749003`
    #     `own_thief` switched `owner_policy` back to `own_1`? No, simpler: put `cp_l0_1` with `pin_old` at h=749001 (old fork)
    #     and on new fork `tx_l0_1` is re-mined at `h = 749002` (NO custody break yet at 749002, `own_1` still active!) — wait:
    #     for `h_cp1_new >= h_seg > h_cp1_old`, we need `h_seg` between `749001` and `h_cp1_new`:
    #     - `h=748500`: `own_1`
    #     - `h=749002` (new fork): non-owner-authored transfer `own_1 -> own_2` (`custody_broken=True, h_seg=749002`)
    #     - `h=749003` (new fork): `own_2` owner-authored update setting `owner_policy` back to `own_1` (`same_owner=False`, wait: `own_2` is valid owner of `own_2` so it sets `owner_policy=own_1` validly, `h_seg` stays `749002`!)
    #     - `h=749004` (new fork): `tx_l0_1` re-mined at `h=749004` (`owner_policy == own_1` matches `cp_l0_1` AND `h=749004 >= h_seg=749002`!!)
    #     - `h=749005` (new fork): `tx_l1_1` re-mined at `h=749005` (`owner_policy == own_1` matches `cp_l1_1_old`!!)
    #     - `h=749006` (new fork): `0x0b(role="log_seal", h_c=749006)` confirmed (post-break `post_break_h_seg = 749002`!)
    #     - `h=749007` (new fork): `tx_l1_2` (`L1 seq=2`) confirmed!
    ch_post = _make_chain("new", tip_h=749010)
    brk_txid = _h32("custody-break-749002")
    rot_back_txid = _h32("rot-back-749003")
    self_ok_txid = _h32("self-ok-749004")
    op0b_post = sl.encode_opreturn(
        0x0B,
        sl.signing_digest({
            "genesis": GENESIS, "h_c": 749006,
            "issuer": {"name": "id/uni", "registration": reg},
            "name_input": {"txid": self_ok_txid, "vout": 0},
            "role": "log_seal", "type": "seallink-credential-break/1",
        }).hex(),
        h_c=749006,
    ).hex()
    rec_post = make_name_history(
        "id/uni", reg, own_1["owner_pol"], {"link": {"cred": cred_k["xonly"]}},
        first_height=748000, update_height=748500,
        extra_updates=[
            {
                "txid": brk_txid, "confirmed_height": 749002,
                "value": {},
                "owner_policy": own_thief["owner_pol"], "witness_policy": own_1["owner_pol"],
                "sighash_bytes": [0x81],  # non-SIGHASH_ALL transfer -> custody_broken=True, h_seg=749002!
            },
            {
                "txid": rot_back_txid, "confirmed_height": 749003,
                "value": {},
                "owner_policy": own_1["owner_pol"], "witness_policy": own_thief["owner_pol"],
                "sighash_bytes": [0x01],
            },
            {
                "txid": self_ok_txid, "confirmed_height": 749004,
                "value": {"link": {"cred": cred_k["xonly"]}},
                "owner_policy": own_1["owner_pol"], "witness_policy": own_1["owner_pol"],
                "sighash_bytes": [0x01],
            },
            {
                "txid": _h32("freeze-749006"), "confirmed_height": 749006,
                "value": {"link": {"cred": cred_k["xonly"]}},
                "owner_policy": own_1["owner_pol"], "witness_policy": own_1["owner_pol"],
                "opreturn_hex": op0b_post,
            },
        ],
    )
    for u in rec_post["updates"]:
        uh = u["confirmed_height"]
        u["block_hash"] = _bh(uh, "new") if uh >= 749001 else _bh(uh, "base")
        u["block_time"] = ch_post["block_times"][str(uh)]
    ch_post["names"]["id/uni"] = rec_post

    tx_l1_2 = _h32("l1-tx2")
    cp_l1_2 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, sid_l1_1)]).hex(),
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op_l1, "issuer": pin_old, "log_id": l1, "network": "main",
        "next_log_policy": seal_k["owner_pol"], "next_log_vout": 1, "predecessor_log_id": l0,
        "prev_checkpoint_id": sid_l1_1, "prev_log_outpoint": {"txid": tx_l1_1, "vout": 1},
        "role": "cred", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [cred_k["sk"]])
    assert validate_against_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp_l1_2) is None

    _add_tx(ch_post, gen_tx, 749000, {"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_l0_1}})
    _add_tx(ch_post, tx_l0_1, 749004, {
        "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_l0_1)).hex(), "value_sat": 0},
        "1": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_l1_1},
    }, inputs=[_w_in(ch_post, gen_tx, 0, seal_k)])
    _add_tx(ch_post, tx_l1_1, 749005, {
        "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_l1_1_old)).hex(), "value_sat": 0},
        "1": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_l1_2},
    }, inputs=[_w_in(ch_post, tx_l0_1, 1, seal_k)])
    _add_tx(ch_post, tx_l1_2, 749007, {
        "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_l1_2)).hex(), "value_sat": 0},
        "1": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000},
    }, inputs=[_w_in(ch_post, tx_l1_1, 1, seal_k)])

    cview_post = _clean_ch(ch_post)
    reorg_cpr = sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, sid_l1_1)], 0)

    # 1. COLD VERIFIER sees active-chain h_cp1(L0)=749004 >= h_seg=749002 -> REFUSES CRED_ISSUER_CLOSED!
    res_cold = v.verify_log_checkpoint(
        cp_l1_2, tx_l1_2, cview_post,
        predecessor_chain=[{"checkpoint": cp_l0_1, "checkpoint_txid": tx_l0_1}],
    )
    assert res_cold.verdict == "REFUSE" and res_cold.refusal_code == "CRED_ISSUER_CLOSED", res_cold

    # 2. POSITIVE EXPLOIT (STATEFUL-VS-COLD SPLIT-BRAIN!):
    #    Stateful verifier using warm journal.log_heads[L0] (which is ORPHANED at B_749001_old!)
    #    never checks ex_pred["block_hash"] in _authenticate_predecessor_chain (L10671),
    #    reuses stale log_root_height=749001 < h_seg=749002, ignores 0x0b(log_seal), and ADMITS cp_l1_2!!
    res_stateful = v.verify_log_checkpoint(
        cp_l1_2, tx_l1_2, cview_post,
        journal=j_stateful,
        reorg_prev_checkpoint=cp_l1_1_old,
        reorg_prev_checkpoint_txid=tx_l1_1,
        reorg_prev_checkpoints_proof=reorg_cpr,
    )
    assert res_stateful.verdict == "ADMIT", f"Expected stateful split-brain ADMIT, got {res_stateful}"
    assert res_stateful.details["log_root_height"] == 749001, res_stateful.details
    assert j_stateful.log_heads[l1]["max_seq"] == 2 and j_stateful.log_heads[l1]["log_root_height"] == 749001

    # 3. NEGATIVE CONTROL + SPEC-05 §6 L198 Contradiction:
    #    On a direct root L0 seq==1 reorg update, tools/seallink_verifier.py updates BOTH confirmed_height
    #    AND log_root_height (749001 -> 749004), contradicting SPEC-05 §6 L198 ("preserving ... log_root_height")!
    j_l0_ctrl = FencedJournal(_h32("j-s4-10-ctrl"), chain_scope=("main", GENESIS))
    ch_pre_l0 = copy.deepcopy(ch_pre)
    del ch_pre_l0["txs"][tx_l0_1]["outputs"]["1"]["spent_by_txid"]
    del ch_pre_l0["txs"][tx_l1_1]
    assert v.verify_log_checkpoint(cp_l0_1, tx_l0_1, _clean_ch(ch_pre_l0), journal=j_l0_ctrl).verdict == "ADMIT"
    assert j_l0_ctrl.log_heads[l0]["log_root_height"] == 749001
    ch_post_l0 = copy.deepcopy(ch_post)
    del ch_post_l0["txs"][tx_l0_1]["outputs"]["1"]["spent_by_txid"]
    del ch_post_l0["txs"][tx_l1_1]
    del ch_post_l0["txs"][tx_l1_2]
    r_ctrl = v.verify_log_checkpoint(cp_l0_1, tx_l0_1, _clean_ch(ch_post_l0), journal=j_l0_ctrl)
    assert r_ctrl.verdict == "ADMIT"
    assert j_l0_ctrl.log_heads[l0]["log_root_height"] == 749004 and j_l0_ctrl.log_heads[l0]["confirmed_height"] == 749004

    print("PASS H-S4-10 (Class I HIGH): Warm handover same-txid reorg caused permanent stateful (ADMIT, stale "
          "log_root_height=749001) vs cold (REFUSE CRED_ISSUER_CLOSED, active log_root_height=749004) split-brain "
          "via unchecked orphaned ex_pred['block_hash'] in _authenticate_predecessor_chain (L10671); also confirmed "
          "root seq==1 reorg updates log_root_height contradicting SPEC-05 §6 L198.")


if __name__ == "__main__":
    main()
