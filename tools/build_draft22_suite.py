#!/usr/bin/env python3
"""
v1.0.0-draft.22 Conformance, Security Regression & Coverage-Closure Suite (D22-FIX-19).

Pins every new security closure, architectural fork, and coverage gap ratified in `v1.0.0-draft.22`:
  1. All 5 stateful RFC 9162 §2.1.4 consistency-proof catch-up sites
     (`LogCtx`, `PredecessorTerminalCheckpoint`, `NotarizationTicketEntry`, `AbsentNotaryProof`,
      `ArtifactTicket.release_head_consistency_proof`) — positive jump + missing + forged negatives.
  2. 6-epoch TEA lineage (`L0 -> L1 -> L2 -> L3 -> L4 -> L5`, D22-FIX-04 / FORK #1 Option A + CAA-1 Trap #3A):
     `TrustedEpochAnchor.ancestor_log_ids`, interior `0x0b(log_seal)` freeze, compact TEA + full prefix
     retention, compact TEA + compact suffix refusal, and semantic TEA validation.
  3. Targeted security regressions for `D22-FIX-01..06`:
     - D22-FIX-01 (`R21-3 B-01`): Mode 3 omitted `rec_b_inclusion` back-dated `0x0b(role)` non-conviction;
     - D22-FIX-02 (`R21-3 B-02` & `M-01`): Mode 4 `ORIGIN_UNVERIFIED` non-conviction, Mode 4 handover
       `seq == 1` forged signature conviction, and permanent-EOL non-P2A `vout 1` conviction;
     - D22-FIX-03 (`R21-3 B-03`): Unconsented `0x13` carrying a plain confirmed wallet fee UTXO against
       a truncated `b2_reg` remains strictly inert;
     - D22-FIX-05 (`R21-3 H-01`): Pre-auth zero-journal-write controls on `auth_challenge` and `log_checkpoint`;
     - D22-FIX-06 (`R21-3 H-02` & `M-02`): Empty-tail `CNameScript` non-truncation on Tier-2, plus
       registrar-sponsored unspent `NAME_FIRSTUPDATE` inert read vs `require_writer=True` refusal.
  4. Coverage gaps (`D22-H04`, `D22-B12`, `D22-M06`):
     - 3 discriminating `policy-apply` negatives (`NAME_OWNER_MISMATCH`, `DEVICE_UNAUTHORIZED`, `MANIFEST_MISMATCH`);
     - `A -> B -> A` migration `ACTIVATE` positive control & same-source lower-pos refusal control;
     - Honest different-seq `reorg_prev_checkpoint` non-closing control (`CHAIN_FRAME_INVALID`, 0 closures).
"""

from __future__ import annotations

import copy
from typing import Any, Callable

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
_h32 = rm._h32
_kp = rm._kp
_spk_hex = rm._spk_hex


def _flip_hex64(h: str) -> str:
    b = bytearray.fromhex(h)
    b[0] ^= 0x01
    return b.hex()


def _corrupt_sig(env: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(env)
    s0 = out["signatures"]["sigs"][0]["sig"]
    out["signatures"]["sigs"][0]["sig"] = _flip_hex64(s0[:64]) + s0[64:]
    return out


def _populate_blocks(ch: dict[str, Any]) -> dict[str, Any]:
    """Ensure every confirmed tx & name update has an active-chain block_hash registered in ch['blocks'] (1 hash/height)."""
    blocks = ch.setdefault("blocks", {})
    h_to_bh: dict[int, str] = {int(h): bh for bh, h in blocks.items()}
    tip_h = ch.get("tip_height")
    tip_bh = ch.get("tip_hash")
    if isinstance(tip_h, int) and isinstance(tip_bh, str):
        blocks[tip_bh] = tip_h
        h_to_bh[tip_h] = tip_bh

    def _bind(rec: dict[str, Any]) -> None:
        h = rec.get("confirmed_height")
        if h is None:
            return
        hi = int(h)
        bh = rec.get("block_hash")
        if isinstance(bh, str) and blocks.get(bh) == hi:
            h_to_bh.setdefault(hi, bh)
            return
        if hi in h_to_bh:
            rec["block_hash"] = h_to_bh[hi]
            return
        use_bh = bh if isinstance(bh, str) else _h32(f"d22-blk-{hi}")
        blocks[use_bh] = hi
        h_to_bh[hi] = use_bh
        rec["block_hash"] = use_bh

    for tx in ch.get("txs", {}).values():
        if isinstance(tx, dict):
            _bind(tx)
    for nrec in ch.get("names", {}).values():
        if isinstance(nrec, dict):
            for u in nrec.get("updates", []):
                if isinstance(u, dict):
                    _bind(u)
    return ch


def _mk_4cp_log(
    label: str,
    role: str,
    item_env: dict[str, Any] | None,
    *,
    terminal_cp4: bool = False,
    handover_cp4: bool = False,
    base_chain: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a physically coherent 4-checkpoint log (seq 1..4) with journal seed at seq=2 and jump proofs 2->4."""
    fx = rm._base_invocation_fixture() if base_chain is None else None
    ch = copy.deepcopy(base_chain) if base_chain is not None else copy.deepcopy(fx["chain"])
    iss_own = _kp(f"{label}-own")
    iss_role = _kp(f"{label}-role")
    seal_k = _kp(f"{label}-seal")
    iss_pol = {"kind": "key", "pk": iss_own["comp"]}
    seal_pol = {"kind": "key", "pk": seal_k["comp"]}
    seal_spk = _spk_hex(seal_pol)
    iss_name = f"id/{label}"
    iss_reg = {"txid": _h32(f"{label}-reg"), "vout": 0}
    iss_pin = {"name": iss_name, "owner_policy": iss_pol, "registration": iss_reg}
    iss_role_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [iss_role["xonly"]]}}
    ch["names"][iss_name] = sv.make_name_history(
        iss_name, iss_reg, iss_pol, {"link": {role: iss_role["xonly"]}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
    )
    gen_tx = _h32(f"{label}-gen")
    gen_op = {"txid": gen_tx, "vout": 0}
    lid = sl.compute_log_id("main", GENESIS_MAIN, role, iss_name, iss_reg, gen_op)

    # Caller may construct item_env using lid & iss_role_pin; support both pre-built and placeholder
    if item_env is None:
        item_leaf = None
        b1_root, b1_pfs = sl.EMPTY_BATCH_ROOT, {}
        b1_cnt = 0
    else:
        item_leaf = sl.log_entry_digest(0x01, sl.content_addr(item_env))
        b1_root, b1_pfs = sl.build_log_batch_root([item_leaf])
        b1_cnt = 1

    cp_txs = [_h32(f"{label}-cp{i}") for i in range(1, 5)]
    cp_hs = [749900, 749910, 749920, 749930]
    _ex_h_to_bh = {int(h): bh for bh, h in ch.get("blocks", {}).items()}
    cp_blks = [_ex_h_to_bh.get(cp_hs[i], _h32(f"{label}-blk{i + 1}")) for i in range(4)]
    ch["txs"][gen_tx] = {
        "confirmed_height": 749890,
        "outputs": {"0": {"script_pubkey_hex": seal_spk, "spent_by_txid": cp_txs[0], "value_sat": 10000}},
    }

    cps: list[dict[str, Any]] = []
    sids: list[str] = []
    leaves: list[bytes] = []
    for idx in range(4):
        seq = idx + 1
        prev_op = gen_op if seq == 1 else {"txid": cp_txs[idx - 1], "vout": 1}
        cpr = sl.EMPTY_CHECKPOINTS_ROOT if seq == 1 else sl.rfc9162_mth(leaves).hex()
        is_term = (seq == 4) and (terminal_cp4 or handover_cp4)
        p: dict[str, Any] = {
            "batch_count": b1_cnt if seq == 1 else 0,
            "batch_root": b1_root if seq == 1 else sl.EMPTY_BATCH_ROOT,
            "checkpoints_root": cpr,
            "cumulative_entries_count": b1_cnt,
            "denials_root": sl.SMT_EMPTY_ROOT,
            "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": gen_op,
            "issuer": iss_role_pin,
            "log_id": lid,
            "network": "main",
            "prev_log_outpoint": prev_op,
            "role": role,
            "seq": seq,
            "terminal": is_term,
            "type": "seallink-log-checkpoint/1",
        }
        if seq > 1:
            p["prev_checkpoint_id"] = sids[-1]
        if not is_term:
            p["next_log_policy"] = seal_pol
            p["next_log_vout"] = 1
        elif handover_cp4:
            p["handover_next_policy"] = seal_pol
            p["handover_next_vout"] = 1
        env = sl.sign_envelope(p, [iss_role["sk"]])
        sid = sl.checkpoint_state_id(p)
        cps.append(env)
        sids.append(sid)
        leaves.append(sl.ckpt_leaf(seq, sid))

        ch["blocks"][cp_blks[idx]] = cp_hs[idx]
        outs: dict[str, Any] = {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(), "value_sat": 0},
        }
        if (not is_term) or handover_cp4:
            out1: dict[str, Any] = {"script_pubkey_hex": seal_spk, "value_sat": 10000}
            if idx < 3:
                out1["spent_by_txid"] = cp_txs[idx + 1]
            outs["1"] = out1
        ch["txs"][cp_txs[idx]] = {
            "block_hash": cp_blks[idx],
            "confirmed_height": cp_hs[idx],
            "inputs": [rm.make_policy_input(prev_op["txid"], prev_op["vout"], seal_pol)],
            "outputs": outs,
        }

    _populate_blocks(ch)
    # Journal seed at seq=2 (tree size = 1: leaves[:1]; peaks = rfc9162_peaks(leaves[:1]))
    lh_cp2 = {
        "block_hash": cp_blks[1],
        "checkpoint_id": sl.content_addr(cps[1]),
        "checkpoint_object_id": sl.object_id(cps[1]["payload"]),
        "checkpoint_state_id": sids[1],
        "checkpoint_txid": cp_txs[1],
        "checkpoints_peaks": sl.rfc9162_peaks(leaves[:1]),
        "checkpoints_root": cps[1]["payload"]["checkpoints_root"],
        "confirmed_height": cp_hs[1],
        "cumulative_entries_count": b1_cnt,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "issuer_name": iss_name,
        "issuer_registration": iss_reg,
        "log_id": lid,
        "max_seq": 2,
        "next_log_outpoint": {"txid": cp_txs[1], "vout": 1},
        "next_log_policy": seal_pol,
        "role": role,
        "root_log_id": lid,
        "terminal": False,
    }
    # Jump 2 -> 4 proofs against cp4.checkpoints_root (tree size = 3: leaves[:3])
    inc_2_in_4 = sl.rfc9162_inclusion_proof(leaves[:3], 1)
    cons_1_in_3 = sl.rfc9162_consistency_proof(leaves[:3], 1, 3)
    inc_1_in_4 = sl.rfc9162_inclusion_proof(leaves[:3], 0)
    cons_1_in_3_bad = {**cons_1_in_3, "hashes": [_flip_hex64(cons_1_in_3["hashes"][0])] + cons_1_in_3["hashes"][1:]}
    return {
        "batch_proof": b1_pfs[item_leaf] if item_leaf is not None else None,
        "chain": ch,
        "cons_2_to_4": cons_1_in_3,
        "cons_2_to_4_bad": cons_1_in_3_bad,
        "cp_blks": cp_blks,
        "cp_hs": cp_hs,
        "cp_txs": cp_txs,
        "cps": cps,
        "gen_op": gen_op,
        "inc_1_in_4": inc_1_in_4,
        "inc_2_in_4": inc_2_in_4,
        "iss_name": iss_name,
        "iss_pin": iss_pin,
        "iss_pol": iss_pol,
        "iss_reg": iss_reg,
        "iss_role": iss_role,
        "iss_role_pin": iss_role_pin,
        "leaves": leaves,
        "lh_cp2": lh_cp2,
        "log_id": lid,
        "seal_pol": seal_pol,
        "seal_spk": seal_spk,
        "sids": sids,
    }


def _mk_6epoch_log_chain(label: str) -> dict[str, Any]:
    """Build a 6-epoch linear handover chain L0 -> L1 -> L2 -> L3 -> L4 -> L5 with valid terminal checkpoints."""
    fx = rm._base_invocation_fixture()
    ch = copy.deepcopy(fx["chain"])
    iss_own = _kp(f"{label}-own")
    iss_role = _kp(f"{label}-role")
    seal_k = _kp(f"{label}-seal")
    iss_pol = {"kind": "key", "pk": iss_own["comp"]}
    seal_pol = {"kind": "key", "pk": seal_k["comp"]}
    seal_spk = _spk_hex(seal_pol)
    iss_name = f"id/{label}-iss"
    iss_reg = {"txid": _h32(f"{label}-reg"), "vout": 0}
    iss_pin = {"name": iss_name, "owner_policy": iss_pol, "registration": iss_reg}
    iss_role_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [iss_role["xonly"]]}}
    ch["names"][iss_name] = sv.make_name_history(
        iss_name, iss_reg, iss_pol, {"link": {"notary": iss_role["xonly"]}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
    )
    gen0_tx = _h32(f"{label}-l0-gen")
    ch["txs"][gen0_tx] = {
        "confirmed_height": 749800,
        "outputs": {"0": {"script_pubkey_hex": seal_spk, "value_sat": 10000}},
    }

    epochs: list[dict[str, Any]] = []
    prev_out = {"txid": gen0_tx, "vout": 0}
    prev_lid: str | None = None
    prev_dr: str | None = None
    for idx in range(6):
        gen_op = copy.deepcopy(prev_out)
        if idx == 0:
            lid = sl.compute_log_id("main", GENESIS_MAIN, "notary", iss_name, iss_reg, gen_op)
        else:
            lid = sl.compute_log_id(
                "main", GENESIS_MAIN, "notary", iss_name, iss_reg, gen_op,
                predecessor_log_id=prev_lid, predecessor_terminal_denials_root=prev_dr,
            )
        cp_tx = _h32(f"{label}-l{idx}-cp1")
        cp_blk = _h32(f"{label}-l{idx}-blk")
        cp_h = 749810 + idx * 10
        is_last = idx == 5
        p: dict[str, Any] = {
            "batch_count": 0,
            "batch_root": sl.EMPTY_BATCH_ROOT,
            "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "cumulative_entries_count": 0,
            "denials_root": sl.SMT_EMPTY_ROOT,
            "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": gen_op,
            "issuer": iss_role_pin,
            "log_id": lid,
            "network": "main",
            "prev_log_outpoint": gen_op,
            "role": "notary",
            "seq": 1,
            "terminal": not is_last,
            "type": "seallink-log-checkpoint/1",
        }
        if idx > 0:
            assert prev_lid is not None and prev_dr is not None
            p["predecessor_log_id"] = prev_lid
            p["predecessor_terminal_denials_root"] = prev_dr
        if is_last:
            p["next_log_policy"] = seal_pol
            p["next_log_vout"] = 1
        else:
            p["handover_next_policy"] = seal_pol
            p["handover_next_vout"] = 1
        env = sl.sign_envelope(p, [iss_role["sk"]])
        sid = sl.checkpoint_state_id(p)
        ch["blocks"][cp_blk] = cp_h
        ch["txs"][prev_out["txid"]]["outputs"][str(prev_out["vout"])]["spent_by_txid"] = cp_tx
        ch["txs"][cp_tx] = {
            "block_hash": cp_blk,
            "confirmed_height": cp_h,
            "inputs": [rm.make_policy_input(prev_out["txid"], prev_out["vout"], seal_pol)],
            "outputs": {
                "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(), "value_sat": 0},
                "1": {"script_pubkey_hex": seal_spk, "value_sat": 10000},
            },
        }
        epochs.append({
            "blk": cp_blk, "cp_env": env, "cp_tx": cp_tx, "gen_op": gen_op,
            "h": cp_h, "log_id": lid, "pred_dr": prev_dr, "pred_lid": prev_lid, "sid": sid,
        })
        prev_out = {"txid": cp_tx, "vout": 1}
        prev_lid = lid
        prev_dr = sl.SMT_EMPTY_ROOT

    _populate_blocks(ch)
    return {
        "chain": ch,
        "epochs": epochs,
        "iss_name": iss_name,
        "iss_pin": iss_pin,
        "iss_pol": iss_pol,
        "iss_reg": iss_reg,
        "iss_role": iss_role,
        "iss_role_pin": iss_role_pin,
        "seal_pol": seal_pol,
    }


def add_draft22_conformance_cases(add_raw: Callable[..., None]) -> None:
    now0 = 1795220000

    def add(cid: str, reqs: list[str], runner: str, inp: dict[str, Any], *a: Any, **kw: Any) -> None:
        if isinstance(inp.get("chain"), dict):
            _populate_blocks(inp["chain"])
        for st in inp.get("steps", []) if isinstance(inp.get("steps"), list) else []:
            if isinstance(st, dict) and isinstance(st.get("chain"), dict):
                _populate_blocks(st["chain"])
        add_raw(cid, reqs, runner, inp, *a, **kw)

    # =========================================================================
    # SECTION 1: D22-FIX-19 (#2) — All 5 Stateful RFC 9162 Consistency-Proof Catch-Up Sites
    # =========================================================================
    # Site 1: LogCtx (notary_act)
    art_s1 = {"digest": _h32("d22-s1-art"), "params": {"block_size": 4096, "hash_alg": "sha256", "salt_hex": "", "version": 1}, "scheme": "fsverity-sha256"}
    tid_s1 = sl.artifact_target_id(art_s1)
    # Pre-compute notary log identity & sign notary_act first, then build 4-cp log around it
    _tmp_s1 = _mk_4cp_log("d22-s1-log", "notary", None)
    na_s1 = sl.sign_envelope(
        {
            "act_kind": "artifact-notarization",
            "attested_at": 1795219500,
            "details": {"artifact_identity": art_s1, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
            "genesis": GENESIS_MAIN,
            "lifecycle": "log_tracked",
            "log_id": _tmp_s1["log_id"],
            "network": "main",
            "notary": _tmp_s1["iss_role_pin"],
            "target_sha256": tid_s1,
            "tip_hash": _tmp_s1["chain"]["tip_hash"],
            "tip_height": _tmp_s1["chain"]["tip_height"],
            "type": "seallink-notary/1",
        },
        [_tmp_s1["iss_role"]["sk"]],
    )
    na_s1_id = sl.object_id(na_s1["payload"])
    log_s1 = _mk_4cp_log("d22-s1-log", "notary", na_s1)
    s1_lctx_ok = {
        "batch_proof": log_s1["batch_proof"],
        "checkpoint": log_s1["cps"][0],
        "checkpoint_txid": log_s1["cp_txs"][0],
        "checkpoints_proof": log_s1["inc_1_in_4"],
        "head_checkpoint": log_s1["cps"][3],
        "head_checkpoint_txid": log_s1["cp_txs"][3],
        "head_consistency_proof": log_s1["cons_2_to_4"],
        "head_inclusion_proof": log_s1["inc_2_in_4"],
        "smt_proof": sl.smt_prove({}, f"act:{na_s1_id}|*"),
    }
    s1_jseed = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": log_s1["lh_cp2"]}], "journal_id": _h32("d22-s1-j")}
    add(
        "d22-fix19-cons-site1-logctx-jump-admit",
        ["SL-CONT-012"], "notary_act",
        {"chain": log_s1["chain"], "journal": copy.deepcopy(s1_jseed), "log_ctx": s1_lctx_ok, "notary": na_s1},
        "ADMIT", None,
        "D22-FIX-19 Site 1 (LogCtx): Stateful seq 2->4 jump with valid head_inclusion_proof + head_consistency_proof ADMITS.",
        module="artifact-notarization",
    )
    s1_lctx_miss = {k: v for k, v in s1_lctx_ok.items() if k != "head_consistency_proof"}
    add(
        "d22-fix19-cons-site1-logctx-missing-refuse",
        ["SL-CONT-012"], "notary_act",
        {"chain": log_s1["chain"], "journal": copy.deepcopy(s1_jseed), "log_ctx": s1_lctx_miss, "notary": na_s1},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D22-FIX-19 Site 1 (LogCtx): Stateful seq 2->4 jump omitting head_consistency_proof refuses CHAIN_FRAME_INVALID.",
        module="artifact-notarization",
    )
    s1_lctx_bad = {**s1_lctx_ok, "head_consistency_proof": log_s1["cons_2_to_4_bad"]}
    add(
        "d22-fix19-cons-site1-logctx-forged-refuse",
        ["SL-CONT-012"], "notary_act",
        {"chain": log_s1["chain"], "journal": copy.deepcopy(s1_jseed), "log_ctx": s1_lctx_bad, "notary": na_s1},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D22-FIX-19 Site 1 (LogCtx): Stateful seq 2->4 jump with forged head_consistency_proof refuses CHAIN_FRAME_INVALID.",
        module="artifact-notarization",
    )

    # Site 2: PredecessorTerminalCheckpoint (log_checkpoint handover L0.cp2->L0.cp4(term)->L1.cp1)
    log_s2 = _mk_4cp_log("d22-s2-ho", "notary", None, handover_cp4=True)
    ch_s2 = copy.deepcopy(log_s2["chain"])
    s2_l1_gen = {"txid": log_s2["cp_txs"][3], "vout": 1}
    s2_l1_lid = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", log_s2["iss_name"], log_s2["iss_reg"], s2_l1_gen,
        predecessor_log_id=log_s2["log_id"], predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    s2_l1_tx = _h32("d22-s2-l1-cp1")
    s2_l1_blk = _h32("d22-s2-l1-blk")
    s2_l1_env = sl.sign_envelope(
        {
            "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": s2_l1_gen, "issuer": log_s2["iss_role_pin"], "log_id": s2_l1_lid,
            "network": "main", "next_log_policy": log_s2["seal_pol"], "next_log_vout": 1,
            "predecessor_log_id": log_s2["log_id"], "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
            "prev_log_outpoint": s2_l1_gen, "role": "notary", "seq": 1, "terminal": False,
            "type": "seallink-log-checkpoint/1",
        },
        [log_s2["iss_role"]["sk"]],
    )
    ch_s2["blocks"][s2_l1_blk] = 749940
    ch_s2["txs"][log_s2["cp_txs"][3]]["outputs"]["1"]["spent_by_txid"] = s2_l1_tx
    ch_s2["txs"][s2_l1_tx] = {
        "block_hash": s2_l1_blk, "confirmed_height": 749940,
        "inputs": [rm.make_policy_input(log_s2["cp_txs"][3], 1, log_s2["seal_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(s2_l1_env)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": log_s2["seal_spk"], "value_sat": 10000},
        },
    }
    s2_pred_ok = [{
        "checkpoint": log_s2["cps"][3],
        "checkpoint_txid": log_s2["cp_txs"][3],
        "head_consistency_proof": log_s2["cons_2_to_4"],
        "head_inclusion_proof": log_s2["inc_2_in_4"],
    }]
    s2_jseed = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": log_s2["lh_cp2"]}], "journal_id": _h32("d22-s2-j")}
    add(
        "d22-fix19-cons-site2-pred-terminal-jump-admit",
        ["SL-CONT-012"], "log_checkpoint",
        {"chain": ch_s2, "checkpoint": s2_l1_env, "checkpoint_txid": s2_l1_tx, "journal": copy.deepcopy(s2_jseed), "predecessor_chain": s2_pred_ok},
        "ADMIT", None,
        "D22-FIX-19 Site 2 (PredecessorTerminalCheckpoint): Handover jump L0.cp2->L0.cp4(term)->L1.cp1 with valid consistency proof ADMITS.",
    )
    add(
        "d22-fix19-cons-site2-pred-terminal-missing-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {"chain": ch_s2, "checkpoint": s2_l1_env, "checkpoint_txid": s2_l1_tx, "journal": copy.deepcopy(s2_jseed), "predecessor_chain": [{k: v for k, v in s2_pred_ok[0].items() if k != "head_consistency_proof"}]},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D22-FIX-19 Site 2 (PredecessorTerminalCheckpoint): Handover jump omitting head_consistency_proof refuses CHAIN_FRAME_INVALID.",
    )
    add(
        "d22-fix19-cons-site2-pred-terminal-forged-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {"chain": ch_s2, "checkpoint": s2_l1_env, "checkpoint_txid": s2_l1_tx, "journal": copy.deepcopy(s2_jseed), "predecessor_chain": [{**s2_pred_ok[0], "head_consistency_proof": log_s2["cons_2_to_4_bad"]}]},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D22-FIX-19 Site 2 (PredecessorTerminalCheckpoint): Handover jump with forged head_consistency_proof refuses CHAIN_FRAME_INVALID.",
    )

    # Sites 3, 4, 5: ArtifactTicket (NotarizationTicketEntry, AbsentNotaryProof, Release log_tracked jump)
    art_tk = {"digest": _h32("d22-tk-art"), "params": {"block_size": 4096, "hash_alg": "sha256", "salt_hex": "", "version": 1}, "scheme": "fsverity-sha256"}
    tid_tk = sl.artifact_target_id(art_tk)
    _t_na = _mk_4cp_log("d22-tk-na", "notary", None)
    _t_nb = _mk_4cp_log("d22-tk-nb", "notary", None)
    _t_rel = _mk_4cp_log("d22-tk-rel", "release", None)
    na_tk = sl.sign_envelope(
        {
            "act_kind": "artifact-notarization", "attested_at": 1795219500,
            "details": {"artifact_identity": art_tk, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
            "genesis": GENESIS_MAIN, "lifecycle": "log_tracked", "log_id": _t_na["log_id"], "network": "main",
            "notary": _t_na["iss_role_pin"], "target_sha256": tid_tk,
            "tip_hash": _t_na["chain"]["tip_hash"], "tip_height": _t_na["chain"]["tip_height"], "type": "seallink-notary/1",
        },
        [_t_na["iss_role"]["sk"]],
    )
    na_tk_id = sl.object_id(na_tk["payload"])
    rel_tk = sl.sign_envelope(
        {
            "artifact_identity": art_tk, "genesis": GENESIS_MAIN, "issuer": _t_rel["iss_role_pin"],
            "lifecycle": "log_tracked", "log_id": _t_rel["log_id"], "network": "main",
            "product_id": "works.relux/d22-cli", "release_seq": 1, "released_at": 1795219400,
            "target_sha256": tid_tk, "type": "seallink-release/1", "version_str": "1.0.0",
        },
        [_t_rel["iss_role"]["sk"]],
    )
    rel_tk_id = sl.object_id(rel_tk["payload"])
    log_na = _mk_4cp_log("d22-tk-na", "notary", na_tk)
    log_nb = _mk_4cp_log("d22-tk-nb", "notary", None, base_chain=log_na["chain"])
    log_rel = _mk_4cp_log("d22-tk-rel", "release", rel_tk, base_chain=log_nb["chain"])
    ch_tk = log_rel["chain"]
    tk_pol = {
        "allow_reinstatement": False, "mode": "hardened", "quorum_m": 1,
        "release_floor": {"works.relux/d22-cli": 1}, "require_release": True,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [
            {"log_id": log_na["log_id"], "notary_pin": {"name": log_na["iss_name"], "registration": log_na["iss_reg"]}},
            {"log_id": log_nb["log_id"], "notary_pin": {"name": log_nb["iss_name"], "registration": log_nb["iss_reg"]}},
        ],
        "trusted_release_issuers": [{"allowed_product_prefixes": ["works.relux/"], "issuer_pin": {"name": log_rel["iss_name"], "registration": log_rel["iss_reg"]}, "log_id": log_rel["log_id"]}],
    }
    tk_na_entry = {
        "act_smt_proof": sl.smt_prove({}, f"act:{na_tk_id}|*"),
        "batch_proof": log_na["batch_proof"],
        "checkpoint": log_na["cps"][0],
        "checkpoint_txid": log_na["cp_txs"][0],
        "checkpoints_proof": log_na["inc_1_in_4"],
        "head_checkpoint": log_na["cps"][3],
        "head_checkpoint_txid": log_na["cp_txs"][3],
        "head_consistency_proof": log_na["cons_2_to_4"],
        "head_inclusion_proof": log_na["inc_2_in_4"],
        "notary_act": na_tk,
        "target_smt_proof": sl.smt_prove({}, f"target:{tid_tk}|*"),
    }
    tk_nb_abs = {
        "head_checkpoint": log_nb["cps"][3],
        "head_checkpoint_txid": log_nb["cp_txs"][3],
        "head_consistency_proof": log_nb["cons_2_to_4"],
        "head_inclusion_proof": log_nb["inc_2_in_4"],
        "log_id": log_nb["log_id"],
        "target_smt_proof": sl.smt_prove({}, f"target:{tid_tk}|*"),
    }
    tk_base = {
        "absent_notary_proofs": [tk_nb_abs],
        "artifact_identity": art_tk,
        "genesis": GENESIS_MAIN,
        "network": "main",
        "notarizations": [tk_na_entry],
        "release": rel_tk,
        "release_batch_proof": log_rel["batch_proof"],
        "release_checkpoint": log_rel["cps"][0],
        "release_checkpoint_txid": log_rel["cp_txs"][0],
        "release_checkpoints_proof": log_rel["inc_1_in_4"],
        "release_head_checkpoint": log_rel["cps"][3],
        "release_head_checkpoint_txid": log_rel["cp_txs"][3],
        "release_head_consistency_proof": log_rel["cons_2_to_4"],
        "release_head_inclusion_proof": log_rel["inc_2_in_4"],
        "release_smt_proof": sl.smt_prove({}, f"rel:{rel_tk_id}|*"),
        "target_sha256": tid_tk,
        "type": "seallink-ticket/1",
    }
    tk_jseed = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [
            {"kind": "log-head", "body": log_na["lh_cp2"]},
            {"kind": "log-head", "body": log_nb["lh_cp2"]},
            {"kind": "log-head", "body": log_rel["lh_cp2"]},
        ],
        "journal_id": _h32("d22-tk-j"),
    }
    # Site 3: NotarizationTicketEntry jump (also simultaneously validates Sites 4 & 5 positive!)
    add(
        "d22-fix19-cons-site3-4-5-ticket-all-jumps-admit",
        ["SL-ARTF-003", "SL-CONT-012"], "artifact_ticket",
        {"chain": ch_tk, "journal": copy.deepcopy(tk_jseed), "policy": tk_pol, "ticket": tk_base},
        "ADMIT", None,
        "D22-FIX-19 Sites 3/4/5 (ArtifactTicket): Simultaneous seq 2->4 jumps on NotarizationTicketEntry, AbsentNotaryProof, and release log with valid consistency proofs ADMIT.",
        module="artifact-notarization",
    )
    tk_s3_miss = copy.deepcopy(tk_base); tk_s3_miss["notarizations"][0].pop("head_consistency_proof")
    tk_s3_bad = copy.deepcopy(tk_base); tk_s3_bad["notarizations"][0]["head_consistency_proof"] = log_na["cons_2_to_4_bad"]
    add(
        "d22-fix19-cons-site3-ticket-notary-missing-refuse",
        ["SL-ARTF-003", "SL-CONT-012"], "artifact_ticket",
        {"chain": ch_tk, "journal": copy.deepcopy(tk_jseed), "policy": tk_pol, "ticket": tk_s3_miss},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D22-FIX-19 Site 3 (NotarizationTicketEntry): Missing head_consistency_proof on seq 2->4 jump refuses TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    add(
        "d22-fix19-cons-site3-ticket-notary-forged-refuse",
        ["SL-ARTF-003", "SL-CONT-012"], "artifact_ticket",
        {"chain": ch_tk, "journal": copy.deepcopy(tk_jseed), "policy": tk_pol, "ticket": tk_s3_bad},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D22-FIX-19 Site 3 (NotarizationTicketEntry): Forged head_consistency_proof on seq 2->4 jump refuses TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    # Site 4: AbsentNotaryProof missing / forged
    tk_s4_miss = copy.deepcopy(tk_base); tk_s4_miss["absent_notary_proofs"][0].pop("head_consistency_proof")
    tk_s4_bad = copy.deepcopy(tk_base); tk_s4_bad["absent_notary_proofs"][0]["head_consistency_proof"] = log_nb["cons_2_to_4_bad"]
    add(
        "d22-fix19-cons-site4-absent-notary-missing-refuse",
        ["SL-ARTF-003", "SL-CONT-012"], "artifact_ticket",
        {"chain": ch_tk, "journal": copy.deepcopy(tk_jseed), "policy": tk_pol, "ticket": tk_s4_miss},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D22-FIX-19 Site 4 (AbsentNotaryProof): Missing head_consistency_proof on seq 2->4 jump refuses TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    add(
        "d22-fix19-cons-site4-absent-notary-forged-refuse",
        ["SL-ARTF-003", "SL-CONT-012"], "artifact_ticket",
        {"chain": ch_tk, "journal": copy.deepcopy(tk_jseed), "policy": tk_pol, "ticket": tk_s4_bad},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D22-FIX-19 Site 4 (AbsentNotaryProof): Forged head_consistency_proof on seq 2->4 jump refuses TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    # Site 5: ArtifactTicket release_head_consistency_proof missing / forged
    tk_s5_miss = copy.deepcopy(tk_base); tk_s5_miss.pop("release_head_consistency_proof")
    tk_s5_bad = copy.deepcopy(tk_base); tk_s5_bad["release_head_consistency_proof"] = log_rel["cons_2_to_4_bad"]
    add(
        "d22-fix19-cons-site5-ticket-release-missing-refuse",
        ["SL-ARTF-003", "SL-CONT-012"], "artifact_ticket",
        {"chain": ch_tk, "journal": copy.deepcopy(tk_jseed), "policy": tk_pol, "ticket": tk_s5_miss},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D22-FIX-19 Site 5 (ArtifactTicket): Missing release_head_consistency_proof on seq 2->4 jump refuses TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    add(
        "d22-fix19-cons-site5-ticket-release-forged-refuse",
        ["SL-ARTF-003", "SL-CONT-012"], "artifact_ticket",
        {"chain": ch_tk, "journal": copy.deepcopy(tk_jseed), "policy": tk_pol, "ticket": tk_s5_bad},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D22-FIX-19 Site 5 (ArtifactTicket): Forged release_head_consistency_proof on seq 2->4 jump refuses TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # =========================================================================
    # SECTION 2: D22-FIX-04 (FORK #1 Option A + CAA-1 Trap #3A) — 6-Epoch TEA Lineage L0..L5
    # =========================================================================
    ho6 = _mk_6epoch_log_chain("d22-6ep")
    ep = ho6["epochs"]
    tea_l4_base = {
        "checkpoint_state_id": ep[4]["sid"],
        "checkpoint_txid": ep[4]["cp_tx"],
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": ep[4]["gen_op"],
        "handover_next_policy": ho6["seal_pol"],
        "handover_next_vout": 1,
        "issuer_name": ho6["iss_name"],
        "issuer_registration": ho6["iss_reg"],
        "log_id": ep[4]["log_id"],
        "predecessor_log_id": ep[3]["log_id"],
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "root_log_id": ep[0]["log_id"],
        "seq": 1,
        "terminal": True,
    }
    tea_l4_with_anc = {**tea_l4_base, "ancestor_log_ids": [ep[0]["log_id"], ep[1]["log_id"], ep[2]["log_id"], ep[3]["log_id"]]}
    pred_suffix_l4 = [{"checkpoint": ep[4]["cp_env"], "checkpoint_txid": ep[4]["cp_tx"]}]
    pred_full_l0_l4 = [{"checkpoint": ep[i]["cp_env"], "checkpoint_txid": ep[i]["cp_tx"]} for i in range(4, -1, -1)]

    add(
        "d22-fix04-tea-6epoch-ancestors-expected-l1-admit",
        ["SL-CONT-012"], "log_checkpoint",
        {
            "chain": ho6["chain"], "checkpoint": ep[5]["cp_env"], "checkpoint_txid": ep[5]["cp_tx"],
            "expect_root_log_id": ep[0]["log_id"], "expected_log_id": ep[1]["log_id"],
            "predecessor_chain": pred_suffix_l4, "trusted_epoch_anchor": tea_l4_with_anc,
        },
        "ADMIT", None,
        "D22-FIX-04 (FORK #1 Option A): 6-epoch L0..L5 with TEA(L4, ancestor_log_ids=[L0..L3]) and compact suffix accepts expected_log_id=L1 and preserves root_log_id=L0.",
    )
    # Interior 0x0b(role="log_seal", log_id=L1) freezes L5 via TEA.ancestor_log_ids!
    ch_6ep_0b = copy.deepcopy(ho6["chain"])
    u_6ep_prev = ch_6ep_0b["names"][ho6["iss_name"]]["updates"][-1]
    brk_l1_6ep = {
        "genesis": GENESIS_MAIN, "h_c": 749800,
        "issuer": {"name": ho6["iss_name"], "registration": ho6["iss_reg"]},
        "log_id": ep[1]["log_id"], "name_input": {"txid": u_6ep_prev["txid"], "vout": 0},
        "role": "log_seal", "type": "seallink-credential-break/1",
    }
    tx_6ep_0b = _h32("d22-6ep-0b-l1")
    op_6ep_0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk_l1_6ep).hex(), h_c=749800).hex()
    ch_6ep_0b["names"][ho6["iss_name"]]["updates"].append({
        "confirmed_height": 749950, "op": "NAME_UPDATE", "opreturn_hex": op_6ep_0b,
        "output_script_hex": u_6ep_prev["output_script_hex"], "owner_policy": ho6["iss_pol"],
        "prev_input": {"sighash_bytes": [1], "txid": u_6ep_prev["txid"], "vout": 0, "witness_policy": ho6["iss_pol"]},
        "txid": tx_6ep_0b, "vout": 0,
    })
    add(
        "d22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse",
        ["SL-CONT-009", "SL-CONT-012"], "log_checkpoint",
        {
            "chain": ch_6ep_0b, "checkpoint": ep[5]["cp_env"], "checkpoint_txid": ep[5]["cp_tx"],
            "predecessor_chain": pred_suffix_l4, "trusted_epoch_anchor": tea_l4_with_anc,
        },
        "REFUSE", "CRED_ISSUER_CLOSED",
        "D22-FIX-04: 0x0b(log_seal, log_id=L1) targeting interior ancestor L1 in TEA.ancestor_log_ids MUST freeze L5 (CRED_ISSUER_CLOSED).",
    )
    # CAA-1 Trap #3A: Compact TEA WITHOUT ancestor_log_ids + full genuine prefix L0..L4 -> retains verified L1 -> ADMIT!
    add(
        "d22-fix04-tea-6epoch-no-ancestors-full-prefix-trap3a-admit",
        ["SL-CONT-012"], "log_checkpoint",
        {
            "chain": ho6["chain"], "checkpoint": ep[5]["cp_env"], "checkpoint_txid": ep[5]["cp_tx"],
            "expect_root_log_id": ep[0]["log_id"], "expected_log_id": ep[1]["log_id"],
            "predecessor_chain": pred_full_l0_l4, "trusted_epoch_anchor": tea_l4_base,
        },
        "ADMIT", None,
        "D22-FIX-04 (CAA-1 Trap #3A): Compact TEA(L4) omitting ancestor_log_ids MUST NOT reject a full genuine prefix L0..L4 and MUST retain verified interior L1.",
    )
    # Compact TEA WITHOUT ancestor_log_ids + compact suffix [L4] + expected_log_id=L1 -> cannot prove L1 -> CHAIN_FRAME_INVALID!
    add(
        "d22-fix04-tea-6epoch-no-ancestors-compact-suffix-l1-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {
            "chain": ho6["chain"], "checkpoint": ep[5]["cp_env"], "checkpoint_txid": ep[5]["cp_tx"],
            "expected_log_id": ep[1]["log_id"],
            "predecessor_chain": pred_suffix_l4, "trusted_epoch_anchor": tea_l4_base,
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D22-FIX-04: Compact TEA(L4) omitting ancestor_log_ids with compact suffix [L4] MUST refuse unproven interior expected_log_id=L1 (CHAIN_FRAME_INVALID).",
    )
    # Semantic TEA check: ancestor_log_ids[-1] != predecessor_log_id -> CHAIN_FRAME_INVALID!
    tea_l4_bad_anc = {**tea_l4_base, "ancestor_log_ids": [ep[0]["log_id"], ep[1]["log_id"], ep[2]["log_id"]]}
    add(
        "d22-fix04-tea-ancestors-bad-last-refuse",
        ["SL-CONT-012"], "log_checkpoint",
        {
            "chain": ho6["chain"], "checkpoint": ep[5]["cp_env"], "checkpoint_txid": ep[5]["cp_tx"],
            "predecessor_chain": pred_suffix_l4, "trusted_epoch_anchor": tea_l4_bad_anc,
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D22-FIX-04: Schema-valid TEA whose ancestor_log_ids[-1] != predecessor_log_id MUST refuse CHAIN_FRAME_INVALID.",
    )

    # =========================================================================
    # SECTION 3: Targeted Security Regressions (D22-FIX-01..06)
    # =========================================================================
    # 3a. D22-FIX-01 (R21-3 B-01): Mode 3 omitted rec_b_inclusion with back-dated 0x0b(role) confirmed at h_b + 1 -> CHAIN_FRAME_INVALID (0 closures)!
    eco_f1 = bd11._build_log_ecosystem("d22-f01-m3", role="notary", with_4_checkpoints=True)
    ch_f1 = copy.deepcopy(eco_f1["chain"])
    h_b_f1 = int(ch_f1["txs"][eco_f1["cp4_tx"]]["confirmed_height"])
    u_f1_prev = ch_f1["names"][eco_f1["iss_name"]]["updates"][-1]
    brk_f1 = {
        "compromised_policy": {"m": 1, "pks": [eco_f1["iss_role"]["xonly"]]},
        "genesis": GENESIS_MAIN, "h_c": 749000,
        "issuer": {"name": eco_f1["iss_name"], "registration": eco_f1["iss_reg"]},
        "name_input": {"txid": u_f1_prev["txid"], "vout": 0},
        "role": "notary", "type": "seallink-credential-break/1",
    }
    tx_f1_0b = _h32("d22-f01-post-0b")
    ch_f1["names"][eco_f1["iss_name"]]["updates"].append({
        "confirmed_height": h_b_f1 + 1, "op": "NAME_UPDATE",
        "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_f1).hex(), h_c=749000).hex(),
        "output_script_hex": u_f1_prev["output_script_hex"], "owner_policy": eco_f1["iss_pol"],
        "prev_input": {"sighash_bytes": [1], "txid": u_f1_prev["txid"], "vout": 0, "witness_policy": eco_f1["iss_pol"]},
        "txid": tx_f1_0b, "vout": 0,
    })
    add(
        "d22-fix01-mode3-omitted-rec-b-incl-post-hb-0x0b-non-convicting-refuse",
        ["SL-CONT-009", "SL-CONT-013"], "log_fraud",
        {
            "chain": ch_f1, "expect_zero_closures": True,
            "fraud": {
                "cp_a": eco_f1["cp3_env"], "cp_a_txid": eco_f1["cp3_tx"],
                "cp_b": eco_f1["cp4_env"], "cp_b_txid": eco_f1["cp4_tx"],
                "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_f1["gen_op"], "log_id": eco_f1["log_id"],
                "network": "main", "rec_a": eco_f1["rev1_env"], "rec_b": eco_f1["reinst2_env"],
                "role": "notary",
                "smt_proof_a": sl.smt_prove(eco_f1["kv3"], eco_f1["denial_key"]),
                "smt_proof_b": sl.smt_prove(eco_f1["kv4"], eco_f1["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d22-f01-j")},
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D22-FIX-01 (R21-3 B-01): Mode 3 omitting rec_b_inclusion MUST still apply break_inclusion_max_height=h_b so post-h_b back-dated 0x0b(role) does NOT convict (0 closures).",
    )

    # 3b. D22-FIX-02 (R21-3 B-02): Mode 4 cp_next_raw_hex on honest successor whose issuer publishes link.origin without origin_bundle -> ORIGIN_UNVERIFIED (0 closures)!
    eco_f2 = bd11._build_log_ecosystem("d22-f02-m4", role="notary", with_4_checkpoints=False)
    ch_f2_orig = copy.deepcopy(eco_f2["chain_at_cp2"])
    # Add link.origin to issuer's name update at 749000 (without attaching origin_bundle!)
    u_f2_0 = ch_f2_orig["names"][eco_f2["iss_name"]]["updates"][0]
    u_f2_1 = ch_f2_orig["names"][eco_f2["iss_name"]]["updates"][1]
    u_f2_1["output_script_hex"] = sl.encode_name_output(
        "NAME_UPDATE", bytes.fromhex(_spk_hex(eco_f2["iss_pol"])), name=eco_f2["iss_name"].encode("utf-8"),
        value=sl.jcs_encode({"link": {"notary": eco_f2["iss_role"]["xonly"], "origin": _h32("d22-f02-oid")}}),
    ).hex()
    add(
        "d22-fix02-mode4-origin-unverified-non-convicting-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_f2_orig, "expect_zero_closures": True,
            "fraud": {
                "cp_next_raw_hex": sl.jcs_encode(eco_f2["cp2_env"]).hex(),
                "cp_next_txid": eco_f2["cp2_tx"],
                "cp_prev": eco_f2["cp1_env"],
                "cp_prev_txid": eco_f2["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_f2["gen_op"],
                "log_id": eco_f2["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d22-f02-ou-j")},
        },
        "REFUSE", "ORIGIN_UNVERIFIED",
        "D22-FIX-02 (R21-3 B-02): Mode 4 cp_next_raw_hex on an honest checkpoint whose issuer name requires an omitted origin_bundle MUST propagate ORIGIN_UNVERIFIED with 0 closures (never falsely convicting!).",
    )

    # 3c. D22-FIX-02 (R21-3 M-01): Mode 4 handover seq==1 forged sig convicts + permanent EOL non-P2A vout 1 convicts!
    ch_f2_s1 = copy.deepcopy(ch_s2)
    s2_l1_bad_sig = _corrupt_sig(s2_l1_env)
    ch_f2_s1["txs"][s2_l1_tx]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(s2_l1_bad_sig)).hex()
    add(
        "d22-fix02-mode4-handover-seq1-forged-sig-convicts-admit",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_f2_s1,
            "fraud": {
                "cp_next_raw_hex": sl.jcs_encode(s2_l1_bad_sig).hex(),
                "cp_next_txid": s2_l1_tx,
                "cp_prev": log_s2["cps"][3],
                "cp_prev_txid": log_s2["cp_txs"][3],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": s2_l1_gen,
                "log_id": s2_l1_lid,
                "network": "main",
                "predecessor_chain": [{"checkpoint": log_s2["cps"][3], "checkpoint_txid": log_s2["cp_txs"][3]}],
                "predecessor_log_id": log_s2["log_id"],
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d22-f02-s1-j")},
        },
        "ADMIT", None,
        "D22-FIX-02 (R21-3 M-01): Mode 4 cp_next_raw_hex on handover seq==1 carrying a forged signature MUST convict (ADMIT fraud).",
    )
    # Permanent-EOL cp2 (terminal=True, no handover_next_policy) yet cp2_tx carries a non-P2A P2WPKH vout 1 -> convicts!
    cp2_eol_p = {k: v for k, v in eco_f2["cp2_env"]["payload"].items() if k not in ("next_log_policy", "next_log_vout")}
    cp2_eol_p["terminal"] = True
    cp2_eol_env = sl.sign_envelope(cp2_eol_p, [eco_f2["iss_role"]["sk"]])
    ch_f2_eol = copy.deepcopy(eco_f2["chain_at_cp2"])
    ch_f2_eol["txs"][eco_f2["cp2_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_eol_env)).hex()
    # eco_f2["cp2_tx"] already has P2WPKH outputs["1"] (not P2A!) -> violates SPEC-05 §6 EOL output rule -> convicts!
    add(
        "d22-fix02-mode4-eol-non-p2a-vout1-convicts-admit",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_f2_eol,
            "fraud": {
                "cp_next_raw_hex": sl.jcs_encode(cp2_eol_env).hex(),
                "cp_next_txid": eco_f2["cp2_tx"],
                "cp_prev": eco_f2["cp1_env"],
                "cp_prev_txid": eco_f2["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain",
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_f2["gen_op"],
                "log_id": eco_f2["log_id"],
                "network": "main",
                "role": "notary",
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d22-f02-eol-j")},
        },
        "ADMIT", None,
        "D22-FIX-02 (R21-3 M-01): Mode 4 cp_next_raw_hex on permanent-EOL checkpoint carrying a non-P2A outputs['1'] MUST convict (ADMIT fraud).",
    )

    # 3d. D22-FIX-03 (R21-3 B-03): Unconsented 0x13 with ordinary confirmed wallet fee input targeting truncated b2_reg stays INERT -> ADMIT_AUTONOMOUS B_1!
    rb_f3 = bd11._build_autonomous_origin_rebind_fixture("d22-f03-fee", h_offer=749450, h_13=749500, h_act=None, tip_h=749800)
    fee_k_f3 = _kp("d22-f03-fee-k")
    fee_pol_f3 = {"kind": "key", "pk": fee_k_f3["comp"]}
    fee_tx_f3 = _h32("d22-f03-fee-tx")
    rb_f3["chain"]["txs"][fee_tx_f3] = {
        "confirmed_height": 749400, "version": 2,
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(fee_pol_f3), "spent_by_txid": rb_f3["_t_rebind_txid"], "value_sat": 50000}},
    }
    tx13_f3 = rb_f3["chain"]["txs"][rb_f3["_t_rebind_txid"]]
    tx13_f3["inputs"] = [i for i in tx13_f3["inputs"] if i.get("prev_txid") != rb_f3["_t_offer_txid"]] + [rm.make_policy_input(fee_tx_f3, 0, fee_pol_f3)]
    rb_f3["chain"]["txs"][rb_f3["_t_offer_txid"]]["outputs"]["2"].pop("spent_by_txid", None)
    rb_f3["chain"]["names"]["id/alice-v2"]["history_truncated"] = True
    rb_f3["chain"]["names"]["id/alice-v2"]["first_error_height"] = 749400
    add(
        "d22-fix03-unconsented-0x13-fee-utxo-truncated-b2-inert-admit",
        ["SL-ORIG-017"], "origin_status",
        {"chain": rb_f3["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_f3["origin_bundle"], "trusted_origin_issuer_pins": rb_f3["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D22-FIX-03 (R21-3 B-03): Unconsented 0x13 carrying an ordinary confirmed wallet fee UTXO (version=2, no name output) targeting a truncated b2_reg MUST remain strictly inert and preserve B_1.",
    )

    # 3e. D22-FIX-05 (R21-3 H-01): Pre-auth zero-mutation controls on auth_challenge & log_checkpoint!
    fx_ac5 = rm._base_invocation_fixture()
    k_ac5_own = _kp("d22-ac5-own")
    k_ac5_unpin = _kp("d22-ac5-unpin")
    k_ac5_auth = _kp("d22-ac5-auth")
    k_ac5_seal = _kp("d22-ac5-seal")
    ac5_seal_pol = {"kind": "key", "pk": k_ac5_seal["comp"]}
    ac5_seal_tx = _h32("d22-ac5-seal-tx")
    ac5_spend_tx = _h32("d22-ac5-spend-tx")
    fx_ac5["chain"]["txs"][ac5_seal_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(ac5_seal_pol), "spent_by_txid": ac5_spend_tx}}}
    fx_ac5["chain"]["txs"][ac5_spend_tx] = {"confirmed_height": 749500, "inputs": [rm.make_policy_input(ac5_seal_tx, 0, ac5_seal_pol)], "outputs": {}}
    ac5_ah, ac5_aps = rm.make_salted_auth_set(
        "id/alice",
        [{"alg": "bip340", "key": k_ac5_auth["xonly"], "label": "a1", "owner": "id/alice", "seal": {"script_policy": ac5_seal_pol, "txid": ac5_seal_tx, "vout": 0}}],
    )
    ac5_man = rm.bind_sets_manifest(fx_ac5["chain"], "id/alice", fx_ac5["_alice_owner_pol"], fx_ac5["_alice_reg"], auth_head=ac5_ah)
    n_ac5 = _h32("d22-ac5-nonce")
    ac5_env = sl.sign_envelope(
        {
            "auth_alg": "bip340", "auth_pubkey": k_ac5_unpin["xonly"], "expires_at": now0 + 60,
            "genesis": GENESIS_MAIN, "issued_at": now0, "name": "id/alice", "network": "main",
            "nonce": n_ac5, "service_id": "svc.example.org", "type": "seallink-auth-challenge/1",
        },
        [k_ac5_unpin["sk"]],
    )
    add(
        "d22-fix05-preauth-auth-challenge-unpinned-zero-writes-refuse",
        ["SL-IDEN-010"], "multi_step_journal",
        {
            "journal": {
                "auth_nonces": {n_ac5: {"expires_at": now0 + 60, "issued_at": now0, "purpose": "auth-challenge", "service_id": "svc.example.org", "used": False}},
                "chain_scope": ["main", GENESIS_MAIN],
                "journal_id": _h32("d22-ac5-j"),
            },
            "steps": [{
                "auth_proof": ac5_aps[0], "chain": fx_ac5["chain"], "challenge": ac5_env,
                "expect_closures_delta": 0, "expect_entries_delta": 0, "kind": "auth_challenge",
                "label": "unpinned-key-zero-writes", "manifests": {sl.content_addr(ac5_man): ac5_man},
                "service_id": "svc.example.org", "want_refusal": "AUTH_KEY_UNPINNED", "want_verdict": "REFUSE",
            }],
        },
        "ADMIT", None,
        "D22-FIX-05 (R21-3 H-01): Unpinned auth_challenge caller presenting another key's spent-seal auth_proof MUST refuse AUTH_KEY_UNPINNED with 0 journal writes/closures.",
    )
    # Forged log_checkpoint against an issuer with 0x0b(role) MUST refuse WIRE_SIGNATURE with 0 journal writes!
    ch_lc5 = copy.deepcopy(eco_f2["chain_at_cp1"])
    u_lc5 = ch_lc5["names"][eco_f2["iss_name"]]["updates"][-1]
    brk_lc5 = {
        "compromised_policy": {"m": 1, "pks": [eco_f2["iss_role"]["xonly"]]},
        "genesis": GENESIS_MAIN, "h_c": 749000,
        "issuer": {"name": eco_f2["iss_name"], "registration": eco_f2["iss_reg"]},
        "name_input": {"txid": u_lc5["txid"], "vout": 0},
        "role": "notary", "type": "seallink-credential-break/1",
    }
    ch_lc5["names"][eco_f2["iss_name"]]["updates"].append({
        "confirmed_height": 749500, "op": "NAME_UPDATE",
        "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_lc5).hex(), h_c=749000).hex(),
        "output_script_hex": u_lc5["output_script_hex"], "owner_policy": eco_f2["iss_pol"],
        "prev_input": {"sighash_bytes": [1], "txid": u_lc5["txid"], "vout": 0, "witness_policy": eco_f2["iss_pol"]},
        "txid": _h32("d22-lc5-0b"), "vout": 0,
    })
    add(
        "d22-fix05-preauth-log-checkpoint-forged-sig-zero-writes-refuse",
        ["SL-CONT-012"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d22-lc5-j")},
            "steps": [{
                "chain": ch_lc5, "checkpoint": _corrupt_sig(eco_f2["cp1_env"]), "checkpoint_txid": eco_f2["cp1_tx"],
                "expect_closures_delta": 0, "expect_entries_delta": 0, "kind": "log_checkpoint",
                "label": "forged-cp-zero-writes", "want_refusal": "WIRE_SIGNATURE", "want_verdict": "REFUSE",
            }],
        },
        "ADMIT", None,
        "D22-FIX-05 (R21-3 H-01): Forged log_checkpoint signature MUST refuse WIRE_SIGNATURE with 0 journal writes/closures even when issuer has 0x0b(role).",
    )

    # 3f. D22-FIX-06 (R21-3 H-02 & M-02): Empty-tail CNameScript non-truncation + registrar-sponsored unspent FIRSTUPDATE!
    fx_et = rm._base_invocation_fixture()
    k_et_a, k_et_b = _kp("d22-et-a"), _kp("d22-et-b")
    pol_et_a, pol_et_b = {"kind": "key", "pk": k_et_a["comp"]}, {"kind": "key", "pk": k_et_b["comp"]}
    spk_et_a, spk_et_b = _spk_hex(pol_et_a), _spk_hex(pol_et_b)
    et_tx0 = _h32("d22-et-tx0")
    et_tx1 = _h32("d22-et-tx1")
    et_tx2 = _h32("d22-et-tx2")
    et_tx3 = _h32("d22-et-tx3")
    et_reg = {"txid": et_tx0, "vout": 0}
    # Update 1 carries a valid consensus empty-tail CNameScript: OP_NAME_UPDATE <name> <"{}"> OP_2DROP (trailing_script_pubkey == "")!
    et1_spk = bytes([sl.OP_NAME_UPDATE]) + sl._push_data(b"id/d22-empty-tail") + sl._push_data(b"{}") + bytes([sl.OP_2DROP])
    fx_et["chain"]["names"]["id/d22-empty-tail"] = {
        "registration": et_reg,
        "updates": [
            {
                "confirmed_height": 748000, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE",
                "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(spk_et_a), name=b"id/d22-empty-tail", rand=b"\x05" * 20, value=b"{}").hex(),
                "owner_policy": pol_et_a, "txid": et_tx0, "vout": 0,
            },
            {
                "confirmed_height": 748500, "op": "NAME_UPDATE",
                "output_script_hex": et1_spk.hex(),
                "owner_policy": {"kind": "unsupported_script", "spk_hex": ""},
                "prev_input": {"sighash_bytes": [1], "txid": et_tx0, "vout": 0, "witness_policy": pol_et_a},
                "txid": et_tx1, "vout": 0,
            },
            {
                "confirmed_height": 749000, "op": "NAME_UPDATE",
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(spk_et_b), name=b"id/d22-empty-tail", value=b"{}").hex(),
                "owner_policy": pol_et_b,
                "prev_input": {"sighash_bytes": [], "txid": et_tx1, "vout": 0, "witness_policy": {"kind": "unsupported_script", "spk_hex": ""}},
                "txid": et_tx2, "vout": 0,
            },
            {
                "confirmed_height": 749500, "op": "NAME_UPDATE",
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(spk_et_b), name=b"id/d22-empty-tail", value=b"{}").hex(),
                "owner_policy": pol_et_b,
                "prev_input": {"sighash_bytes": [1], "txid": et_tx2, "vout": 0, "witness_policy": pol_et_b},
                "txid": et_tx3, "vout": 0,
            },
        ],
    }
    add(
        "d22-fix06-cnamescript-empty-tail-non-truncation-admit",
        ["SL-IDEN-002"], "name_resolve",
        {"chain": fx_et["chain"], "expected_owner_policy": pol_et_b, "expected_registration": et_reg, "name": "id/d22-empty-tail", "require_writer": True},
        "ADMIT", None,
        "D22-FIX-06 (R21-3 H-02): Empty-tail CNameScript NAME_UPDATE (trailing_script_pubkey='') followed by clean recovery & owner-authored self-update MUST NOT truncate name history -> ADMIT.",
    )
    # Registrar-sponsored unspent NAME_FIRSTUPDATE (firstupdate_self_funded=False, unknown_unspent_spk):
    # require_writer=False -> ADMIT (inert read); require_writer=True -> REFUSE NAME_HISTORY_UNAVAILABLE!
    fx_sp = rm._base_invocation_fixture()
    k_sp_own = _kp("d22-sp-own")
    pol_sp_own = {"kind": "key", "pk": k_sp_own["comp"]}
    spk_sp_own = _spk_hex(pol_sp_own)
    sp_reg = {"txid": _h32("d22-sp-reg"), "vout": 0}
    fx_sp["chain"]["names"]["id/d22-sponsored"] = {
        "registration": sp_reg,
        "updates": [{
            "confirmed_height": 749000, "firstupdate_self_funded": False, "op": "NAME_FIRSTUPDATE",
            "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(spk_sp_own), name=b"id/d22-sponsored", rand=b"\x07" * 20, value=b"{}").hex(),
            "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": spk_sp_own},
            "txid": sp_reg["txid"], "vout": 0,
        }],
    }
    add(
        "d22-fix06-registrar-sponsored-unspent-firstupdate-inert-read-admit",
        ["SL-IDEN-002"], "name_resolve",
        {"chain": fx_sp["chain"], "expected_owner_policy": pol_sp_own, "expected_registration": sp_reg, "name": "id/d22-sponsored", "require_writer": False},
        "ADMIT", None,
        "D22-FIX-06 (R21-3 M-02): Unspent registrar-sponsored NAME_FIRSTUPDATE (unknown_unspent_spk) ADMITS when require_writer=False (inert value).",
    )
    add(
        "d22-fix06-registrar-sponsored-unspent-firstupdate-require-writer-refuse",
        ["SL-IDEN-002"], "name_resolve",
        {"chain": fx_sp["chain"], "expected_owner_policy": pol_sp_own, "expected_registration": sp_reg, "name": "id/d22-sponsored", "require_writer": True},
        "REFUSE", "NAME_WRITER_UNVERIFIED",
        "D22-FIX-06 (R21-3 M-02): Unspent registrar-sponsored NAME_FIRSTUPDATE (unknown_unspent_spk) MUST refuse NAME_WRITER_UNVERIFIED when require_writer=True.",
    )

    # =========================================================================
    # SECTION 4: Coverage Gaps (D22-H04 policy-apply, D22-B12 A->B->A activate, D22-M06 reorg_prev)
    # =========================================================================
    # 4a. D22-H04: 3 discriminating policy-apply paired_statement negatives (NAME_OWNER_MISMATCH, DEVICE_UNAUTHORIZED, MANIFEST_MISMATCH)
    fx_pa = rm._base_invocation_fixture()
    k_pa_dev, k_pa_dseal = _kp("d22-pa-dev"), _kp("d22-pa-dseal")
    pa_dseal_tx = _h32("d22-pa-dseal-tx")
    fx_pa["chain"]["txs"][pa_dseal_tx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": k_pa_dseal["comp"]})}}}
    pa_dhead, pa_dproofs = rm.make_salted_device_set(
        "id/alice",
        [{"alg": "bip340", "ceiling": 2, "key": k_pa_dev["xonly"], "label": "dev-l2", "owner": "id/alice", "presence": "declared", "seal": {"script_policy": {"kind": "key", "pk": k_pa_dseal["comp"]}, "txid": pa_dseal_tx, "vout": 0}}],
    )
    pa_man = rm.bind_sets_manifest(fx_pa["chain"], "id/alice", fx_pa["_alice_owner_pol"], fx_pa["_alice_reg"], device_head=pa_dhead, extra_link={"grant": fx_pa["_keys"]["alice_gr"]["xonly"]})
    pa_pin = {"name": "id/alice", "owner_policy": fx_pa["_alice_owner_pol"], "registration": fx_pa["_alice_reg"]}
    # Add a second valid identity id/bob for wrong-issuer paired_statement test
    k_bob_own, k_bob_gr = _kp("d22-bob-own"), _kp("d22-bob-gr")
    bob_pol = {"kind": "key", "pk": k_bob_own["comp"]}
    bob_reg = {"txid": _h32("d22-bob-reg"), "vout": 0}
    bob_pin = {"name": "id/bob", "owner_policy": bob_pol, "registration": bob_reg}
    fx_pa["chain"]["names"]["id/bob"] = sv.make_name_history("id/bob", bob_reg, bob_pol, {"link": {"grant": k_bob_gr["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    cfg_sha_ok = _h32("d22-pa-cfg-ok")

    def _mk_pa_pair(tag: str, *, issuer_pin: dict[str, Any], sign_sk: bytes, host_id: str, body_sha: str, use_dev_proof: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
        st_p = {
            "body_sha256": body_sha, "genesis": GENESIS_MAIN, "issuer": issuer_pin, "network": "main",
            "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1, "statement_kind": "config-section",
            "subject": {"host_id": host_id, "section": "org.seallink.host/policy"}, "type": "seallink-statement/1",
        }
        st_env = sl.sign_envelope(st_p, [sign_sk])
        cmd_env = sl.sign_envelope(
            {
                "arguments": {"config_sha256": cfg_sha_ok, "statement_id": sl.object_id(st_p)},
                "command": "policy-apply", "exp": now0 + 300, "genesis": GENESIS_MAIN, "iat": now0, "level": 2,
                "network": "main", "nonce": _h32(f"d22-pa-n-{tag}"), "owner": "id/alice",
                "target_executor": "id/station-a", "type": "seallink-owner-command/1",
            },
            [k_pa_dev["sk"]],
        )
        return cmd_env, st_env

    cmd_pa_wi, st_pa_wi = _mk_pa_pair("wi", issuer_pin=bob_pin, sign_sk=k_bob_gr["sk"], host_id="id/station-a", body_sha=cfg_sha_ok)
    add(
        "d22-fix19-policy-apply-paired-wrong-issuer-refuse",
        ["SL-IDEN-011"], "owner_command",
        {"chain": fx_pa["chain"], "command": cmd_pa_wi, "device_proof": pa_dproofs[0], "expected_target_executor": "id/station-a", "is_foreign_service": False, "journal": {"journal_id": _h32("d22-pa-wi-j")}, "owner_manifest": pa_man, "paired_statement": st_pa_wi, "trust_root_pin": pa_pin},
        "REFUSE", "NAME_OWNER_MISMATCH",
        "D22-FIX-19 (D22-H04): policy-apply paired config-section statement whose issuer != trust_root_pin MUST refuse NAME_OWNER_MISMATCH.",
    )
    cmd_pa_wh, st_pa_wh = _mk_pa_pair("wh", issuer_pin=pa_pin, sign_sk=fx_pa["_keys"]["alice_gr"]["sk"], host_id="id/station-other", body_sha=cfg_sha_ok)
    add(
        "d22-fix19-policy-apply-paired-wrong-host-refuse",
        ["SL-IDEN-011"], "owner_command",
        {"chain": fx_pa["chain"], "command": cmd_pa_wh, "device_proof": pa_dproofs[0], "expected_target_executor": "id/station-a", "is_foreign_service": False, "journal": {"journal_id": _h32("d22-pa-wh-j")}, "owner_manifest": pa_man, "paired_statement": st_pa_wh, "trust_root_pin": pa_pin},
        "REFUSE", "DEVICE_UNAUTHORIZED",
        "D22-FIX-19 (D22-H04): policy-apply paired config-section statement whose subject.host_id != target_executor MUST refuse DEVICE_UNAUTHORIZED.",
    )
    cmd_pa_bd, st_pa_bd = _mk_pa_pair("bd", issuer_pin=pa_pin, sign_sk=fx_pa["_keys"]["alice_gr"]["sk"], host_id="id/station-a", body_sha=_h32("d22-pa-cfg-wrong"))
    add(
        "d22-fix19-policy-apply-paired-bad-digest-refuse",
        ["SL-IDEN-011"], "owner_command",
        {"chain": fx_pa["chain"], "command": cmd_pa_bd, "device_proof": pa_dproofs[0], "expected_target_executor": "id/station-a", "is_foreign_service": False, "journal": {"journal_id": _h32("d22-pa-bd-j")}, "owner_manifest": pa_man, "paired_statement": st_pa_bd, "trust_root_pin": pa_pin},
        "REFUSE", "MANIFEST_MISMATCH",
        "D22-FIX-19 (D22-H04): policy-apply paired config-section statement whose body_sha256 != arguments.config_sha256 MUST refuse MANIFEST_MISMATCH.",
    )

    # 4b. D22-B12: A -> B -> A migration ACTIVATE positive & same-source lower-pos refusal controls!
    fx_mig22 = rm._base_invocation_fixture()
    ma_own, ma_rcpt = _kp("d22-ma-own"), _kp("d22-ma-rcpt")
    mb_own, mb_rcpt = _kp("d22-mb-own"), _kp("d22-mb-rcpt")
    ma_pol, mb_pol = {"kind": "key", "pk": ma_own["comp"]}, {"kind": "key", "pk": mb_own["comp"]}
    ma_reg, mb_reg = {"txid": _h32("d22-ma-reg"), "vout": 0}, {"txid": _h32("d22-mb-reg"), "vout": 0}
    ma_pin = {"name": "id/host-a", "owner_policy": ma_pol, "registration": ma_reg}
    mb_pin = {"name": "id/host-b", "owner_policy": mb_pol, "registration": mb_reg}
    mh_pin = {"name": "id/alice", "owner_policy": fx_mig22["_alice_owner_pol"], "registration": fx_mig22["_alice_reg"]}
    man_ma = {"network": "main", "owner": "id/host-a", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://a.example.org/sl", "receipt_key": ma_rcpt["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    man_mb = {"network": "main", "owner": "id/host-b", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://b.example.org/sl", "receipt_key": mb_rcpt["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    man_mh_to_a = {"network": "main", "owner": "id/alice", "providers": [{"label": "work", "provider": ma_pin, "service_type": "mail"}], "seq": 2, "type": "seallink-manifest/1"}
    man_mh_to_b = {"network": "main", "owner": "id/alice", "providers": [{"label": "work", "provider": mb_pin, "service_type": "mail"}], "seq": 2, "type": "seallink-manifest/1"}
    ch_aba_a = copy.deepcopy(fx_mig22["chain"])
    ch_aba_a["names"]["id/host-a"] = sv.make_name_history("id/host-a", ma_reg, ma_pol, {"m": {"h": sl.content_addr(man_ma), "s": 1}, "receipt_key": ma_rcpt["xonly"]}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    ch_aba_a["names"]["id/host-b"] = sv.make_name_history("id/host-b", mb_reg, mb_pol, {"m": {"h": sl.content_addr(man_mb), "s": 1}, "receipt_key": mb_rcpt["xonly"]}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    ch_aba_a["names"]["id/alice"] = sv.make_name_history("id/alice", fx_mig22["_alice_reg"], fx_mig22["_alice_owner_pol"], {"link": {"grant": fx_mig22["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(man_mh_to_a), "s": 2}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    ch_aba_b = copy.deepcopy(ch_aba_a)
    ch_aba_b["names"]["id/alice"] = sv.make_name_history("id/alice", fx_mig22["_alice_reg"], fx_mig22["_alice_owner_pol"], {"link": {"grant": fx_mig22["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(man_mh_to_b), "s": 2}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    mig22_mans = {sl.content_addr(m): m for m in (man_ma, man_mb, man_mh_to_a, man_mh_to_b)}

    def _mk_act_mig(src_pin: dict[str, Any], src_rcpt: dict[str, Any], dst_pin: dict[str, Any], dst_rcpt: dict[str, Any], pos: int, tag_m: str) -> dict[str, Any]:
        mid = _h32(f"d22-mid-{tag_m}")
        inv_m = {"holder_name": "id/alice", "items": [], "label": "work", "migration_id": mid, "service_type": "mail"}
        inv_sha = sl.sha256(sl.jcs_encode(inv_m)).hex()
        mig_doc = sl.sign_envelope(
            {
                "dest_executor": dst_pin, "genesis": GENESIS_MAIN, "holder": mh_pin, "inventory_sha256": inv_sha,
                "issued_at": now0 - 50, "journal_commitment": _h32(f"d22-jc-{tag_m}"), "journal_pos": pos,
                "label": "work", "migration_id": mid, "network": "main", "outstanding_exposure": [],
                "service_type": "mail", "source_executor": src_pin, "type": "seallink-migration/1",
            },
            [src_rcpt["sk"]],
        )
        fence_st = sl.sign_envelope(
            {
                "genesis": GENESIS_MAIN, "issuer": src_pin, "network": "main", "not_after": now0 + 600,
                "not_before": now0 - 100, "seq": 1, "statement_kind": "migration-fence",
                "subject": {
                    "dest_executor": dst_pin, "holder": mh_pin, "inventory_sha256": inv_sha,
                    "migration_id": mid, "predecessor_grant_seals": [],
                    "source_journal_commitment": _h32(f"d22-jc-{tag_m}"), "source_journal_pos": pos,
                },
                "type": "seallink-statement/1",
            },
            [src_rcpt["sk"]],
        )
        accept_st = sl.sign_envelope(
            {
                "genesis": GENESIS_MAIN, "issuer": dst_pin, "network": "main", "not_after": now0 + 600,
                "not_before": now0 - 100, "seq": 1, "statement_kind": "migration-accept",
                "subject": {"holder": mh_pin, "inventory_sha256": inv_sha, "migration_id": mid, "source_executor": src_pin},
                "type": "seallink-statement/1",
            },
            [dst_rcpt["sk"]],
        )
        h_assent = sl.sign_envelope(
            {
                "expires_at": now0 + 600, "genesis": GENESIS_MAIN, "issued_at": now0 - 40, "network": "main",
                "nonce": _h32(f"d22-ha-{tag_m}"), "party_id": "holder", "party_name": "id/alice", "party_role": "holder",
                "target_id": sl.object_id(mig_doc["payload"]), "target_type": "seallink-migration/1", "type": "seallink-assent/1",
            },
            [fx_mig22["_keys"]["alice_gr"]["sk"]],
        )
        exp_doc = {"fencing_statement": fence_st, "inventory": inv_m, "source_journal_commitment": _h32(f"d22-jc-{tag_m}"), "source_journal_pos": pos}
        return {"accept": accept_st, "exp": exp_doc, "h_assent": h_assent, "mig": mig_doc}

    act_ba = _mk_act_mig(mb_pin, mb_rcpt, ma_pin, ma_rcpt, 5, "ba-act")  # pos=5 < seeded 20, distinct source_name id/host-b!
    act_ab_low = _mk_act_mig(ma_pin, ma_rcpt, mb_pin, mb_rcpt, 19, "ab-low")  # pos=19 < seeded 20, SAME source_name id/host-a!
    j_aba_seed = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [{
            "kind": "migration-applied",
            "body": {
                "holder_name": "id/alice", "inventory_sha256": _h32("d22-prev-inv"), "label": "work",
                "migration_id": _h32("d22-prev-mid"), "recorded_at": now0 - 100, "service_type": "mail",
                "source_journal_pos": 20, "source_name": "id/host-a",
            },
        }],
        "journal_id": _h32("d22-aba-j"),
    }
    add(
        "d22-fix19-migration-aba-activate-return-admit",
        ["SL-SERV-003"], "migration",
        {
            "chain": ch_aba_a, "dest_accept_stmt": act_ba["accept"], "export_bundle": act_ba["exp"],
            "holder_assent": act_ba["h_assent"], "journal": copy.deepcopy(j_aba_seed),
            "local_executor_pin": ma_pin, "manifests": mig22_mans, "migration": act_ba["mig"], "mode": "activate",
        },
        "ADMIT", None,
        "D22-FIX-19 (D22-B12): Full mode='activate' A->B->A return migration from distinct source_name 'id/host-b' at source_journal_pos=5 (< prior 'id/host-a' pos=20) ADMITS cleanly.",
        module="service-migration",
    )
    add(
        "d22-fix19-migration-same-source-lower-pos-activate-refuse",
        ["SL-SERV-003"], "migration",
        {
            "chain": ch_aba_b, "dest_accept_stmt": act_ab_low["accept"], "export_bundle": act_ab_low["exp"],
            "holder_assent": act_ab_low["h_assent"], "journal": copy.deepcopy(j_aba_seed),
            "local_executor_pin": mb_pin, "manifests": mig22_mans, "migration": act_ab_low["mig"], "mode": "activate",
        },
        "REFUSE", "SERVICE_MIGRATION_INVALID",
        "D22-FIX-19 (D22-B12): mode='activate' migration from SAME source_name 'id/host-a' at source_journal_pos=19 (< watermark 20) MUST refuse SERVICE_MIGRATION_INVALID.",
        module="service-migration",
    )

    # 4c. D22-M06: Honest different-seq reorg_prev_checkpoint non-closing control -> CHAIN_FRAME_INVALID with 0 closures!
    log_rp = _mk_4cp_log("d22-reorg-dseq", "notary", None)
    # Seed journal at orphaned seq=2, jump to seq=4, but pass reorg_prev_checkpoint=cp1 (seq=1 != ex_head.max_seq=2)!
    lh_rp_orph = {**copy.deepcopy(log_rp["lh_cp2"]), "block_hash": _h32("d22-rp-orphaned-blk")}
    add(
        "d22-fix19-reorg-prev-diff-seq-nonclosing-refuse",
        ["SL-CONT-012"], "multi_step_journal",
        {
            "journal": {
                "chain_scope": ["main", GENESIS_MAIN],
                "initial_entries": [{"kind": "log-head", "body": lh_rp_orph}],
                "journal_id": _h32("d22-rp-dseq-j"),
            },
            "steps": [{
                "chain": log_rp["chain"], "checkpoint": log_rp["cps"][3], "checkpoint_txid": log_rp["cp_txs"][3],
                "expect_closures_delta": 0, "expect_entries_delta": 0,
                "head_consistency_proof": log_rp["cons_2_to_4"], "head_inclusion_proof": log_rp["inc_2_in_4"],
                "kind": "log_checkpoint", "label": "reorg-prev-wrong-seq-nonclosing",
                "reorg_prev_checkpoint": log_rp["cps"][0], "reorg_prev_checkpoint_txid": log_rp["cp_txs"][0],
                "reorg_prev_checkpoints_proof": log_rp["inc_1_in_4"],
                "want_refusal": "CHAIN_FRAME_INVALID", "want_verdict": "REFUSE",
            }],
        },
        "ADMIT", None,
        "D22-FIX-19 (D22-M06): Orphaned reorg catch-up with different-seq reorg_prev_checkpoint (seq 1 != ex_head.max_seq 2) MUST refuse CHAIN_FRAME_INVALID with 0 closures (never falsely writing LOG_COMPROMISED!).",
    )
