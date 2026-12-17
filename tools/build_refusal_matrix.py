#!/usr/bin/env python3
"""
Executable 95/95 Refusal Code Coverage Matrix Builder for SealLink v1.0.

Builds `vectors/refusal-coverage-matrix.json`, where every single one of the 95
registered refusal codes in `registry/refusal-codes.json` has a concrete,
self-contained, Draft 2020-12 schema-valid (for all non-WIRE_* cases) executable
test case driven through `tools/seallink_verifier.py` and `tools/seallink_ref.py`
using derived ChainView history, witness inputs, and authoritative key binding.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

ROOT = Path(os.environ.get("SEALLINK_ROOT", str(Path(__file__).resolve().parent.parent))).resolve()
VERSION = "1.0.0-draft.29"
GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"seallink-matrix-hex:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"matrix:{label}")
    return {
        "sk": sk,
        "xonly": sl.xonly_pubkey(sk),
        "comp": sl.compressed_pubkey(sk),
    }


def sync_chain_tip(chain: dict[str, Any], height: int | None = None, tip_hash: str | None = None) -> dict[str, Any]:
    """Keep ChainViewSnapshot fields (tip_height, best_header_height, observation_bracket, comparison_peers) self-consistent (H-1)."""
    if height is not None:
        chain["tip_height"] = height
    if tip_hash is not None:
        chain["tip_hash"] = tip_hash
    h = chain["tip_height"]
    th = chain["tip_hash"]
    chain.setdefault("in_ibd", False)
    chain.setdefault("txindex", True)
    chain.setdefault("node_reachable", True)
    chain["best_header_height"] = h
    if "now" in chain:
        chain.setdefault("clock_watermark", int(chain["now"]) - 1000)
        chain.setdefault("tip_header_time", int(chain["now"]) - 10)
        chain.setdefault("tip_median_time_past", int(chain["tip_header_time"]) - 5)
        chain.setdefault("tip_first_sight", int(chain["now"]) - 5)
    chain["observation_bracket"] = {
        "consistent": True,
        "start": {"height": h, "hash": th},
        "end": {"height": h, "hash": th},
    }
    if isinstance(chain.get("blocks"), dict):
        for bk_p, bv_p in list(chain["blocks"].items()):
            if isinstance(bv_p, int) and not isinstance(bv_p, bool) and bv_p > h:
                del chain["blocks"][bk_p]
    peers = chain.get("comparison_peers")
    if isinstance(peers, list) and peers:
        for idx, p in enumerate(peers):
            if isinstance(p, dict):
                p.setdefault("id", f"peer-{idx + 1}")
                if p.get("healthy", True):
                    p["height"] = h
                    p["hash_at_tip"] = th
    else:
        chain["comparison_peers"] = [{"id": "peer-1", "healthy": True, "height": h, "hash_at_tip": th}]
    return chain


def _spk_hex(policy: dict[str, Any]) -> str:
    return sl.compile_script_policy(policy)[0].hex()


def encode_0c(binding_obj: dict[str, Any], *, loc_type: int = 0x00) -> bytes:
    """Encode a canonical 78-byte self-describing 0x0c NAME_BINDING OP_RETURN (D20-DEC-8)."""
    reg = binding_obj["registration"]
    return sl.encode_opreturn(0x0C, sl.object_id(binding_obj), loc_type, reg_txid_hex=reg["txid"], reg_vout=reg["vout"])


def attach_assent_anchors(
    chain: dict[str, Any],
    bundle: dict[str, Any],
    assents: list[dict[str, Any]],
    *,
    anchor_height: int = 749500,
    anchor_key: str = "assent_anchors",
    tag: str = "aa",
) -> dict[str, dict[str, str]]:
    """Anchor every assent envelope via confirmed 0x01 ANCHOR_OBJECT in chain['txs'] (with Profile-W funding + indexed vout 0) and populate bundle[anchor_key]."""
    anchors: dict[str, dict[str, str]] = {}
    txs = chain.setdefault("txs", {})
    aa_pol = {"kind": "key", "pk": _kp("assent-anchor-funder")["comp"]}
    aa_spk = _spk_hex(aa_pol)
    for a_env in assents:
        pid = a_env["payload"]["party_id"]
        caddr = sl.content_addr(a_env)
        txid = _h32(f"{tag}-{pid}-{caddr[:16]}")
        ftx = _h32(f"{tag}-fund-{pid}-{caddr[:16]}")
        opret_hex = sl.encode_opreturn(0x01, caddr).hex()
        txs[ftx] = {
            "confirmed_height": max(1, int(anchor_height) - 10),
            "outputs": {"0": {"script_pubkey_hex": aa_spk, "spent_by_txid": txid, "value_sat": 10000}},
        }
        txs[txid] = {
            "confirmed_height": int(anchor_height),
            "inputs": [make_policy_input(ftx, 0, aa_pol)],
            "outputs": {"0": {"script_pubkey_hex": opret_hex, "value_sat": 0}},
        }
        anchors[pid] = {"txid": txid}
    bundle[anchor_key] = anchors
    return anchors


def ensure_guardian_assent_anchors(
    origin_bundle: dict[str, Any],
    chain: dict[str, Any],
    *,
    preserve_missing_block_time_txids: set[str] | tuple[str, ...] = (),
) -> None:
    """D26-FORK-5 (H-XM-08): Idempotently anchor incoming guardian assents via confirmed 0x01 at <= h_init/h_app."""
    if not isinstance(origin_bundle, dict) or not isinstance(chain, dict):
        return
    if "guardian_assent_anchors" in origin_bundle:
        return
    g_assents = origin_bundle.get("guardian_assents")
    if not isinstance(g_assents, list) or not g_assents:
        return
    no_bt_set = set(preserve_missing_block_time_txids)
    txs = chain.setdefault("txs", {})
    rec_caddr_to_id: dict[str, str] = {}
    for g_rec in origin_bundle.get("guardian_records", []):
        if isinstance(g_rec, dict) and isinstance(g_rec.get("payload"), dict):
            try:
                rec_caddr_to_id[sl.content_addr(g_rec)] = sl.object_id(g_rec["payload"])
            except Exception:
                pass
    rec_h_by_id: dict[str, int] = {}
    for tx_id_k, tx_d in txs.items():
        if not isinstance(tx_d, dict):
            continue
        ch_t = tx_d.get("confirmed_height")
        if not isinstance(ch_t, int) or isinstance(ch_t, bool) or ch_t < 0:
            continue
        op_hexes: list[str] = []
        if isinstance(tx_d.get("opreturn_hex"), str):
            op_hexes.append(tx_d["opreturn_hex"])
        if isinstance(tx_d.get("outputs"), dict):
            for vo in tx_d["outputs"].values():
                if isinstance(vo, dict) and isinstance(vo.get("script_pubkey_hex"), str) and vo["script_pubkey_hex"].startswith("6a"):
                    op_hexes.append(vo["script_pubkey_hex"])
        if isinstance(tx_d.get("opreturns"), list):
            for oh in tx_d["opreturns"]:
                if isinstance(oh, str):
                    op_hexes.append(oh)
        for oh in op_hexes:
            try:
                dec = sl.decode_opreturn(bytes.fromhex(oh))
            except Exception:
                continue
            if dec.get("action") in ("0x12", "0x0d"):
                rid = rec_caddr_to_id.get(dec.get("commitment", ""))
                eff_h = max(1, ch_t - 1) if tx_id_k in no_bt_set else ch_t
                if rid is not None and (rid not in rec_h_by_id or eff_h < rec_h_by_id[rid]):
                    rec_h_by_id[rid] = eff_h
    orig_atx = origin_bundle.get("origin_anchor_txid")
    h_fb: int = max(1, int(chain.get("tip_height", 750000)) - 20)
    if isinstance(orig_atx, str) and isinstance(txs.get(orig_atx), dict):
        oh_i = txs[orig_atx].get("confirmed_height")
        if isinstance(oh_i, int) and not isinstance(oh_i, bool) and oh_i >= 1:
            h_fb = oh_i
    ga_pol = {"kind": "key", "pk": _kp("guardian-assent-anchor-funder")["comp"]}
    ga_spk = _spk_hex(ga_pol)
    blocks_map = chain.setdefault("blocks", {})
    h_to_bh: dict[int, str] = {}
    if isinstance(blocks_map, dict):
        for bhk, bhv in blocks_map.items():
            if isinstance(bhv, int) and not isinstance(bhv, bool) and bhv not in h_to_bh:
                h_to_bh[bhv] = bhk

    def _bh_for(h_val: int) -> str:
        if h_val not in h_to_bh:
            bh_new = _h32(f"ga-blk-{h_val}")
            h_to_bh[h_val] = bh_new
            if isinstance(blocks_map, dict):
                blocks_map[bh_new] = h_val
        return h_to_bh[h_val]

    anchors: dict[str, str] = {}
    for g_ass in g_assents:
        if not isinstance(g_ass, dict) or not isinstance(g_ass.get("payload"), dict):
            continue
        tid = g_ass["payload"].get("target_id")
        if not isinstance(tid, str) or len(tid) != 64:
            continue
        try:
            caddr = sl.content_addr(g_ass)
        except Exception:
            continue
        h_anc = rec_h_by_id.get(tid, h_fb)
        h_fund = max(1, int(h_anc) - 1)
        anc_txid = _h32(f"ga-anc-{tid[:16]}-{caddr[:16]}")
        fund_txid = _h32(f"ga-fund-{tid[:16]}-{caddr[:16]}")
        opret_hex = sl.encode_opreturn(0x01, caddr).hex()
        if fund_txid not in txs:
            txs[fund_txid] = {
                "block_hash": _bh_for(h_fund),
                "confirmed_height": h_fund,
                "outputs": {"0": {"script_pubkey_hex": ga_spk, "spent_by_txid": anc_txid, "value_sat": 10000}},
            }
        if anc_txid not in txs:
            bt_map_ga = chain.get("block_times", {})
            anc_bt_val = bt_map_ga.get(str(int(h_anc))) if isinstance(bt_map_ga, dict) else None
            if not isinstance(anc_bt_val, int) or isinstance(anc_bt_val, bool):
                tip_h_ga = int(chain.get("tip_height", 750100)) if isinstance(chain.get("tip_height"), int) else 750100
                tip_mtp_ga = int(chain.get("tip_median_time_past", 1795219995)) if isinstance(chain.get("tip_median_time_past"), int) else 1795219995
                anc_bt_val = max(0, tip_mtp_ga - max(0, tip_h_ga - int(h_anc)))
            txs[anc_txid] = {
                "block_hash": _bh_for(int(h_anc)),
                "block_time": anc_bt_val,
                "confirmed_height": int(h_anc),
                "inputs": [make_policy_input(fund_txid, 0, ga_pol)],
                "outputs": {"0": {"script_pubkey_hex": opret_hex, "value_sat": 0}},
            }
        anchors[tid] = anc_txid
    if anchors:
        origin_bundle["guardian_assent_anchors"] = anchors


def ensure_guardian_assent_anchors_in_inputs(
    inputs: dict[str, Any],
    *,
    preserve_missing_block_time_txids: set[str] | tuple[str, ...] = (),
) -> None:
    """Recursively ensure guardian_assent_anchors across all (origin_bundle, chain) pairs in a conformance case."""
    if not isinstance(inputs, dict):
        return

    def _visit(container: dict[str, Any], chain_d: dict[str, Any] | None) -> None:
        if not isinstance(container, dict) or not isinstance(chain_d, dict):
            return
        for bk in ("origin_bundle", "issuer_origin_bundle", "recipient_origin_bundle", "subject_origin_bundle"):
            ob_v = container.get(bk)
            if isinstance(ob_v, dict):
                ensure_guardian_assent_anchors(ob_v, chain_d, preserve_missing_block_time_txids=preserve_missing_block_time_txids)
        ob_map = container.get("origin_bundles_by_oid")
        if isinstance(ob_map, dict):
            for ob_v in ob_map.values():
                if isinstance(ob_v, dict):
                    ensure_guardian_assent_anchors(ob_v, chain_d, preserve_missing_block_time_txids=preserve_missing_block_time_txids)
        for sub_k in ("bundle", "export_bundle", "peer_ctx"):
            sub_v = container.get(sub_k)
            if isinstance(sub_v, dict):
                _visit(sub_v, chain_d)

    top_ch = inputs.get("chain") if isinstance(inputs.get("chain"), dict) else None
    _visit(inputs, top_ch)
    for list_k in ("steps", "pre_restart_steps", "post_restart_steps"):
        items = inputs.get(list_k)
        if isinstance(items, list):
            for st_item in items:
                if isinstance(st_item, dict):
                    st_ch = st_item.get("chain") if isinstance(st_item.get("chain"), dict) else top_ch
                    _visit(st_item, st_ch)


def _policy_witness_for_spk(policy: dict[str, Any], *, sighash: int = 0x01) -> list[str] | None:
    """Build a valid prevout-bound Profile W witness stack for a known ScriptPolicy (incl. NULLDUMMY for CHECKMULTISIG)."""
    sig_hex = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + f"{sighash:02x}"
    kind = policy.get("kind")
    if kind == "key" and isinstance(policy.get("pk"), str):
        return [sig_hex, policy["pk"]]
    if kind == "multisig":
        _, ws = sl.compile_script_policy(policy)
        if ws is None:
            return None
        m = int(policy["m"])
        return [""] + ([sig_hex] * m) + [ws.hex()]
    if kind == "branch":
        _, ws = sl.compile_script_policy(policy)
        if ws is None:
            return None
        tmpl = policy.get("template")
        keys = policy.get("keys", {})
        if tmpl == "either_of_2":
            a_spec, b_spec = keys.get("a"), keys.get("b")
            if isinstance(a_spec, str) and isinstance(b_spec, str):
                return ["", sig_hex, ws.hex()]
            if isinstance(a_spec, dict):
                return [""] + ([sig_hex] * int(a_spec["m"])) + ["01", ws.hex()]
            return [sig_hex, "01", ws.hex()]
        if tmpl == "both_of_2":
            a_spec, b_spec = keys.get("a"), keys.get("b")
            if isinstance(a_spec, str) and isinstance(b_spec, str):
                return ["", sig_hex, sig_hex, ws.hex()]
            b_part = ([""] + ([sig_hex] * int(b_spec["m"]))) if isinstance(b_spec, dict) else [sig_hex]
            a_part = ([""] + ([sig_hex] * int(a_spec["m"]))) if isinstance(a_spec, dict) else [sig_hex]
            return b_part + a_part + [ws.hex()]
        if tmpl == "single_use_1_of_2":
            return [sig_hex, "01", ws.hex()]
        if tmpl == "guardian_slot_pending":
            disp = keys.get("disposer")
            if isinstance(disp, dict):
                return [""] + ([sig_hex] * int(disp["m"])) + ["01", ws.hex()]
            return [sig_hex, "01", ws.hex()]
        if tmpl == "arbiter_or_both":
            return ["", sig_hex, sig_hex, "01", ws.hex()]
    return None


def _collect_fixture_policies_and_blocks(
    obj: Any,
    pols: dict[str, dict[str, Any]],
    pinned_bhs: set[str],
    pinned_ops: set[tuple[str, int]] | None = None,
    pinned_txids: set[str] | None = None,
    _depth: int = 0,
) -> None:
    """Recursively collect ScriptPolicy preimages, pinned block hashes, and wire-referenced outpoints/txids from fixture inputs."""
    if _depth > 20:
        return
    if isinstance(obj, list):
        for it in obj:
            _collect_fixture_policies_and_blocks(it, pols, pinned_bhs, pinned_ops, pinned_txids, _depth + 1)
    elif isinstance(obj, dict):
        if obj.get("kind") in ("key", "multisig", "branch"):
            try:
                pols[_spk_hex(obj)] = obj
            except Exception:
                pass
        if pinned_ops is not None:
            t_op = obj.get("txid")
            v_op = obj.get("vout")
            if isinstance(t_op, str) and len(t_op) == 64 and isinstance(v_op, int) and not isinstance(v_op, bool):
                pinned_ops.add((t_op, v_op))
            if isinstance(t_op, str) and len(t_op) == 64 and isinstance(obj.get("first"), int) and isinstance(obj.get("count"), int):
                for vv in range(obj["first"], obj["first"] + min(obj["count"], 64)):
                    pinned_ops.add((t_op, vv))
            st_op = obj.get("stop_txid")
            if isinstance(st_op, str) and len(st_op) == 64 and isinstance(obj.get("stop_first"), int) and isinstance(obj.get("count"), int):
                for vv in range(obj["stop_first"], obj["stop_first"] + min(obj["count"], 64)):
                    pinned_ops.add((st_op, vv))
        if pinned_txids is not None:
            for tk in (
                "issuance_txid", "origin_anchor_txid", "name_binding_txid", "anchor_txid", "use_txid",
                "checkpoint_txid", "head_checkpoint_txid", "prev_checkpoint_txid", "reorg_prev_checkpoint_txid",
                "spend_txid", "contract_anchor_txid", "assent_anchor_txid", "cp_a_txid", "cp_b_txid",
                "cp_next_txid", "cp_prev_txid", "release_anchor_txid", "release_checkpoint_txid",
                "release_head_checkpoint_txid", "txid",
            ):
                tv = obj.get(tk)
                if isinstance(tv, str) and len(tv) == 64:
                    pinned_txids.add(tv)
        for bk in ("recent_block", "block_hash"):
            bv = obj.get(bk)
            if isinstance(bv, str) and len(bv) == 64:
                pinned_bhs.add(bv)
        for k, v in obj.items():
            if k == "chain":
                continue
            _collect_fixture_policies_and_blocks(v, pols, pinned_bhs, pinned_ops, pinned_txids, _depth + 1)


def normalize_chain_fixture(
    chain: dict[str, Any],
    *,
    preserve_orphan_txids: set[str] | tuple[str, ...] = (),
    preserve_missing_block_time_txids: set[str] | tuple[str, ...] = (),
    preserve_bad_witness_txids: set[str] | tuple[str, ...] = (),
    extra_policies: list[dict[str, Any]] | None = None,
    wire_context: Any = None,
    upgrade_witness_w: bool = True,
    strip_bare_opreturn: bool = False,
    materialize_opreturn: bool = True,
    preserve_blocks_integrity: bool = False,
) -> dict[str, Any]:
    """Deterministically enforce physically mineable single-chain UTXO & block invariants (D18-DEC-4, D19-DEC-10A):
    1. 1-to-1 unique active-chain `blocks` heights & `tip_hash`/`tip_height` agreement;
    2. Single deterministic MTP (`block_time`) per height across `block_times`, `txs`, `names`, `name_registrations`;
    3. Unique confirmed funding outpoints (<=1 confirmed spender per `(txid, vout)`), `funding_h < spend_h`,
       full Witness Profile `W` inputs, NULLDUMMY on `both_of_2`/`either_of_2`, and strict `prevout_script_pubkey_hex`;
    4. Consistent confirming block & `scriptPubKey` between `txs` and `names`/`name_registrations`;
    5. Indexed zero-value `outputs[]` replacing bare `opreturn_hex` on positive ADMIT fixtures.
    Preserves intentional orphan, missing-block_time, bad-witness, or malformed-blocks negative fixtures.
    """
    if not isinstance(chain, dict):
        return chain
    chain.pop("registered_bindings", None)
    orphans = set(preserve_orphan_txids)
    no_bt = set(preserve_missing_block_time_txids)
    bad_wit = set(preserve_bad_witness_txids)

    pol_by_spk: dict[str, dict[str, Any]] = {}
    pinned_bhs: set[str] = set()
    pinned_ops: set[tuple[str, int]] = set()
    pinned_txids: set[str] = set()

    def _reg_pol(pol: Any) -> None:
        if isinstance(pol, dict) and pol.get("kind") in ("key", "multisig", "branch"):
            try:
                pol_by_spk[_spk_hex(pol)] = pol
            except Exception:
                pass

    for ep in (extra_policies or []):
        _reg_pol(ep)
    if wire_context is not None:
        _collect_fixture_policies_and_blocks(wire_context, pol_by_spk, pinned_bhs, pinned_ops, pinned_txids)

    blocks = chain.get("blocks")
    if not isinstance(blocks, dict):
        blocks = {}
        chain["blocks"] = blocks
    tip_h_raw = chain.get("tip_height")
    tip_hash_raw = chain.get("tip_hash")
    tip_h = int(tip_h_raw) if (isinstance(tip_h_raw, int) and not isinstance(tip_h_raw, bool)) else 750010
    tip_t = (
        int(chain["tip_header_time"])
        if isinstance(chain.get("tip_header_time"), int) and not isinstance(chain.get("tip_header_time"), bool)
        else (int(chain["now"]) if isinstance(chain.get("now"), int) and not isinstance(chain.get("now"), bool) else 1795220000)
    )
    tip_mtp_raw = chain.get("tip_median_time_past")
    tip_mtp = (
        int(tip_mtp_raw)
        if isinstance(tip_mtp_raw, int) and not isinstance(tip_mtp_raw, bool)
        else tip_t
    )
    now_raw = chain.get("now")
    now_int = int(now_raw) if (isinstance(now_raw, int) and not isinstance(now_raw, bool)) else None
    # D21-FIX-20 (R20-5 H-16): On positive snapshots, enforce best_header_height >= tip_height,
    # strip block_times keys above tip_height, and enforce tip_median_time_past <= tip_header_time!
    if strip_bare_opreturn and not preserve_blocks_integrity:
        bhh_raw = chain.get("best_header_height")
        if isinstance(bhh_raw, int) and not isinstance(bhh_raw, bool) and bhh_raw < tip_h:
            chain["best_header_height"] = tip_h
        if tip_mtp > tip_t:
            tip_mtp = tip_t
            chain["tip_median_time_past"] = tip_mtp

    # Single canonical BIP-113 physically realizable MTP(11) per height anchored at pinned heights & (tip_h, tip_mtp) (D20-FIX-19 / D21-FIX-20)
    mtp_by_h: dict[int, int] = {}
    pinned_mtp: dict[int, int] = {}
    explicit_bt_heights: set[int] = set()
    raw_btimes = chain.get("block_times")
    if isinstance(raw_btimes, dict):
        for hk_bt in list(raw_btimes.keys()):
            hv_bt = raw_btimes[hk_bt]
            if isinstance(hv_bt, int) and not isinstance(hv_bt, bool):
                try:
                    hi_k = int(hk_bt)
                    if strip_bare_opreturn and not preserve_blocks_integrity and hi_k > tip_h:
                        raw_btimes.pop(hk_bt, None)
                        continue
                    pinned_mtp[hi_k] = hv_bt
                    explicit_bt_heights.add(hi_k)
                except ValueError:
                    pass

    def _collect_pinned_bt(rec: Any) -> None:
        if not isinstance(rec, dict):
            return
        ch_r = rec.get("confirmed_height")
        bt_r = rec.get("block_time")
        if (
            isinstance(ch_r, int) and not isinstance(ch_r, bool) and ch_r >= 0
            and isinstance(bt_r, int) and not isinstance(bt_r, bool) and bt_r >= 0
        ):
            if strip_bare_opreturn and ch_r > tip_h:
                return
            if ch_r not in pinned_mtp:
                # Treat non-default explicit block_time values as pinned (ignore synthetic 1795220000 / tip_t / tip_mtp defaults on lower heights)
                is_default_stub = (bt_r in (1795220000, tip_t, tip_mtp)) and (ch_r < tip_h)
                if not is_default_stub:
                    pinned_mtp[ch_r] = bt_r

    if isinstance(chain.get("names"), dict):
        for _nr in chain["names"].values():
            if isinstance(_nr, dict):
                for _u in _nr.get("updates", []):
                    _collect_pinned_bt(_u)
    if isinstance(chain.get("name_registrations"), dict):
        for _ll in chain["name_registrations"].values():
            if isinstance(_ll, list):
                for _nr in _ll:
                    if isinstance(_nr, dict):
                        for _u in _nr.get("updates", []):
                            _collect_pinned_bt(_u)
    if isinstance(chain.get("txs"), dict):
        for _txr in chain["txs"].values():
            _collect_pinned_bt(_txr)

    # Pin tip_h when tip_median_time_past is explicitly non-default (e.g. 0, 1795219900, 1999999999, 2000000600)
    max_earlier_pinned = max((v for k, v in pinned_mtp.items() if k <= tip_h), default=None)
    if isinstance(tip_mtp_raw, int) and not isinstance(tip_mtp_raw, bool):
        if strip_bare_opreturn and not preserve_blocks_integrity and tip_mtp == 1795220000 and max_earlier_pinned is not None and max_earlier_pinned > tip_mtp:
            tip_mtp = max_earlier_pinned
            chain["tip_median_time_past"] = tip_mtp
            if tip_mtp > tip_t and (now_int is None or tip_mtp <= now_int + 600):
                tip_t = tip_mtp
                chain["tip_header_time"] = tip_t
            pinned_mtp[tip_h] = tip_mtp
        elif tip_h not in pinned_mtp and (tip_mtp != 1795220000 or max_earlier_pinned is None or max_earlier_pinned <= tip_mtp):
            pinned_mtp[tip_h] = tip_mtp
    # D21-FIX-20 / D23-FIX-10 (R22-7 H1): On all non-exempt snapshots (positive AND negative, except base-fixture helpers with materialize_opreturn=False),
    # ensure pinned_mtp satisfies BIP-113 MTP(11) lower bound: MTP(h2) - MTP(h1) >= floor((h2 - h1)/6) AND MTP(h) < tip_header_time for all h < tip_h!
    if (strip_bare_opreturn or materialize_opreturn) and not preserve_blocks_integrity:
        # Drop non-explicit stub timestamps on lower heights that would stall against tip_mtp or equal/exceed tip_header_time
        for _pk in list(pinned_mtp.keys()):
            if _pk < tip_h and _pk not in explicit_bt_heights:
                if pinned_mtp[_pk] >= tip_t or (tip_mtp - pinned_mtp[_pk]) < ((tip_h - _pk) // 6):
                    pinned_mtp.pop(_pk, None)
        _p_keys = sorted(pinned_mtp.keys())
        # First pass forward: drop non-explicit heights violating floor((h2-h1)/6) against an earlier explicit height
        if len(_p_keys) >= 2:
            cleaned_p: dict[int, int] = {}
            for _pk in _p_keys:
                _pv = pinned_mtp[_pk]
                if _pk < tip_h and _pv >= tip_t:
                    _pv = tip_t - max(1, (tip_h - _pk) // 6 + 1)
                if cleaned_p:
                    _prev_h = max(cleaned_p.keys())
                    _prev_t = cleaned_p[_prev_h]
                    _min_gap = (_pk - _prev_h) // 6
                    if _pv < _prev_t + _min_gap:
                        if _pk == tip_h:
                            # Prefer pulling non-explicit earlier heights down; if earlier was explicit, check if tip_mtp can advance
                            _req_tip = _prev_t + _min_gap
                            if strip_bare_opreturn and (now_int is None or _req_tip <= now_int + 600):
                                _pv = _req_tip
                                tip_mtp = _pv
                                chain["tip_median_time_past"] = tip_mtp
                                if tip_t < tip_mtp:
                                    tip_t = tip_mtp
                                    chain["tip_header_time"] = tip_t
                            else:
                                # Re-anchor earlier explicit height to satisfy MTP(11) cleanly below tip_mtp
                                _pv = tip_mtp
                                for _eh in list(cleaned_p.keys()):
                                    _max_eh_t = min(tip_t - 1, tip_mtp - ((tip_h - _eh) // 6) - (1 if tip_mtp == tip_t else 0))
                                    if cleaned_p[_eh] > _max_eh_t:
                                        cleaned_p[_eh] = max(0, _max_eh_t)
                        elif _pk not in explicit_bt_heights:
                            continue
                        else:
                            _pv = _prev_t + _min_gap
                cleaned_p[_pk] = _pv
            pinned_mtp = cleaned_p
        # Final backward pass: guarantee every h1 < h2 in pinned_mtp satisfies MTP(h2) - MTP(h1) >= (h2 - h1)//6 and h < tip_h => MTP(h) < tip_t
        _p_keys_rev = sorted(pinned_mtp.keys(), reverse=True)
        for _idx_r in range(1, len(_p_keys_rev)):
            _h_hi = _p_keys_rev[_idx_r - 1]
            _h_lo = _p_keys_rev[_idx_r]
            _cap_lo = pinned_mtp[_h_hi] - ((_h_hi - _h_lo) // 6)
            if _h_lo < tip_h:
                _cap_lo = min(_cap_lo, tip_t - 1)
            if pinned_mtp[_h_lo] > _cap_lo:
                pinned_mtp[_h_lo] = max(0, _cap_lo)
        if strip_bare_opreturn and tip_h in pinned_mtp and isinstance(tip_mtp_raw, int) and not isinstance(tip_mtp_raw, bool):
            if tip_mtp != pinned_mtp[tip_h]:
                tip_mtp = pinned_mtp[tip_h]
                chain["tip_median_time_past"] = tip_mtp
            if tip_t < tip_mtp:
                tip_t = tip_mtp
                chain["tip_header_time"] = tip_t

    _sorted_pinned = sorted(pinned_mtp.items())
    _base_default_t = min(tip_mtp, 1795220000) if tip_mtp > 0 else 0

    def _canonical_mtp(ch: int, existing_bt: Any = None) -> int:
        if ch in mtp_by_h:
            return mtp_by_h[ch]
        if ch in pinned_mtp:
            mtp_by_h[ch] = pinned_mtp[ch]
            return pinned_mtp[ch]
        if preserve_blocks_integrity and isinstance(existing_bt, int) and not isinstance(existing_bt, bool) and existing_bt >= 0:
            if not (ch < tip_h and tip_mtp < tip_t and existing_bt == tip_t and ch not in explicit_bt_heights):
                mtp_by_h[ch] = existing_bt
                return existing_bt
        prev_p: tuple[int, int] | None = None
        next_p: tuple[int, int] | None = None
        for ph, pt in _sorted_pinned:
            if ph <= ch:
                prev_p = (ph, pt)
            if ph >= ch and next_p is None:
                next_p = (ph, pt)
                break
        # D26-FIX-18 (R25-3 L1): Synthesize physically realizable increasing MTP(11) for unpinned
        # newly generated heights even when preserve_blocks_integrity=True (preventing 10-block
        # constant MTP plateaus on ancestor funding stubs while keeping explicit existing_bt intact
        # and skipping tip_t clamping on intentionally stale chain_obs snapshots).
        if prev_p is not None and next_p is not None and next_p[0] > prev_p[0]:
            ph_lo, pt_lo = prev_p
            ph_hi, pt_hi = next_p
            if pt_hi - pt_lo >= (ph_hi - ph_lo) // 6:
                calc = pt_lo + ((pt_hi - pt_lo) * (ch - ph_lo)) // (ph_hi - ph_lo)
                # Ensure exact BIP-113 lower bound against BOTH endpoints
                lo_b = pt_lo + ((ch - ph_lo) // 6)
                hi_b = pt_hi - ((ph_hi - ch) // 6)
                if calc < lo_b:
                    calc = lo_b
                if calc > hi_b:
                    calc = hi_b
            else:
                calc = max(pt_lo, min(pt_hi, _base_default_t))
        elif next_p is not None:
            ph_hi, pt_hi = next_p
            # 1 second/block strictly satisfies MTP(h2)-MTP(h1) >= floor((h2-h1)/6) AND MTP(h) < tip_header_time!
            calc = pt_hi - (ph_hi - ch)
        elif prev_p is not None:
            ph_lo, pt_lo = prev_p
            calc = pt_lo + (ch - ph_lo)
        else:
            calc = _base_default_t - max(0, tip_h - ch)
        if not preserve_blocks_integrity and ch < tip_h and calc >= tip_t:
            calc = tip_t - 1
        calc = max(0, calc)
        mtp_by_h[ch] = calc
        return calc

    height_to_bh: dict[int, str] = {}
    used_bhs: set[str] = set()
    if not preserve_blocks_integrity:
        # Priority 1: tip_hash for tip_height (strict bijection: neither height nor block_hash may repeat!)
        if isinstance(tip_hash_raw, str) and len(tip_hash_raw) == 64 and isinstance(tip_h_raw, int) and not isinstance(tip_h_raw, bool):
            height_to_bh[tip_h] = tip_hash_raw
            used_bhs.add(tip_hash_raw)
        # Priority 2: pinned block hashes (recent_block / log-head block_hash) already in blocks
        for bh_k, bh_v in list(blocks.items()):
            if isinstance(bh_k, str) and len(bh_k) == 64 and isinstance(bh_v, int) and not isinstance(bh_v, bool):
                if strip_bare_opreturn and bh_v > tip_h:
                    continue
                if bh_k in pinned_bhs and bh_v not in height_to_bh and bh_k not in used_bhs:
                    height_to_bh[bh_v] = bh_k
                    used_bhs.add(bh_k)
        # Priority 3: non-auto-generated block hashes already in blocks
        for bh_k, bh_v in list(blocks.items()):
            if isinstance(bh_k, str) and len(bh_k) == 64 and isinstance(bh_v, int) and not isinstance(bh_v, bool):
                if strip_bare_opreturn and bh_v > tip_h:
                    continue
                if bh_v not in height_to_bh and bh_k not in used_bhs and bh_k != _h32(f"fixture-blk-h-{bh_v}"):
                    height_to_bh[bh_v] = bh_k
                    used_bhs.add(bh_k)
        # Priority 4: any remaining existing block hashes
        for bh_k, bh_v in list(blocks.items()):
            if isinstance(bh_k, str) and len(bh_k) == 64 and isinstance(bh_v, int) and not isinstance(bh_v, bool):
                if strip_bare_opreturn and bh_v > tip_h:
                    continue
                if bh_v not in height_to_bh and bh_k not in used_bhs:
                    height_to_bh[bh_v] = bh_k
                    used_bhs.add(bh_k)
        # Rebuild 1-to-1 blocks map
        blocks.clear()
        for h_k, bh_v in sorted(height_to_bh.items()):
            blocks[bh_v] = h_k
        # Keep observation_bracket synchronized to tip on positive fixtures (R19-1 BLOCKER #1)
        if strip_bare_opreturn and isinstance(tip_hash_raw, str) and len(tip_hash_raw) == 64 and isinstance(tip_h_raw, int) and not isinstance(tip_h_raw, bool):
            ob_cur = chain.get("observation_bracket")
            if isinstance(ob_cur, dict) and ob_cur.get("consistent") is True:
                ob_cur["start"] = {"height": tip_h, "hash": tip_hash_raw}
                ob_cur["end"] = {"height": tip_h, "hash": tip_hash_raw}
    else:
        for bh_k, bh_v in list(blocks.items()):
            if isinstance(bh_k, str) and isinstance(bh_v, int) and not isinstance(bh_v, bool):
                height_to_bh.setdefault(bh_v, bh_k)

    def _bind_block(rec: dict[str, Any], txid_key: str) -> None:
        ch = rec.get("confirmed_height")
        if not isinstance(ch, int) or isinstance(ch, bool) or ch < 0:
            return
        if txid_key not in orphans:
            bh = rec.get("block_hash")
            if not preserve_blocks_integrity:
                canon = height_to_bh.get(ch)
                if canon is None:
                    if isinstance(bh, str) and len(bh) == 64 and bh not in blocks:
                        canon = bh
                    else:
                        canon = _h32(f"fixture-blk-h-{ch}")
                    height_to_bh[ch] = canon
                    blocks[canon] = ch
                rec["block_hash"] = canon
            else:
                if isinstance(bh, str) and len(bh) == 64:
                    if bh not in blocks:
                        blocks[bh] = ch
                        height_to_bh.setdefault(ch, bh)
                else:
                    bh_new = height_to_bh.get(ch)
                    if bh_new is None:
                        bh_new = _h32(f"fixture-blk-h-{ch}")
                        height_to_bh[ch] = bh_new
                        blocks[bh_new] = ch
                    rec["block_hash"] = bh_new
        if txid_key not in no_bt:
            if (strip_bare_opreturn or materialize_opreturn) and not preserve_blocks_integrity:
                rec["block_time"] = _canonical_mtp(ch, rec.get("block_time"))
            elif "block_time" not in rec:
                rec["block_time"] = _canonical_mtp(ch)

    name_upd_info: dict[str, dict[str, Any]] = {}
    name_lineage_txids: dict[str, set[str]] = {}

    def _scan_name_rec(nrec: dict[str, Any]) -> None:
        _reg_pol(nrec.get("owner_policy"))
        rec_tids: set[str] = set()
        for u in nrec.get("updates", []):
            if isinstance(u, dict):
                _reg_pol(u.get("owner_policy"))
                # Legacy builders use one sighash flag for the whole generated
                # multisig witness. Publish one byte per signature in the witness.
                pi = u.get("prev_input")
                if isinstance(pi, dict) and isinstance(pi.get("witness_policy"), dict):
                    policy = pi["witness_policy"]
                    flags = pi.get("sighash_bytes")
                    if policy.get("kind") == "multisig" and isinstance(flags, list) and len(flags) == 1:
                        pi["sighash_bytes"] = flags * policy["m"]
                utid = str(u.get("txid", ""))
                _bind_block(u, utid)
                if len(utid) == 64 and isinstance(u.get("vout"), int):
                    pinned_ops.add((utid, int(u["vout"])))
                    pinned_txids.add(utid)
                    name_upd_info[utid] = u
                    rec_tids.add(utid)
        for utid in rec_tids:
            name_lineage_txids[utid] = rec_tids

    names = chain.get("names")
    if isinstance(names, dict):
        for nrec in names.values():
            if isinstance(nrec, dict):
                _scan_name_rec(nrec)

    nregs = chain.get("name_registrations")
    if isinstance(nregs, dict):
        for lin_list in nregs.values():
            if isinstance(lin_list, list):
                for nrec in lin_list:
                    if isinstance(nrec, dict):
                        _scan_name_rec(nrec)

    txs = chain.get("txs")
    if isinstance(txs, dict):
        default_pk = sv._DEFAULT_SEGWIT_PK_HEX
        default_spk = _spk_hex({"kind": "key", "pk": default_pk})
        legacy_fund_txid = _h32("fixture-default-funder")

        # Map spent_by_txid -> list of (prev_txid, prev_vout, pspk) so missing inputs on seal-spenders get linked cleanly
        spent_by_map: dict[str, list[tuple[str, int, str]]] = {}
        conf_heights: list[int] = []
        for txid_k, tx in list(txs.items()):
            if not isinstance(tx, dict):
                continue
            ch_v = tx.get("confirmed_height")
            if isinstance(ch_v, int) and not isinstance(ch_v, bool) and ch_v > 0:
                conf_heights.append(ch_v)
            for vk, ov in (tx.get("outputs") or {}).items():
                if isinstance(ov, dict) and isinstance(ov.get("spent_by_txid"), str):
                    try:
                        vi = int(vk)
                    except ValueError:
                        continue
                    spent_by_map.setdefault(ov["spent_by_txid"], []).append((str(txid_k), vi, str(ov.get("script_pubkey_hex", ""))))

        min_conf_h = min(conf_heights) if conf_heights else 748000
        default_fund_h = max(101, min_conf_h - 10) if min_conf_h > 111 else max(1, min_conf_h - 10)
        new_stubs: dict[str, dict[str, Any]] = {}

        def _ensure_funding_stub(ptx_id: str, pvout: int, spk_h: str, before_h: int, *, spender_txid: str | None = None) -> None:
            if ptx_id in txs:
                return
            nu_s = name_upd_info.get(ptx_id)
            if isinstance(nu_s, dict) and isinstance(nu_s.get("confirmed_height"), int):
                fh = int(nu_s["confirmed_height"])
            else:
                fh = max(101, min(default_fund_h, before_h - 1)) if before_h > 101 else (max(1, before_h - 1) if before_h > 1 else 0)
            st = new_stubs.get(ptx_id)
            if st is None:
                st = {"confirmed_height": fh, "outputs": {}}
                if isinstance(nu_s, dict):
                    if isinstance(nu_s.get("block_hash"), str):
                        st["block_hash"] = nu_s["block_hash"]
                    if isinstance(nu_s.get("block_time"), int):
                        st["block_time"] = nu_s["block_time"]
                new_stubs[ptx_id] = st
            else:
                if nu_s is None and before_h > 1 and st["confirmed_height"] >= before_h:
                    st["confirmed_height"] = max(101, before_h - 1) if before_h > 101 else max(1, before_h - 1)
            eff_spk = spk_h or default_spk
            if isinstance(nu_s, dict) and str(pvout) == str(nu_s.get("vout", 0)) and isinstance(nu_s.get("output_script_hex"), str):
                eff_spk = nu_s["output_script_hex"]
            out_e: dict[str, Any] = {"script_pubkey_hex": eff_spk, "value_sat": 10000000}
            if spender_txid is not None:
                out_e["spent_by_txid"] = spender_txid
            st["outputs"].setdefault(str(pvout), out_e)

        for txid_k in sorted(txs.keys()):
            tx = txs[txid_k]
            if not isinstance(tx, dict):
                continue
            # Sync confirming block & scriptPubKey with matching name update on positive fixtures
            if strip_bare_opreturn and not preserve_blocks_integrity and str(txid_k) not in orphans and txid_k in name_upd_info:
                nu = name_upd_info[txid_k]
                if isinstance(nu.get("confirmed_height"), int):
                    tx["confirmed_height"] = nu["confirmed_height"]
                if isinstance(nu.get("block_hash"), str):
                    tx["block_hash"] = nu["block_hash"]
                if isinstance(nu.get("block_time"), int):
                    tx["block_time"] = nu["block_time"]
                nu_v = str(nu.get("vout", 0))
                if isinstance(nu.get("output_script_hex"), str) and isinstance(tx.get("outputs"), dict) and nu_v in tx["outputs"] and str(txid_k) not in bad_wit:
                    tx["outputs"][nu_v]["script_pubkey_hex"] = nu["output_script_hex"]

            tx_h = tx.get("confirmed_height")
            tx_h_int = int(tx_h) if (isinstance(tx_h, int) and not isinstance(tx_h, bool)) else tip_h
            if str(txid_k) not in bad_wit and upgrade_witness_w:
                inps = tx.get("inputs")
                if not isinstance(inps, list) or len(inps) == 0:
                    # Only attach Profile-W inputs to confirmed anchor/seal/spend txs (never pure funding stubs or height-0 coinbase txs!)
                    if txid_k != legacy_fund_txid and tx_h_int > 0 and (
                        "opreturn_hex" in tx
                        or "opreturns" in tx
                        or bool(tx.get("outputs"))
                        or str(txid_k) in spent_by_map
                    ):
                        linked_inps: list[dict[str, Any]] = []
                        for p_tid, p_v, p_spk in spent_by_map.get(str(txid_k), []):
                            pol_p = pol_by_spk.get(p_spk)
                            if pol_p is not None:
                                w_p = _policy_witness_for_spk(pol_p)
                                if w_p is not None:
                                    linked_inps.append({
                                        "prev_txid": p_tid,
                                        "prev_vout": p_v,
                                        "prevout_script_pubkey_hex": p_spk,
                                        "script_sig_hex": "",
                                        "witness": w_p,
                                    })
                        if not linked_inps:
                            # D19-DEC-10A: Allocate a UNIQUE deterministic funding tx per spender (ZERO reused funder outpoints!)
                            uniq_f_txid = _h32(f"fixture-fund-{txid_k}")
                            _ensure_funding_stub(uniq_f_txid, 0, default_spk, tx_h_int, spender_txid=str(txid_k))
                            linked_inps.append(sv.make_segwit_input(uniq_f_txid, 0))
                        tx["inputs"] = linked_inps
                inps = tx.get("inputs")
                if isinstance(inps, list):
                    for inp in inps:
                        if not isinstance(inp, dict):
                            continue
                        ptx_id = inp.get("prev_txid")
                        pv = inp.get("prev_vout")
                        wit = inp.get("witness")
                        if not isinstance(ptx_id, str) or len(ptx_id) != 64 or not isinstance(pv, int) or isinstance(pv, bool):
                            continue
                        ptx = txs.get(ptx_id)
                        if ptx is None:
                            # Materialize confirmed funding prevout strictly < tx_h (D18-DEC-4, D19-DEC-10A!)
                            spk_stub = inp.get("prevout_script_pubkey_hex") if isinstance(inp.get("prevout_script_pubkey_hex"), str) else None
                            if not spk_stub and isinstance(wit, list) and len(wit) >= 2 and isinstance(wit[-1], str):
                                try:
                                    tb = bytes.fromhex(wit[-1])
                                    if len(wit) == 2 and len(tb) == 33 and tb[0] in (0x02, 0x03):
                                        spk_stub = (b"\x00\x14" + sl.hash160(tb)).hex()
                                    elif tb:
                                        spk_stub = (b"\x00\x20" + sl.sha256(tb)).hex()
                                except ValueError:
                                    pass
                            _ensure_funding_stub(ptx_id, pv, spk_stub or default_spk, tx_h_int, spender_txid=str(txid_k))
                        elif isinstance(ptx, dict):
                            pout = (ptx.get("outputs") or {}).get(str(pv))
                            if isinstance(pout, dict):
                                pspk = pout.get("script_pubkey_hex")
                                if isinstance(pspk, str):
                                    known_pol = pol_by_spk.get(pspk)
                                    # Fix both_of_2 missing NULLDUMMY on existing witness stacks
                                    if (
                                        isinstance(wit, list)
                                        and len(wit) == 3
                                        and known_pol is not None
                                        and known_pol.get("kind") == "branch"
                                        and known_pol.get("template") == "both_of_2"
                                        and isinstance(wit[0], str)
                                        and wit[0] != ""
                                    ):
                                        inp["witness"] = [""] + list(wit)
                                        wit = inp["witness"]
                                    # Fix 2-key either_of_2 reversed NULLDUMMY ([sig, "", ws] -> ["", sig, ws], D19-FIX-05!)
                                    if (
                                        isinstance(wit, list)
                                        and len(wit) == 3
                                        and known_pol is not None
                                        and known_pol.get("kind") == "branch"
                                        and known_pol.get("template") == "either_of_2"
                                        and isinstance(known_pol.get("keys", {}).get("a"), str)
                                        and isinstance(known_pol.get("keys", {}).get("b"), str)
                                        and wit[0] != ""
                                        and wit[1] == ""
                                    ):
                                        inp["witness"] = ["", wit[0], wit[2]]
                                        wit = inp["witness"]
                                    # Fix default synthetic witness when actual prevout SPK differs
                                    if (
                                        isinstance(wit, list)
                                        and len(wit) == 2
                                        and wit[1] == default_pk
                                        and isinstance(wit[0], str)
                                        and len(wit[0]) >= 2
                                        and pspk != default_spk
                                        and known_pol is not None
                                    ):
                                        try:
                                            sh_byte = int(wit[0][-2:], 16)
                                        except ValueError:
                                            sh_byte = 0x01
                                        new_wit = _policy_witness_for_spk(known_pol, sighash=sh_byte)
                                        if new_wit is not None:
                                            inp["witness"] = new_wit
                                            inp["prevout_script_pubkey_hex"] = pspk
                                    # Fix stale/mismatched inline prevout_script_pubkey_hex when prevout exists in txs
                                    if "prevout_script_pubkey_hex" in inp and inp["prevout_script_pubkey_hex"] != pspk:
                                        inp["prevout_script_pubkey_hex"] = pspk

            # Default BIP-68 version=2 on 0x0e guardian activation txs omitting explicit version (D19-FIX-17)
            if str(txid_k) not in bad_wit and upgrade_witness_w and "version" not in tx:
                _op_cands: list[str] = []
                if isinstance(tx.get("opreturn_hex"), str):
                    _op_cands.append(tx["opreturn_hex"])
                for ov in (tx.get("outputs") or {}).values():
                    if isinstance(ov, dict) and isinstance(ov.get("script_pubkey_hex"), str):
                        _op_cands.append(ov["script_pubkey_hex"])
                for _op_chk in _op_cands:
                    try:
                        _ob = bytes.fromhex(_op_chk)
                        if sl.is_slnk_opreturn(_ob) and sl.decode_opreturn(_ob).get("action") == "0x0e":
                            tx["version"] = 2
                            break
                    except ValueError:
                        pass

            # D21-FIX-17 + D22-FIX-17: Systematically convert bare opreturn_hex -> indexed zero-value outputs[] across ALL valid/prerequisite txs!
            # D22-FIX-17: Reserve/materialize the Namecoin name output at nu.vout BEFORE projecting opreturn_hex so a name+0x0b/0x13 tx NEVER suffers a vout-0 collision!
            if materialize_opreturn and txid_k in name_upd_info and str(txid_k) not in orphans and str(txid_k) not in bad_wit:
                _nu_pre = name_upd_info[txid_k]
                _nu_pre_v = str(_nu_pre.get("vout", 0))
                _outs_pre = tx.setdefault("outputs", {})
                if isinstance(_outs_pre, dict) and isinstance(_nu_pre.get("output_script_hex"), str):
                    if _nu_pre_v not in _outs_pre:
                        _outs_pre[_nu_pre_v] = {"script_pubkey_hex": _nu_pre["output_script_hex"], "value_sat": 1000000}
            if materialize_opreturn and isinstance(tx.get("opreturn_hex"), str):
                op_h = tx.pop("opreturn_hex")
                op_v = tx.pop("opreturn_value_sat", 0)
                outs = tx.setdefault("outputs", {})
                if isinstance(outs, dict):
                    already = any(isinstance(ov, dict) and ov.get("script_pubkey_hex") == op_h for ov in outs.values())
                    if not already:
                        # If a prior normalization already materialized an SLNK OP_RETURN output and a mutator overrode tx["opreturn_hex"], update it in-place!
                        existing_slnk_k = None
                        _name_v_reserved = str(name_upd_info[txid_k].get("vout", 0)) if (txid_k in name_upd_info and str(txid_k) not in bad_wit) else None
                        for ok_s, ov_s in outs.items():
                            if ok_s == _name_v_reserved:
                                continue
                            if isinstance(ov_s, dict) and isinstance(ov_s.get("script_pubkey_hex"), str) and ov_s["script_pubkey_hex"].startswith("6a"):
                                try:
                                    if sl.is_slnk_opreturn(bytes.fromhex(ov_s["script_pubkey_hex"])):
                                        existing_slnk_k = ok_s
                                        break
                                except ValueError:
                                    pass
                        if existing_slnk_k is not None:
                            outs[existing_slnk_k] = {"script_pubkey_hex": op_h, "value_sat": op_v}
                        elif "0" not in outs:
                            outs["0"] = {"script_pubkey_hex": op_h, "value_sat": op_v}
                        else:
                            v_idx = 1
                            while str(v_idx) in outs:
                                v_idx += 1
                            outs[str(v_idx)] = {"script_pubkey_hex": op_h, "value_sat": op_v}

        for st_tid, st_obj in new_stubs.items():
            txs[st_tid] = st_obj

        # Project name_history opreturn_hex -> indexed outputs[] across ALL fixtures (D21-FIX-17),
        # plus prev_input, OP_NAME_NEW, version=0x7100, and NAME-COIN-UNSPENT parity on positive fixtures (D20-FIX-19 / D21-FIX-20)!
        if materialize_opreturn and not preserve_blocks_integrity:
            alt_nn_pk = sl.compressed_pubkey(sl.deterministic_privkey("fixture-non-self-namenew-key"))
            alt_nn_pol = {"kind": "key", "pk": alt_nn_pk}
            alt_nn_spk = _spk_hex(alt_nn_pol)
            alt_nn_wit = _policy_witness_for_spk(alt_nn_pol, sighash=0x01)
            # First ensure any positive NAME_UPDATE whose predecessor tx IS materialized in txs (or any self-funded FIRSTUPDATE on positive/non-exempt negative fixtures, D23-FIX-10) is materialized in exact chronological lineage order
            if strip_bare_opreturn or upgrade_witness_w:
                all_nrecs_mat: list[dict[str, Any]] = []
                if isinstance(chain.get("names"), dict):
                    all_nrecs_mat.extend(nr for nr in chain["names"].values() if isinstance(nr, dict))
                if isinstance(chain.get("name_registrations"), dict):
                    for lins_m in chain["name_registrations"].values():
                        if isinstance(lins_m, list):
                            all_nrecs_mat.extend(nr for nr in lins_m if isinstance(nr, dict))
                for nr_m in all_nrecs_mat:
                    upds_m = nr_m.get("updates", [])
                    if not isinstance(upds_m, list):
                        continue
                    prev_mat_u: dict[str, Any] | None = None
                    for nu in upds_m:
                        if not isinstance(nu, dict):
                            continue
                        txid_k = nu.get("txid")
                        if not isinstance(txid_k, str) or str(txid_k) in orphans or str(txid_k) in bad_wit:
                            prev_mat_u = nu
                            continue
                        nu_pi_chk = nu.get("prev_input")
                        prev_tid_m = (
                            nu_pi_chk.get("txid")
                            if isinstance(nu_pi_chk, dict) and isinstance(nu_pi_chk.get("txid"), str)
                            else (prev_mat_u.get("txid") if isinstance(prev_mat_u, dict) and nu.get("op") == "NAME_UPDATE" else None)
                        )
                        _nu_has_oprets = (
                            (isinstance(nu.get("opreturn_hex"), str) and bool(nu["opreturn_hex"]))
                            or (isinstance(nu.get("opreturns"), list) and bool(nu["opreturns"]))
                        )
                        need_mat = (
                            txid_k not in txs
                            and (
                                (nu.get("op") == "NAME_FIRSTUPDATE" and nu.get("firstupdate_self_funded") is True)
                                or (
                                    strip_bare_opreturn
                                    and (
                                        _nu_has_oprets
                                        or (isinstance(prev_tid_m, str) and prev_tid_m in txs)
                                    )
                                )
                            )
                        )
                        if need_mat:
                            nu_v_m = str(nu.get("vout", 0))
                            tx_new_n: dict[str, Any] = {
                                "confirmed_height": nu.get("confirmed_height", tip_h),
                                "outputs": {},
                                "version": 0x7100,
                            }
                            if isinstance(nu.get("block_hash"), str):
                                tx_new_n["block_hash"] = nu["block_hash"]
                            if isinstance(nu.get("block_time"), int):
                                tx_new_n["block_time"] = nu["block_time"]
                            if isinstance(nu.get("output_script_hex"), str):
                                tx_new_n["outputs"][nu_v_m] = {"script_pubkey_hex": nu["output_script_hex"], "value_sat": 1000000}
                            txs[txid_k] = tx_new_n
                        prev_mat_u = nu
            for txid_k, nu in sorted(name_upd_info.items()):
                if str(txid_k) in orphans or str(txid_k) in bad_wit:
                    continue
                nu_opret = nu.get("opreturn_hex")
                nu_oprets = nu.get("opreturns") if isinstance(nu.get("opreturns"), list) else []
                if txid_k not in txs and ((isinstance(nu_opret, str) and nu_opret) or nu_oprets):
                    nu_v_m = str(nu.get("vout", 0))
                    tx_new_n2: dict[str, Any] = {
                        "confirmed_height": nu.get("confirmed_height", tip_h),
                        "outputs": {},
                    }
                    if isinstance(nu.get("block_hash"), str):
                        tx_new_n2["block_hash"] = nu["block_hash"]
                    if isinstance(nu.get("block_time"), int):
                        tx_new_n2["block_time"] = nu["block_time"]
                    if isinstance(nu.get("output_script_hex"), str):
                        tx_new_n2["outputs"][nu_v_m] = {"script_pubkey_hex": nu["output_script_hex"], "value_sat": 1000000}
                    txs[txid_k] = tx_new_n2
                if txid_k not in txs or not isinstance(txs[txid_k], dict):
                    continue
                tx_n = txs[txid_k]
                if strip_bare_opreturn:
                    if isinstance(nu.get("confirmed_height"), int):
                        tx_n["confirmed_height"] = nu["confirmed_height"]
                    if isinstance(nu.get("block_hash"), str):
                        tx_n["block_hash"] = nu["block_hash"]
                    if isinstance(nu.get("block_time"), int):
                        tx_n["block_time"] = nu["block_time"]
                # Every materialized name parent must identify itself as such.
                tx_n.setdefault("version", 0x7100)
                nu_v = str(nu.get("vout", 0))
                outs_n = tx_n.setdefault("outputs", {})
                if isinstance(outs_n, dict):
                    if isinstance(nu.get("output_script_hex"), str):
                        # D22-FIX-17: Relocate any colliding OP_RETURN at nu_v to the next free vout across BOTH positive & negative fixtures!
                        if nu_v in outs_n and isinstance(outs_n[nu_v], dict):
                            cur_spk_v = outs_n[nu_v].get("script_pubkey_hex")
                            if isinstance(cur_spk_v, str) and cur_spk_v.startswith("6a"):
                                displaced_out = outs_n[nu_v]
                                v_rel = 0
                                while str(v_rel) in outs_n:
                                    v_rel += 1
                                outs_n[str(v_rel)] = displaced_out
                                outs_n[nu_v] = {"script_pubkey_hex": nu["output_script_hex"], "value_sat": 1000000}
                            elif strip_bare_opreturn:
                                outs_n[nu_v]["script_pubkey_hex"] = nu["output_script_hex"]
                                if isinstance(outs_n[nu_v].get("value_sat"), int) and outs_n[nu_v]["value_sat"] < 1000000:
                                    outs_n[nu_v]["value_sat"] = 1000000
                        elif nu_v not in outs_n:
                            outs_n[nu_v] = {"script_pubkey_hex": nu["output_script_hex"], "value_sat": 1000000}
                    # Project name_history opreturn_hex & opreturns[] into indexed outputs in txs[utx] (D25-FIX-16 / D-07)
                    if isinstance(nu_opret, str) and nu_opret:
                        has_opret = any(
                            isinstance(ov, dict) and ov.get("script_pubkey_hex") == nu_opret and ov.get("value_sat") == 0
                            for ov in outs_n.values()
                        )
                        if not has_opret:
                            v_op = 0
                            while str(v_op) in outs_n:
                                v_op += 1
                            outs_n[str(v_op)] = {"script_pubkey_hex": nu_opret, "value_sat": 0}
                    for opr_it in nu_oprets:
                        if not isinstance(opr_it, dict) or not isinstance(opr_it.get("script_pubkey_hex"), str):
                            continue
                        opr_spk = opr_it["script_pubkey_hex"]
                        opr_val = opr_it.get("value_sat", 0)
                        has_opr = any(
                            isinstance(ov, dict) and ov.get("script_pubkey_hex") == opr_spk and ov.get("value_sat") == opr_val
                            for ov in outs_n.values()
                        )
                        if not has_opr:
                            want_v = opr_it.get("vout")
                            if isinstance(want_v, int) and not isinstance(want_v, bool) and want_v >= 0 and str(want_v) not in outs_n:
                                outs_n[str(want_v)] = {"script_pubkey_hex": opr_spk, "value_sat": opr_val}
                            else:
                                v_op = 0
                                while str(v_op) in outs_n:
                                    v_op += 1
                                outs_n[str(v_op)] = {"script_pubkey_hex": opr_spk, "value_sat": opr_val}
                # D21-FIX-20 / D23-FIX-10 (R22-5 BLK-2 & H-2): Emit genuine spent OP_NAME_NEW input on positive AND non-exempt negative NAME_FIRSTUPDATE txs!
                if upgrade_witness_w and nu.get("op") == "NAME_FIRSTUPDATE" and isinstance(nu.get("output_script_hex"), str) and (strip_bare_opreturn or nu.get("firstupdate_self_funded") is True):
                    cur_inps_fu = tx_n.get("inputs")
                    if not isinstance(cur_inps_fu, list):
                        cur_inps_fu = []
                        tx_n["inputs"] = cur_inps_fu
                    already_has_nn = False
                    for ci_fu in cur_inps_fu:
                        if not isinstance(ci_fu, dict):
                            continue
                        p_spk_chk = ci_fu.get("prevout_script_pubkey_hex")
                        if not isinstance(p_spk_chk, str):
                            ptx_chk = txs.get(ci_fu.get("prev_txid"))
                            if isinstance(ptx_chk, dict):
                                pout_chk = (ptx_chk.get("outputs") or {}).get(str(ci_fu.get("prev_vout")))
                                if isinstance(pout_chk, dict):
                                    p_spk_chk = pout_chk.get("script_pubkey_hex")
                        if isinstance(p_spk_chk, str):
                            try:
                                p_nn_chk = sl.parse_name_output_raw(bytes.fromhex(p_spk_chk))
                                if isinstance(p_nn_chk, dict) and p_nn_chk.get("op") == "NAME_NEW":
                                    already_has_nn = True
                                    break
                            except ValueError:
                                pass
                    if not already_has_nn:
                        try:
                            p_fu = sl.parse_name_output_raw(bytes.fromhex(nu["output_script_hex"]))
                        except ValueError:
                            p_fu = None
                        if isinstance(p_fu, dict) and p_fu.get("op") == "NAME_FIRSTUPDATE" and isinstance(p_fu.get("rand_bytes"), (bytes, bytearray)) and len(p_fu["rand_bytes"]) == 20:
                            nn_h20 = sl.hash160(bytes(p_fu["rand_bytes"]) + bytes(p_fu["name_bytes"]))
                            is_sf = nu.get("firstupdate_self_funded") is True
                            u_pol_fu = nu.get("owner_policy")
                            # D22-FIX-17: Resolve unknown_unspent_spk via pol_by_spk before falling back to alt_nn_spk!
                            if is_sf and isinstance(u_pol_fu, dict) and u_pol_fu.get("kind") == "unknown_unspent_spk" and isinstance(u_pol_fu.get("spk_hex"), str):
                                u_pol_fu = pol_by_spk.get(u_pol_fu["spk_hex"], u_pol_fu)
                            sf_wit = _policy_witness_for_spk(u_pol_fu, sighash=0x01) if (is_sf and isinstance(u_pol_fu, dict)) else None
                            if is_sf and sf_wit is None and isinstance(p_fu.get("trailing_script_pubkey"), str):
                                _pol_trail = pol_by_spk.get(p_fu["trailing_script_pubkey"])
                                if isinstance(_pol_trail, dict):
                                    sf_wit = _policy_witness_for_spk(_pol_trail, sighash=0x01)
                            if is_sf and sf_wit is not None and isinstance(p_fu.get("trailing_script_pubkey"), str):
                                nn_trail_hex = p_fu["trailing_script_pubkey"]
                                nn_wit_use = sf_wit
                            elif is_sf and isinstance(p_fu.get("trailing_script_pubkey"), str):
                                nn_trail_hex = p_fu["trailing_script_pubkey"]
                                nn_wit_use = alt_nn_wit
                            else:
                                nn_trail_hex = alt_nn_spk
                                nn_wit_use = alt_nn_wit
                            if nn_wit_use is not None and isinstance(tx_n.get("confirmed_height", tip_h), int) and int(tx_n.get("confirmed_height", tip_h)) > 0:
                                nn_spk_hex = sl.encode_name_output("NAME_NEW", bytes.fromhex(nn_trail_hex), hash20=nn_h20).hex()
                                nn_txid = _h32(f"fixture-namenew-{txid_k}")
                                nn_fund_txid = _h32(f"fixture-namenew-fund-{txid_k}")
                                u_h_fu = int(tx_n.get("confirmed_height", tip_h))
                                nn_h_fu = max(101, u_h_fu - 12) if u_h_fu > 113 else max(1, u_h_fu - 1)
                                nn_fund_h_fu = max(101, nn_h_fu - 1) if nn_h_fu > 102 else max(1, nn_h_fu - 1)
                                fu_out_sum = sum(
                                    int(ov_fu["value_sat"])
                                    for ov_fu in (tx_n.get("outputs") or {}).values()
                                    if isinstance(ov_fu, dict) and isinstance(ov_fu.get("value_sat"), int)
                                )
                                nn_val_fu = max(1000000, fu_out_sum + 10000)
                                txs[nn_fund_txid] = {
                                    "confirmed_height": nn_fund_h_fu,
                                    "outputs": {"0": {"script_pubkey_hex": default_spk, "spent_by_txid": nn_txid, "value_sat": nn_val_fu + 10000}},
                                }
                                txs[nn_txid] = {
                                    "confirmed_height": nn_h_fu,
                                    "inputs": [sv.make_segwit_input(nn_fund_txid, 0, prevout_script_pubkey_hex=default_spk)],
                                    "outputs": {"0": {"script_pubkey_hex": nn_spk_hex, "spent_by_txid": str(txid_k), "value_sat": nn_val_fu}},
                                    "version": 0x7100,
                                }
                                nn_inp_obj = {
                                    "prev_txid": nn_txid,
                                    "prev_vout": 0,
                                    "prevout_script_pubkey_hex": nn_spk_hex,
                                    "script_sig_hex": "",
                                    "witness": nn_wit_use,
                                }
                                synth_fund_id = _h32(f"fixture-fund-{txid_k}")
                                if len(cur_inps_fu) == 1 and isinstance(cur_inps_fu[0], dict) and cur_inps_fu[0].get("prev_txid") == synth_fund_id:
                                    cur_inps_fu[0] = nn_inp_obj
                                    txs.pop(synth_fund_id, None)
                                else:
                                    cur_inps_fu.insert(0, nn_inp_obj)
                                tx_n["version"] = 0x7100
                # D22-FIX-17: Also ensure name_history prev_input is materialized on name+OP_RETURN txs (e.g., 0x0b/0x13) even on REFUSE cases!
                if not strip_bare_opreturn:
                    nu_pi_neg = nu.get("prev_input")
                    if upgrade_witness_w and isinstance(nu_pi_neg, dict) and isinstance(nu_pi_neg.get("txid"), str) and len(nu_pi_neg["txid"]) == 64 and isinstance(nu_pi_neg.get("vout"), int):
                        pi_tid_n, pi_v_n = nu_pi_neg["txid"], nu_pi_neg["vout"]
                        cur_inps_n = tx_n.get("inputs")
                        if not isinstance(cur_inps_n, list):
                            cur_inps_n = []
                            tx_n["inputs"] = cur_inps_n
                        if not any(isinstance(ci, dict) and ci.get("prev_txid") == pi_tid_n and ci.get("prev_vout") == pi_v_n for ci in cur_inps_n):
                            pi_pol_n = nu_pi_neg.get("witness_policy")
                            sh_list_n = nu_pi_neg.get("sighash_bytes")
                            sh_b_n = int(sh_list_n[0]) if isinstance(sh_list_n, list) and sh_list_n and isinstance(sh_list_n[0], int) else 0x01
                            pi_nu_prev_n = name_upd_info.get(pi_tid_n)
                            pi_spk_n = (
                                pi_nu_prev_n.get("output_script_hex")
                                if isinstance(pi_nu_prev_n, dict) and str(pi_v_n) == str(pi_nu_prev_n.get("vout", 0)) and isinstance(pi_nu_prev_n.get("output_script_hex"), str)
                                else None
                            )
                            pi_wit_n = _policy_witness_for_spk(pi_pol_n, sighash=sh_b_n) if isinstance(pi_pol_n, dict) else None
                            if pi_wit_n is not None:
                                new_pi_inp_n: dict[str, Any] = {"prev_txid": pi_tid_n, "prev_vout": pi_v_n, "script_sig_hex": "", "witness": pi_wit_n}
                                if pi_spk_n:
                                    new_pi_inp_n["prevout_script_pubkey_hex"] = pi_spk_n
                            else:
                                new_pi_inp_n = sv.make_segwit_input(pi_tid_n, pi_v_n, sighash=sh_b_n, prevout_script_pubkey_hex=pi_spk_n)
                            synth_fund_id_n = _h32(f"fixture-fund-{txid_k}")
                            if len(cur_inps_n) == 1 and isinstance(cur_inps_n[0], dict) and cur_inps_n[0].get("prev_txid") == synth_fund_id_n:
                                cur_inps_n[0] = new_pi_inp_n
                                txs.pop(synth_fund_id_n, None)
                            else:
                                cur_inps_n.insert(0, new_pi_inp_n)
                            if pi_tid_n not in txs:
                                _pi_h_n = int(nu.get("confirmed_height", tip_h))
                                _ensure_funding_stub(pi_tid_n, pi_v_n, pi_spk_n or default_spk, _pi_h_n, spender_txid=str(txid_k))
                                if pi_tid_n in new_stubs:
                                    txs[pi_tid_n] = new_stubs.pop(pi_tid_n)
                    continue
                # Ensure name_history prev_input appears in txs[utx].inputs (R19-1/R19-2 BLOCKER #3)
                nu_pi = nu.get("prev_input")
                if upgrade_witness_w and isinstance(nu_pi, dict) and isinstance(nu_pi.get("txid"), str) and len(nu_pi["txid"]) == 64 and isinstance(nu_pi.get("vout"), int):
                    pi_tid, pi_v = nu_pi["txid"], nu_pi["vout"]
                    cur_inps = tx_n.get("inputs")
                    if not isinstance(cur_inps, list):
                        cur_inps = []
                        tx_n["inputs"] = cur_inps
                    # Strip any stale earlier SAME-NAME lineage inputs that no longer match nu.prev_input (preserving cross-name 0x13 T_offer consent inputs!)
                    same_lineage = name_lineage_txids.get(txid_k, set())
                    for ci_old in list(cur_inps):
                        if isinstance(ci_old, dict) and ci_old.get("prev_txid") in same_lineage and ci_old.get("prev_txid") != pi_tid:
                            old_ptx_id = ci_old["prev_txid"]
                            old_pv = ci_old.get("prev_vout", 0)
                            old_pout = (txs.get(old_ptx_id) or {}).get("outputs", {}).get(str(old_pv)) if isinstance(txs.get(old_ptx_id), dict) else None
                            if isinstance(old_pout, dict) and old_pout.get("spent_by_txid") == str(txid_k):
                                old_pout.pop("spent_by_txid", None)
                            cur_inps.remove(ci_old)
                    if not any(isinstance(ci, dict) and ci.get("prev_txid") == pi_tid and ci.get("prev_vout") == pi_v for ci in cur_inps):
                        pi_pol = nu_pi.get("witness_policy")
                        sh_list = nu_pi.get("sighash_bytes")
                        sh_b = int(sh_list[0]) if isinstance(sh_list, list) and sh_list and isinstance(sh_list[0], int) else 0x01
                        pi_nu_prev = name_upd_info.get(pi_tid)
                        pi_spk = (
                            pi_nu_prev.get("output_script_hex")
                            if isinstance(pi_nu_prev, dict) and str(pi_v) == str(pi_nu_prev.get("vout", 0)) and isinstance(pi_nu_prev.get("output_script_hex"), str)
                            else None
                        )
                        if pi_spk is None and isinstance(pi_pol, dict) and pi_pol.get("kind") in ("key", "multisig", "branch"):
                            try:
                                pi_spk = _spk_hex(pi_pol)
                            except Exception:
                                pass
                        pi_wit = _policy_witness_for_spk(pi_pol, sighash=sh_b) if isinstance(pi_pol, dict) else None
                        if pi_wit is None and isinstance(pi_spk, str):
                            try:
                                _p_ns = sl.parse_name_output_raw(bytes.fromhex(pi_spk))
                                _tr_h = _p_ns["trailing_script_pubkey"] if isinstance(_p_ns, dict) else pi_spk
                            except ValueError:
                                _tr_h = pi_spk
                            _kp_pi = pol_by_spk.get(_tr_h)
                            if isinstance(_kp_pi, dict):
                                pi_wit = _policy_witness_for_spk(_kp_pi, sighash=sh_b)
                        if pi_wit is not None:
                            new_pi_inp: dict[str, Any] = {
                                "prev_txid": pi_tid,
                                "prev_vout": pi_v,
                                "script_sig_hex": "",
                                "witness": pi_wit,
                            }
                            if pi_spk:
                                new_pi_inp["prevout_script_pubkey_hex"] = pi_spk
                        elif isinstance(sh_list, list) and len(sh_list) == 0 and isinstance(pi_pol, dict) and pi_pol.get("kind") == "unsupported_script":
                            # D24-FIX-15 (H-5 / D-01): Non-SegWit unsupported/empty trailing script carries empty witness (matching sighash_bytes=[]).
                            new_pi_inp = {"prev_txid": pi_tid, "prev_vout": pi_v, "script_sig_hex": "", "witness": []}
                            if pi_spk:
                                new_pi_inp["prevout_script_pubkey_hex"] = pi_spk
                        else:
                            new_pi_inp = sv.make_segwit_input(pi_tid, pi_v, sighash=sh_b, prevout_script_pubkey_hex=pi_spk)
                        # Drop unneeded synthetic fixture-fund stub!
                        synth_fund_id = _h32(f"fixture-fund-{txid_k}")
                        if len(cur_inps) == 1 and isinstance(cur_inps[0], dict) and cur_inps[0].get("prev_txid") == synth_fund_id:
                            cur_inps[0] = new_pi_inp
                            txs.pop(synth_fund_id, None)
                        else:
                            cur_inps.insert(0, new_pi_inp)
                        if pi_tid not in txs:
                            _pi_h = int(nu.get("confirmed_height", tip_h))
                            _ensure_funding_stub(pi_tid, pi_v, pi_spk or default_spk, _pi_h, spender_txid=str(txid_k))
                            if pi_tid in new_stubs:
                                txs[pi_tid] = new_stubs.pop(pi_tid)
                        elif isinstance(txs[pi_tid], dict):
                            p_outs_n = txs[pi_tid].setdefault("outputs", {})
                            if isinstance(p_outs_n, dict) and str(pi_v) not in p_outs_n:
                                p_outs_n[str(pi_v)] = {"script_pubkey_hex": pi_spk or default_spk, "value_sat": 1000000, "spent_by_txid": str(txid_k)}
                elif upgrade_witness_w and (not isinstance(tx_n.get("inputs"), list) or len(tx_n["inputs"]) == 0):
                    _nh_int = int(tx_n["confirmed_height"]) if isinstance(tx_n.get("confirmed_height"), int) else tip_h
                    if _nh_int > 0:
                        uniq_nf = _h32(f"fixture-fund-{txid_k}")
                        _ensure_funding_stub(uniq_nf, 0, default_spk, _nh_int, spender_txid=str(txid_k))
                        if uniq_nf in new_stubs:
                            txs[uniq_nf] = new_stubs.pop(uniq_nf)
                        tx_n["inputs"] = [sv.make_segwit_input(uniq_nf, 0)]

        # D19-DEC-10A: Deduplicate any remaining confirmed double-spends of synthetic/unpinned funding outpoints
        # and ensure funding_h < spend_h on positive snapshots!
        if strip_bare_opreturn and upgrade_witness_w:
            claimed_confirmed: dict[tuple[str, int], str] = {}
            extra_dedup_stubs: dict[str, dict[str, Any]] = {}
            # Prioritize active name_history txs, then wire-referenced active txs, so stale base-fixture txs yield duplicate inputs!
            ordered_tids = sorted(txs.keys(), key=lambda k: (0 if k in name_upd_info else (1 if k in pinned_txids else 2), k))
            for txid_k in ordered_tids:
                tx = txs[txid_k]
                if not isinstance(tx, dict):
                    continue
                tx_h = tx.get("confirmed_height")
                if not (isinstance(tx_h, int) and not isinstance(tx_h, bool)):
                    continue
                inps = tx.get("inputs")
                if not isinstance(inps, list):
                    continue
                for inp_idx, inp in enumerate(inps):
                    if not isinstance(inp, dict):
                        continue
                    ptx_id = inp.get("prev_txid")
                    pv = inp.get("prev_vout")
                    if not (isinstance(ptx_id, str) and len(ptx_id) == 64 and isinstance(pv, int) and not isinstance(pv, bool)):
                        continue
                    op_k = (ptx_id, pv)
                    prior = claimed_confirmed.get(op_k)
                    if prior is not None and prior != txid_k:
                        # Re-point non-wire-pinned duplicate funding input to a unique synthetic funding tx at h = max(1, tx_h - 1)!
                        ptx_obj = txs.get(ptx_id)
                        pout_obj = (ptx_obj.get("outputs") or {}).get(str(pv)) if isinstance(ptx_obj, dict) else None
                        if isinstance(pout_obj, dict) and pout_obj.get("spent_by_txid") == txid_k:
                            pout_obj["spent_by_txid"] = prior
                        spk_d = (
                            inp.get("prevout_script_pubkey_hex")
                            or (pout_obj.get("script_pubkey_hex") if isinstance(pout_obj, dict) else None)
                            or default_spk
                        )
                        dedup_tid = _h32(f"fixture-dedup-fund-{txid_k}-{inp_idx}")
                        fh_d = max(101, tx_h - 1) if tx_h > 101 else (max(1, tx_h - 1) if tx_h > 1 else 0)
                        extra_dedup_stubs[dedup_tid] = {
                            "confirmed_height": fh_d,
                            "outputs": {"0": {"script_pubkey_hex": spk_d, "spent_by_txid": str(txid_k), "value_sat": 10000000}},
                        }
                        inp["prev_txid"] = dedup_tid
                        inp["prev_vout"] = 0
                        if "prevout_script_pubkey_hex" in inp:
                            inp["prevout_script_pubkey_hex"] = spk_d
                        claimed_confirmed[(dedup_tid, 0)] = str(txid_k)
                    else:
                        claimed_confirmed[op_k] = str(txid_k)
                        # Check funding_h < spend_h on pure synthetic funding prevouts (not wire-pinned, no inputs)
                        ptx_obj = txs.get(ptx_id)
                        if (
                            isinstance(ptx_obj, dict)
                            and isinstance(ptx_obj.get("confirmed_height"), int)
                            and not isinstance(ptx_obj.get("confirmed_height"), bool)
                            and ptx_obj["confirmed_height"] >= tx_h
                            and tx_h > 1
                            and not ptx_obj.get("inputs")
                            and op_k not in pinned_ops
                        ):
                            ptx_obj["confirmed_height"] = max(1, tx_h - 1)
                            ptx_obj.pop("block_hash", None)
                            ptx_obj.pop("block_time", None)
            for dt_id, dt_obj in extra_dedup_stubs.items():
                txs[dt_id] = dt_obj

        # D23-FIX-10 (R22-5 H-2 / R22-7 H1): Remove stale spent_by_txid pointers whose materialized spender has an explicit
        # inputs[] list that no longer spends (ptx_id, pv) (e.g., witness-W negative tests replacing spender inputs[]).
        if not preserve_blocks_integrity:
            for ptx_k in sorted(txs.keys()):
                ptx_v = txs[ptx_k]
                if not isinstance(ptx_v, dict) or not isinstance(ptx_v.get("outputs"), dict):
                    continue
                for pv_s, pout_v in ptx_v["outputs"].items():
                    if not isinstance(pout_v, dict):
                        continue
                    sb_id = pout_v.get("spent_by_txid")
                    if not isinstance(sb_id, str) or sb_id not in txs:
                        continue
                    sp_tx = txs[sb_id]
                    if not isinstance(sp_tx, dict) or not isinstance(sp_tx.get("inputs"), list):
                        continue
                    try:
                        pv_i = int(pv_s)
                    except ValueError:
                        continue
                    if not any(
                        isinstance(ii, dict) and ii.get("prev_txid") == ptx_k and ii.get("prev_vout") == pv_i
                        for ii in sp_tx["inputs"]
                    ):
                        pout_v.pop("spent_by_txid", None)

        # Backfill missing reverse spent_by_txid on every confirmed spend (D20-FIX-19 / R19-10 M-03)
        for txid_k in sorted(txs.keys()):
            tx_s = txs[txid_k]
            if str(txid_k) in bad_wit or str(txid_k) in orphans or not isinstance(tx_s, dict) or not isinstance(tx_s.get("inputs"), list):
                continue
            tx_s_conf = isinstance(tx_s.get("confirmed_height"), int) and not isinstance(tx_s.get("confirmed_height"), bool)
            for inp in tx_s["inputs"]:
                if not isinstance(inp, dict):
                    continue
                ptx_id, pv = inp.get("prev_txid"), inp.get("prev_vout")
                if isinstance(ptx_id, str) and isinstance(pv, int) and not isinstance(pv, bool):
                    pout = (txs.get(ptx_id) or {}).get("outputs", {}).get(str(pv)) if isinstance(txs.get(ptx_id), dict) else None
                    if isinstance(pout, dict):
                        if "prevout_script_pubkey_hex" in inp and isinstance(pout.get("script_pubkey_hex"), str):
                            inp["prevout_script_pubkey_hex"] = pout["script_pubkey_hex"]
                        if tx_s_conf and not pout.get("absent_from_utxo") and ("spent_by_txid" not in pout or pout["spent_by_txid"] not in txs):
                            pout["spent_by_txid"] = str(txid_k)

        for txid_k, tx in txs.items():
            if not isinstance(tx, dict):
                continue
            # D21-FIX-20: On positive snapshots, ensure every tx creating or spending a name output has version=0x7100,
            # every name output locks >= 1,000,000 base units, and no tx violates VALUE-INFLATION or TX-EMPTY-INPUTS!
            if strip_bare_opreturn and not preserve_blocks_integrity and str(txid_k) not in bad_wit:
                outs_c = tx.get("outputs")
                has_name_io = False
                sum_out_v = 0
                if isinstance(outs_c, dict):
                    for ov_c in outs_c.values():
                        if not isinstance(ov_c, dict):
                            continue
                        spk_c = ov_c.get("script_pubkey_hex")
                        if isinstance(spk_c, str):
                            try:
                                if sl.is_name_op_script(bytes.fromhex(spk_c)):
                                    has_name_io = True
                                    if isinstance(ov_c.get("value_sat"), int) and ov_c["value_sat"] < 1000000:
                                        ov_c["value_sat"] = 1000000
                            except ValueError:
                                pass
                        if isinstance(ov_c.get("value_sat"), int):
                            sum_out_v += ov_c["value_sat"]
                inps_c = tx.get("inputs")
                if isinstance(inps_c, list) and len(inps_c) == 0:
                    tx.pop("inputs", None)
                    inps_c = None
                if isinstance(inps_c, list) and inps_c:
                    sum_in_v = 0
                    all_in_known = True
                    adjustable_pouts: list[dict[str, Any]] = []
                    for inp_c in inps_c:
                        if not isinstance(inp_c, dict):
                            all_in_known = False
                            continue
                        p_spk_c = inp_c.get("prevout_script_pubkey_hex")
                        ptx_c = txs.get(inp_c.get("prev_txid"))
                        pout_c = (ptx_c.get("outputs") or {}).get(str(inp_c.get("prev_vout"))) if isinstance(ptx_c, dict) else None
                        if isinstance(pout_c, dict):
                            if not isinstance(p_spk_c, str):
                                p_spk_c = pout_c.get("script_pubkey_hex")
                            if isinstance(pout_c.get("value_sat"), int):
                                sum_in_v += pout_c["value_sat"]
                                if not (isinstance(ptx_c, dict) and ptx_c.get("inputs")):
                                    adjustable_pouts.append(pout_c)
                            else:
                                all_in_known = False
                        else:
                            all_in_known = False
                        if isinstance(p_spk_c, str):
                            try:
                                if sl.is_name_op_script(bytes.fromhex(p_spk_c)):
                                    has_name_io = True
                            except ValueError:
                                pass
                    if all_in_known and sum_out_v > sum_in_v:
                        bump = (sum_out_v - sum_in_v) + 10000
                        if adjustable_pouts:
                            adjustable_pouts[0]["value_sat"] += bump
                        else:
                            # Propagate value bump up synthetic ancestor chain (e.g. NAME_FIRSTUPDATE -> NAME_NEW -> fund stub)
                            cur_inps_p = inps_c
                            visited_up: set[str] = set()
                            while isinstance(cur_inps_p, list) and cur_inps_p:
                                first_i = cur_inps_p[0]
                                if not isinstance(first_i, dict):
                                    break
                                p_id_u = first_i.get("prev_txid")
                                p_v_u = first_i.get("prev_vout")
                                if not isinstance(p_id_u, str) or p_id_u in visited_up:
                                    break
                                visited_up.add(p_id_u)
                                p_tx_u = txs.get(p_id_u)
                                p_out_u = (p_tx_u.get("outputs") or {}).get(str(p_v_u)) if isinstance(p_tx_u, dict) else None
                                if isinstance(p_out_u, dict) and isinstance(p_out_u.get("value_sat"), int):
                                    p_out_u["value_sat"] += bump
                                cur_inps_p = p_tx_u.get("inputs") if isinstance(p_tx_u, dict) else None
                if has_name_io and "version" not in tx:
                    tx["version"] = 0x7100
            _bind_block(tx, str(txid_k))
    # D21-FIX-20 / D23-FIX-10 (R22-7 H1): Final backwards all-pairs BIP-113 MTP(11) realizability pass across ALL assigned heights
    # on BOTH positive and non-exempt negative fixtures (skip when materialize_opreturn=False base fixture helper runs)!
    if (strip_bare_opreturn or materialize_opreturn) and not preserve_blocks_integrity and len(mtp_by_h) >= 2:
        hs_all = sorted(mtp_by_h.keys())
        mtp_changed = False
        for i_h in range(len(hs_all) - 2, -1, -1):
            h_lo = hs_all[i_h]
            if h_lo in pinned_mtp:
                continue
            max_allowed = mtp_by_h[h_lo]
            for j_h in range(i_h + 1, len(hs_all)):
                h_hi = hs_all[j_h]
                req_dt = (h_hi - h_lo) // 6
                cand = mtp_by_h[h_hi] - req_dt
                if cand < max_allowed:
                    max_allowed = cand
            new_t = max(0, max_allowed)
            if new_t != mtp_by_h[h_lo]:
                mtp_by_h[h_lo] = new_t
                mtp_changed = True
        if mtp_changed or not strip_bare_opreturn:
            if isinstance(txs, dict):
                for txid_m, tx_m in txs.items():
                    if isinstance(tx_m, dict) and str(txid_m) not in no_bt:
                        th_m = tx_m.get("confirmed_height")
                        if isinstance(th_m, int) and not isinstance(th_m, bool) and th_m in mtp_by_h and "block_time" in tx_m:
                            tx_m["block_time"] = mtp_by_h[th_m]
            for nr_mt in (list(chain.get("names", {}).values()) if isinstance(chain.get("names"), dict) else []):
                if isinstance(nr_mt, dict):
                    for u_mt in nr_mt.get("updates", []):
                        if isinstance(u_mt, dict) and isinstance(u_mt.get("confirmed_height"), int) and u_mt["confirmed_height"] in mtp_by_h and "block_time" in u_mt:
                            u_mt["block_time"] = mtp_by_h[u_mt["confirmed_height"]]
            if isinstance(chain.get("name_registrations"), dict):
                for lins_mt in chain["name_registrations"].values():
                    if isinstance(lins_mt, list):
                        for nr_mt in lins_mt:
                            if isinstance(nr_mt, dict):
                                for u_mt in nr_mt.get("updates", []):
                                    if isinstance(u_mt, dict) and isinstance(u_mt.get("confirmed_height"), int) and u_mt["confirmed_height"] in mtp_by_h and "block_time" in u_mt:
                                        u_mt["block_time"] = mtp_by_h[u_mt["confirmed_height"]]
    # Keep block_times synchronized with canonical mtp_by_h on non-exempt fixtures
    if not preserve_blocks_integrity and isinstance(chain.get("block_times"), dict):
        for hk_bt in list(chain["block_times"].keys()):
            try:
                hi_bt = int(hk_bt)
            except ValueError:
                continue
            if hi_bt > tip_h:
                chain["block_times"].pop(hk_bt, None)
            elif hi_bt in mtp_by_h:
                chain["block_times"][hk_bt] = mtp_by_h[hi_bt]
            elif hi_bt in pinned_mtp:
                chain["block_times"][hk_bt] = pinned_mtp[hi_bt]
    return chain


def make_salted_auth_set(
    owner_name: str,
    entries_spec: list[dict[str, Any]],
    *,
    network: str = "main",
    seq: int = 1,
    salt_prefix: str = "auth-salt",
    mask_seed: bytes | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Build a salted depth-16 selective-disclosure sets.auth Merkle tree (seallink-set-head/1 [set_kind='auth'] + AuthEntryProof list)."""
    entries: list[dict[str, Any]] = []
    for idx, spec in enumerate(entries_spec):
        alg = spec.get("alg", "bip340")
        e: dict[str, Any] = {
            "key": spec["key"],
            "label": spec.get("label", f"auth-{idx + 1}"),
            "network": spec.get("network", network),
            "owner": spec.get("owner", owner_name),
            "salt": spec.get("salt", _h32(f"{salt_prefix}:{owner_name}:{seq}:{idx}:{spec['label'] if 'label' in spec else idx}")),
            "seal": spec["seal"],
            "type": "seallink-auth-entry/1",
        }
        if alg != "bip340":
            e["alg"] = alg
        if "rp_id" in spec:
            e["rp_id"] = spec["rp_id"]
        if alg in ("fido2-es256", "fido2-eddsa"):
            e["presence"] = spec.get("presence") if spec.get("presence") in ("up", "uv") else (spec.get("presence_attestation") or "up")
        elif "presence" in spec and spec["presence"] is not None:
            e["presence"] = spec["presence"]
        entries.append(e)
    seed_b = mask_seed if mask_seed is not None else sl.sha256(f"{salt_prefix}:{owner_name}:{seq}:auth-mask".encode("utf-8"))
    root, proofs_by_dig = sl.build_salted_set_merkle(entries, depth=sl.FIXED_SALTED_SET_PROOF_STEPS, mask_seed=seed_b)
    head: dict[str, Any] = {
        "merkle_root": root,
        "network": network,
        "owner": owner_name,
        "seq": seq,
        "set_kind": "auth",
        "type": "seallink-set-head/1",
    }
    entry_proofs = [
        {"entry": e, "head": head, "proof": proofs_by_dig[sl.signing_digest(e).hex()]}
        for e in entries
    ]
    return head, entry_proofs


def make_salted_device_set(
    owner_name: str,
    entries_spec: list[dict[str, Any]],
    *,
    network: str = "main",
    seq: int = 1,
    salt_prefix: str = "dev-salt",
    mask_seed: bytes | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Build a salted depth-16 selective-disclosure sets.devices Merkle tree (seallink-set-head/1 [set_kind='devices'] + DeviceEntryProof list)."""
    entries: list[dict[str, Any]] = []
    for idx, spec in enumerate(entries_spec):
        alg = spec.get("alg", "bip340")
        if alg in ("fido2-es256", "fido2-eddsa"):
            pres = spec.get("presence") if spec.get("presence") in ("up", "uv") else (spec.get("presence_attestation") or "up")
        else:
            raw_p = spec.get("presence", "none")
            pres = ("declared" if raw_p else "none") if isinstance(raw_p, bool) else str(raw_p)
        e: dict[str, Any] = {
            "ceiling": int(spec["ceiling"]),
            "key": spec["key"],
            "label": spec.get("label", f"dev-{idx + 1}"),
            "network": spec.get("network", network),
            "owner": spec.get("owner", owner_name),
            "presence": pres,
            "salt": spec.get("salt", _h32(f"{salt_prefix}:{owner_name}:{seq}:{idx}:{spec['label'] if 'label' in spec else idx}")),
            "seal": spec["seal"],
            "type": "seallink-device-entry/1",
        }
        if alg != "bip340":
            e["alg"] = alg
        if "rp_id" in spec:
            e["rp_id"] = spec["rp_id"]
        entries.append(e)
    seed_b = mask_seed if mask_seed is not None else sl.sha256(f"{salt_prefix}:{owner_name}:{seq}:devices-mask".encode("utf-8"))
    root, proofs_by_dig = sl.build_salted_set_merkle(entries, depth=sl.FIXED_SALTED_SET_PROOF_STEPS, mask_seed=seed_b)
    head: dict[str, Any] = {
        "merkle_root": root,
        "network": network,
        "owner": owner_name,
        "seq": seq,
        "set_kind": "devices",
        "type": "seallink-set-head/1",
    }
    entry_proofs = [
        {"entry": e, "head": head, "proof": proofs_by_dig[sl.signing_digest(e).hex()]}
        for e in entries
    ]
    return head, entry_proofs


def make_salted_cert_set(
    owner_name: str,
    statements: list[dict[str, Any]],
    *,
    network: str = "main",
    seq: int = 1,
    salt_prefix: str = "cert-salt",
    mask_seed: bytes | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Build a salted depth-20 selective-disclosure sets.certs Merkle tree (seallink-set-head/1 [set_kind='certs'] + CertEntryProof list)."""
    entries: list[dict[str, Any]] = []
    for idx, stmt in enumerate(statements):
        sp = stmt["payload"]
        e: dict[str, Any] = {
            "network": sp["network"],
            "owner": owner_name,
            "salt": _h32(f"{salt_prefix}:{owner_name}:{seq}:{idx}:{sl.object_id(sp)}"),
            "seq": sp["seq"],
            "statement_content_addr": sl.content_addr(stmt),
            "statement_id": sl.object_id(sp),
            "statement_kind": sp["statement_kind"],
            "type": "seallink-cert-entry/1",
        }
        entries.append(e)
    seed_b = mask_seed if mask_seed is not None else sl.sha256(f"{salt_prefix}:{owner_name}:{seq}:certs-mask".encode("utf-8"))
    root, proofs_by_dig = sl.build_salted_set_merkle(entries, depth=sl.FIXED_CERT_SET_PROOF_STEPS, mask_seed=seed_b)
    head: dict[str, Any] = {
        "merkle_root": root,
        "network": network,
        "owner": owner_name,
        "seq": seq,
        "set_kind": "certs",
        "type": "seallink-set-head/1",
    }
    entry_proofs = [
        {"entry": e, "head": head, "proof": proofs_by_dig[sl.signing_digest(e).hex()]}
        for e in entries
    ]
    return head, entry_proofs


def make_salted_member_set(
    owner_name: str,
    members_spec: list[dict[str, Any]],
    *,
    network: str = "main",
    seq: int = 1,
    salt_prefix: str = "member-salt",
    mask_seed: bytes | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Build a salted depth-34 selective-disclosure sets.members Merkle tree (seallink-set-head/1 [set_kind='members'] + MemberEntryProof list)."""
    entries: list[dict[str, Any]] = []
    for idx, spec in enumerate(members_spec):
        e: dict[str, Any] = {
            "name": spec["name"],
            "network": spec.get("network", network),
            "owner": spec.get("owner", owner_name),
            "owner_policy": spec["owner_policy"],
            "registration": spec["registration"],
            "salt": spec.get("salt", _h32(f"{salt_prefix}:{owner_name}:{seq}:{idx}:{spec['name']}")),
            "seal": spec["seal"],
            "type": "seallink-member-entry/1",
        }
        if "roles" in spec:
            e["roles"] = list(spec["roles"])
        entries.append(e)
    seed_b = mask_seed if mask_seed is not None else sl.sha256(f"{salt_prefix}:{owner_name}:{seq}:members-mask".encode("utf-8"))
    root, proofs_by_dig = sl.build_salted_set_merkle(entries, depth=sl.FIXED_MEMBER_SET_PROOF_STEPS, mask_seed=seed_b)
    head: dict[str, Any] = {
        "merkle_root": root,
        "network": network,
        "owner": owner_name,
        "seq": seq,
        "set_kind": "members",
        "type": "seallink-set-head/1",
    }
    entry_proofs = [
        {"entry": e, "head": head, "proof": proofs_by_dig[sl.signing_digest(e).hex()]}
        for e in entries
    ]
    return head, entry_proofs


def bind_sets_manifest(
    chain: dict[str, Any],
    owner_name: str,
    owner_pol: dict[str, Any],
    owner_reg: dict[str, Any],
    *,
    auth_head: dict[str, Any] | None = None,
    device_head: dict[str, Any] | None = None,
    extra_link: dict[str, Any] | None = None,
    extra_sets: dict[str, Any] | None = None,
    seq: int = 1,
) -> dict[str, Any]:
    """Bind salted sets.auth / sets.devices heads to owner_name via a confirmed seallink-manifest/1 and on-chain m.h pin."""
    sets_map: dict[str, Any] = dict(extra_sets or {})
    if auth_head is not None:
        sets_map["auth"] = {"seq": int(auth_head["seq"]), "sha256": sl.content_addr(auth_head)}
    if device_head is not None:
        sets_map["devices"] = {"seq": int(device_head["seq"]), "sha256": sl.content_addr(device_head)}
    man: dict[str, Any] = {
        "network": chain.get("network", "main"),
        "owner": owner_name,
        "seq": seq,
        "type": "seallink-manifest/1",
    }
    if sets_map:
        man["sets"] = sets_map
    man_h = sl.content_addr(man)
    nval: dict[str, Any] = {"m": {"h": man_h, "s": man["seq"]}}
    if extra_link:
        nval["link"] = extra_link
    chain.setdefault("names", {})[owner_name] = sv.make_name_history(
        owner_name, owner_reg, owner_pol, nval, first_height=748000, update_height=749000
    )
    chain.setdefault("manifests", {})[man_h] = man
    return man


def sync_ward_origin_link(of: dict[str, Any], new_oid: str) -> None:
    """Keep ward OP_NAME_FIRSTUPDATE link.origin in sync with re-signed origin_id (BLK-7)."""
    nb = of["origin_bundle"]["name_binding"]
    wname = nb["name"]
    wreg = nb["registration"]
    wpol = nb["owner_policy"]
    cur = of["chain"].get("names", {}).get(wname)
    first_h = cur["updates"][0]["confirmed_height"] if isinstance(cur, dict) and cur.get("updates") else 749005
    upd_h = cur["updates"][-1]["confirmed_height"] if isinstance(cur, dict) and cur.get("updates") else 749015
    of["chain"]["names"][wname] = sv.make_name_history(
        wname, wreg, wpol, {"link": {"origin": new_oid}}, first_height=first_h, update_height=upd_h
    )


_CACHED_INV_FX: dict[str, Any] | None = None
_CACHED_ORIG_FX: dict[str, Any] | None = None


def _base_invocation_fixture() -> dict[str, Any]:
    global _CACHED_INV_FX
    if _CACHED_INV_FX is None:
        _CACHED_INV_FX = _build_base_invocation_fixture()
    return copy.deepcopy(_CACHED_INV_FX)


def _build_base_invocation_fixture() -> dict[str, Any]:
    """Build a valid, self-contained invocation fixture with derived history/witnesses returning ADMIT."""
    alice_own = _kp("alice-owner")
    alice_gr = _kp("alice-grant")
    alice_seal = _kp("alice-seal")
    host_own = _kp("host-owner")
    host_rcpt = _kp("host-receipt")
    agent_req = _kp("agent-req")
    agent_own = _kp("agent-owner")

    alice_owner_pol = {"kind": "key", "pk": alice_own["comp"]}
    host_owner_pol = {"kind": "key", "pk": host_own["comp"]}
    agent_owner_pol = {"kind": "key", "pk": agent_own["comp"]}
    seal_pol = {"kind": "key", "pk": alice_seal["comp"]}

    alice_reg = {"txid": _h32("alice-reg"), "vout": 0}
    host_reg = {"txid": _h32("host-reg"), "vout": 0}
    agent_reg = {"txid": _h32("agent-reg"), "vout": 0}

    host_man = {
        "network": "main",
        "owner": "id/mail-host-a",
        "seq": 1,
        "service": {
            "actions": ["mail/list", "mail/read", "mail/send"],
            "endpoint": "https://mail-a.example/seallink/v1",
            "receipt_key": host_rcpt["xonly"],
            "service_type": "mail",
            "tls_spki_sha256": _h32("host-spki"),
        },
        "type": "seallink-manifest/1",
    }
    alice_man = {
        "network": "main",
        "owner": "id/alice",
        "providers": [
            {
                "label": "work",
                "provider": {
                    "name": "id/mail-host-a",
                    "owner_policy": host_owner_pol,
                    "registration": host_reg,
                },
                "service_type": "mail",
            }
        ],
        "seq": 1,
        "type": "seallink-manifest/1",
    }

    agent_aseal_txid = _h32("agent-auth-seal-tx")
    agent_aseal_pol = {"kind": "key", "pk": agent_own["comp"]}
    agent_ahead, agent_aproofs = make_salted_auth_set(
        "id/alice-acct-agent",
        [{"key": agent_req["xonly"], "label": "agent-auth", "seal": {"script_policy": agent_aseal_pol, "txid": agent_aseal_txid, "vout": 0}}],
        salt_prefix="base-agent-auth",
    )
    agent_man = {
        "network": "main",
        "owner": "id/alice-acct-agent",
        "seq": 1,
        "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(agent_ahead)}},
        "type": "seallink-manifest/1",
    }

    alice_val_obj = {"link": {"grant": alice_gr["xonly"]}, "m": {"h": sl.content_addr(alice_man), "s": 1}}
    host_val_obj = {"m": {"h": sl.content_addr(host_man), "s": 1}}
    agent_val_obj = {"m": {"h": sl.content_addr(agent_man), "s": 1}}

    seal_txid = _h32("alice-seal-tx")
    iss_txid = _h32("alice-iss-tx")
    recent_blk = _h32("recent-blk-749990")

    grant_payload = {
        "capabilities": [
            {
                "action": "mail/read",
                "target": "mailbox:id/alice:work",
                "where": {"folder": {"in": ["Invoices"]}},
            }
        ],
        "executor": {"key": host_rcpt["xonly"], "name": "id/mail-host-a"},
        "genesis": GENESIS_MAIN,
        "issuer": {
            "name": "id/alice",
            "owner_policy": alice_owner_pol,
            "registration": alice_reg,
            "role_policy": {"m": 1, "pks": [alice_gr["xonly"]]},
        },
        "network": "main",
        "not_after_height": 760000,
        "not_before_height": 750000,
        "recent_block": recent_blk,
        "recipient": {"key": agent_req["xonly"], "mode": "key"},
        "revocation": {
            "construction": "W",
            "kind": "revocable",
            "mode": "seal",
            "seal": {"script_policy": seal_pol, "txid": seal_txid, "vout": 0},
        },
        "type": "seallink-grant/1",
    }
    grant_env = sl.sign_envelope(grant_payload, [alice_gr["sk"]])
    grant_id = sl.object_id(grant_payload)
    iss_prep = {
        "genesis": GENESIS_MAIN,
        "grant_content_addr": sl.content_addr(grant_env),
        "grant_id": grant_id,
        "type": "seallink-issuance/1",
    }
    iss_opret = sl.encode_opreturn(0x01, sl.signing_digest(iss_prep).hex(), 0x00).hex()

    inv_payload = {
        "action": "mail/read",
        "arguments": {"folder": "Invoices", "message_id": "msg-1"},
        "executor": {"key": host_rcpt["xonly"], "name": "id/mail-host-a"},
        "exp": 1795220300,
        "genesis": GENESIS_MAIN,
        "iat": 1795220000,
        "network": "main",
        "nonce": _h32("inv-nonce-1"),
        "proof_path": [{"grant_id": grant_id, "issuance_txid": iss_txid}],
        "target": "mailbox:id/alice:work",
        "type": "seallink-invocation/1",
    }
    inv_env = sl.sign_envelope(inv_payload, [agent_req["sk"]])

    chain_state = {
        "network": "main",
        "genesis": GENESIS_MAIN,
        "tip_height": 750010,
        "tip_hash": _h32("tip-750010"),
        "tip_header_time": 1795220000,
        "tip_median_time_past": 1795219995,
        "tip_first_sight": 1795220005,
        "now": 1795220010,
        "clock_watermark": 1795219000,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "best_header_height": 750010,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": 750010, "hash": _h32("tip-750010")},
            "end": {"height": 750010, "hash": _h32("tip-750010")},
        },
        "comparison_peers": [{"id": "peer-1", "healthy": True, "height": 750010, "hash_at_tip": _h32("tip-750010")}],
        "blocks": {recent_blk: 749990},
        "names": {
            "id/alice": sv.make_name_history("id/alice", alice_reg, alice_owner_pol, alice_val_obj, first_height=748000, update_height=749000),
            "id/mail-host-a": sv.make_name_history("id/mail-host-a", host_reg, host_owner_pol, host_val_obj, first_height=748000, update_height=749000),
            "id/alice-acct-agent": sv.make_name_history("id/alice-acct-agent", agent_reg, agent_owner_pol, agent_val_obj, first_height=748000, update_height=749000),
        },
        "txs": {
            agent_aseal_txid: {
                "confirmed_height": 749991,
                "outputs": {"0": {"script_pubkey_hex": _spk_hex(agent_aseal_pol)}},
            },
            seal_txid: {
                "confirmed_height": 749995,
                "inputs": [sv.make_segwit_input(_h32("alice-fund-tx"), 0)],
                "outputs": {
                    "0": {"script_pubkey_hex": _spk_hex(seal_pol)},
                    "1": {"script_pubkey_hex": _spk_hex(alice_owner_pol)},
                },
            },
            iss_txid: {
                "confirmed_height": 749998,
                "inputs": [sv.make_segwit_input(seal_txid, 1, witness_extra=[alice_own["comp"]])],
                "opreturn_hex": iss_opret,
                "outputs": {},
            },
        },
        "manifests": {
            sl.content_addr(alice_man): alice_man,
            sl.content_addr(host_man): host_man,
            sl.content_addr(agent_man): agent_man,
        },
    }
    normalize_chain_fixture(chain_state, materialize_opreturn=False)
    journal_state = {"journal_id": _h32("matrix-journal")}
    executor_cfg = {
        "name": "id/mail-host-a",
        "key": host_rcpt["xonly"],
        "pin": {"name": "id/mail-host-a", "owner_policy": host_owner_pol, "registration": host_reg},
        "mailbox_bindings": {
            "mailbox:id/alice:work": {"name": "id/alice", "owner_policy": alice_owner_pol, "registration": alice_reg},
        },
        "actions": ["mail/list", "mail/read", "mail/send", "agent/tool", "agent/session", "agent/brief", "agent/guardian-message"],
    }
    bundle = {
        "grants": [grant_env],
        "manifests": {
            sl.content_addr(alice_man): alice_man,
            sl.content_addr(host_man): host_man,
            sl.content_addr(agent_man): agent_man,
        },
        "recipient_auth_proof": agent_aproofs[0],
        "recipient_manifest": agent_man,
    }
    keys = {
        "alice_own": alice_own,
        "alice_gr": alice_gr,
        "alice_seal": alice_seal,
        "host_own": host_own,
        "host_rcpt": host_rcpt,
        "agent_req": agent_req,
        "agent_own": agent_own,
    }
    return {
        "invocation": inv_env,
        "bundle": bundle,
        "chain": chain_state,
        "journal": journal_state,
        "executor_cfg": executor_cfg,
        "actual_message_meta": {"folder": "Invoices"},
        "_keys": keys,
        "_alice_man": alice_man,
        "_host_man": host_man,
        "_alice_reg": alice_reg,
        "_host_reg": host_reg,
        "_alice_owner_pol": alice_owner_pol,
        "_host_owner_pol": host_owner_pol,
    }


def _reanchor_grant(fx: dict[str, Any], new_grant_payload: dict[str, Any], signer_sk: bytes | None = None) -> None:
    """Re-sign root grant and update issuance tx + invocation proof_path cleanly."""
    sk = signer_sk or fx["_keys"]["alice_gr"]["sk"]
    g_env = sl.sign_envelope(new_grant_payload, [sk])
    gid = sl.object_id(new_grant_payload)
    iss_txid = _h32("alice-iss-tx")
    iss_prep = {
        "genesis": new_grant_payload["genesis"],
        "grant_content_addr": sl.content_addr(g_env),
        "grant_id": gid,
        "type": "seallink-issuance/1",
    }
    if "contract_id" in new_grant_payload:
        iss_prep["contract_id"] = new_grant_payload["contract_id"]
    fx["chain"]["txs"][iss_txid]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest(iss_prep).hex(), 0x00).hex()
    fx["bundle"]["grants"] = [g_env]
    inv_p = copy.deepcopy(fx["invocation"]["payload"])
    inv_p["proof_path"] = [{"grant_id": gid, "issuance_txid": iss_txid}]
    fx["invocation"] = sl.sign_envelope(inv_p, [fx["_keys"]["agent_req"]["sk"]])


def _base_origin_fixture() -> dict[str, Any]:
    global _CACHED_ORIG_FX
    if _CACHED_ORIG_FX is None:
        _CACHED_ORIG_FX = _build_base_origin_fixture()
    return copy.deepcopy(_CACHED_ORIG_FX)


def _build_base_origin_fixture() -> dict[str, Any]:
    """Build a valid ward origin bundle + authoritative chain state (including civil-registry + guardian assent)."""
    reg_own = _kp("o-reg-own")
    reg_cred = _kp("o-reg-cred")
    disp = _kp("o-disp")
    arb = _kp("o-arb")
    chal = _kp("o-chal")
    ward_init = _kp("o-ward-init")
    ward_gr = _kp("o-ward-gr")
    bind_seal = _kp("o-bind")
    stat_cap = _kp("o-scap")
    stat_end = _kp("o-send")
    rec_disp = _kp("o-rdisp")
    rec_arb = _kp("o-rarb")
    g1_own = _kp("o-g1-own")
    g1_gr = _kp("o-g1-gr")
    g1_seal = _kp("o-g1-seal")
    g2_own = _kp("o-g2-own")
    g2_gr = _kp("o-g2-gr")
    sch_own = _kp("o-sch-own")
    sch_gr = _kp("o-sch-gr")

    reg_owner_pol = {"kind": "key", "pk": reg_own["comp"]}
    reg_outpoint = {"txid": _h32("oreg-tx"), "vout": 0}
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(disp["comp"], arb["comp"])}
    stat_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(stat_cap["comp"], stat_end["comp"])}
    rec_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(rec_disp["comp"], rec_arb["comp"])}
    ward_owner_pol = {"kind": "multisig", "m": 2, "pks": sorted([g1_own["comp"], g2_own["comp"], reg_own["comp"]])}
    g1_pin = {"name": "id/parent-a", "owner_policy": {"kind": "key", "pk": g1_own["comp"]}, "registration": {"txid": _h32("g1-reg"), "vout": 0}}
    g2_pin = {"name": "id/parent-b", "owner_policy": {"kind": "key", "pk": g2_own["comp"]}, "registration": {"txid": _h32("g2-reg"), "vout": 0}}

    salt_maj = _h32("salt-maj")
    salt_g1 = _h32("salt-g1")
    salt_g2 = _h32("salt-g2")
    maj_unix = 2000000000

    quorums = {
        "contract_assent": {"den": 1, "min": 2, "num": 1},
        "custody_change": {"den": 1, "min": 2, "num": 1},
        "effect_grant": {"den": 1, "min": 1, "num": 1},
        "routine_read": {"den": 2, "min": 1, "num": 1},
    }
    origin_p = {
        "binding_seal": {"script_policy": {"kind": "key", "pk": bind_seal["comp"]}, "txid": _h32("obind-tx"), "vout": 0},
        "capacity_authority": {"name": "id/civil-registry", "owner_policy": reg_owner_pol, "registration": reg_outpoint},
        "claims": {
            "intended_name": "id/child-leo",
            "intended_owner_policy": ward_owner_pol,
            "majority_commitment": sl.clause_commit(salt_maj, {"majority_unix": maj_unix}),
        },
        "genesis": GENESIS_MAIN,
        "guardian_policy": {
            "appointment_delay_blocks": 144,
            "arbiter_pk": arb["comp"],
            "challenger_pk": chal["comp"],
            "disposer_pk": disp["comp"],
            "quorums": quorums,
            "revision": 1,
            "revision_size": 2,
            "roster_seal": {"script_policy": vac_pol, "txid": _h32("oroster-tx"), "vout": 0},
            "slots": [
                {"initial_guardian_commitment": sl.clause_commit(salt_g1, g1_pin), "slot": 1, "vacant_utxo": {"txid": _h32("os1-vac"), "vout": 0}},
                {"initial_guardian_commitment": sl.clause_commit(salt_g2, g2_pin), "slot": 2, "vacant_utxo": {"txid": _h32("os2-vac"), "vout": 0}},
            ],
        },
        "issuer": {"name": "id/civil-registry", "owner_policy": reg_owner_pol, "registration": reg_outpoint, "role_policy": {"m": 1, "pks": [reg_cred["xonly"]]}},
        "name_recovery": {
            "arbiter_pk": rec_arb["comp"],
            "delay_blocks": 144,
            "disposer_pk": rec_disp["comp"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": rec_pol, "txid": _h32("orecov-tx"), "vout": 0},
        },
        "network": "main",
        "origin_class": "person",
        "request_sha256": _h32("obirth-req"),
        "status_seal": {"script_policy": stat_pol, "txid": _h32("ostat-tx"), "vout": 0},
        "subject_initial_key": ward_init["xonly"],
        "type": "seallink-origin/1",
    }
    origin_env = sl.sign_envelope(origin_p, [reg_cred["sk"]])
    origin_id = sl.object_id(origin_p)

    binding = {
        "binding_mode": "initial",
        "genesis": GENESIS_MAIN,
        "name": "id/child-leo",
        "network": "main",
        "origin_id": origin_id,
        "owner_policy": ward_owner_pol,
        "registration": {"txid": _h32("oleo-reg"), "vout": 0},
        "seq": 1,
        "type": "seallink-name-binding/1",
    }

    act_pol_1 = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(disp["comp"], g1_seal["comp"])}
    g1_rec_p = {
        "active_policy": act_pol_1,
        "active_vout": 0,
        "activation_mode": "initial",
        "genesis": GENESIS_MAIN,
        "guardian": g1_pin,
        "issuer": origin_p["issuer"],
        "network": "main",
        "origin_id": origin_id,
        "prev_outpoint": {"txid": _h32("os1-vac"), "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"ceiling_height": 1750000, "mode": "calendar", "not_after_unix": maj_unix},
        "type": "seallink-guardian/1",
    }
    g1_rec = sl.sign_envelope(g1_rec_p, [reg_cred["sk"]])
    g1_assent = sl.sign_envelope(
        {
            "expires_at": 1795400000,
            "genesis": GENESIS_MAIN,
            "issued_at": 1795220000,
            "network": "main",
            "nonce": _h32("og1-assent-nonce"),
            "party_id": "slot-1",
            "party_name": "id/parent-a",
            "party_role": "guardian",
            "target_id": sl.object_id(g1_rec_p),
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        },
        [g1_gr["sk"]],
    )
    g1_init_txid = _h32("og1-init-0x12")

    contract = {
        "clause_commitments": [sl.clause_commit(_h32("c0-s"), {"text": "Enrollment"})],
        "contract_salt": _h32("csalt"),
        "genesis": GENESIS_MAIN,
        "machine_clause_indices": [0],
        "network": "main",
        "parties": [
            {"name_pin": {"name": "id/child-leo", "owner_policy": ward_owner_pol, "registration": binding["registration"]}, "party_id": "student-1", "role": "student_ward", "ward_origin_id": origin_id},
            {"name_pin": {"name": "id/school", "owner_policy": {"kind": "key", "pk": sch_own["comp"]}, "registration": {"txid": _h32("sch-reg"), "vout": 0}}, "party_id": "school-1", "role": "school", "signing_policy": {"m": 1, "pks": [sch_gr["xonly"]]}},
        ],
        "profile": "org.seallink/enrollment-v1",
        "seal": {"script_policy": {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(disp["comp"], sch_own["comp"])}, "txid": _h32("ocseal-tx"), "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": 790000, "not_before_height": 750000},
    }

    origin_txid = _h32("oanchor-tx")
    bind_txid = _h32("obind-spend-tx")

    chain = {
        "network": "main",
        "genesis": GENESIS_MAIN,
        "tip_height": 750100,
        "tip_hash": _h32("otip-750100"),
        "tip_header_time": 1795220000,
        "tip_median_time_past": 1795219995,
        "tip_first_sight": 1795220005,
        "now": 1795220010,
        "clock_watermark": 1795219000,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "best_header_height": 750100,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": 750100, "hash": _h32("otip-750100")},
            "end": {"height": 750100, "hash": _h32("otip-750100")},
        },
        "credible_utc_interval": [1795220000, 1795220020],
        "comparison_peers": [{"id": "peer-1", "healthy": True, "height": 750100, "hash_at_tip": _h32("otip-750100")}],
        "blocks": {},
        "names": {
            "id/civil-registry": sv.make_name_history(
                "id/civil-registry", reg_outpoint, reg_owner_pol, {"link": {"cred": reg_cred["xonly"]}}, first_height=748000, update_height=748500
            ),
            "id/parent-a": sv.make_name_history(
                "id/parent-a", g1_pin["registration"], g1_pin["owner_policy"], {"link": {"grant": g1_gr["xonly"]}}, first_height=748000, update_height=748600
            ),
            "id/child-leo": sv.make_name_history(
                "id/child-leo", binding["registration"], ward_owner_pol, {"link": {"origin": origin_id}}, first_height=749005, update_height=749015, firstupdate_self_funded=True
            ),
        },
        "txs": {
            origin_txid: {"confirmed_height": 749000, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(origin_env)).hex(), "outputs": {}},
            _h32("obind-tx"): {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": bind_seal["comp"]}), "spent_by_txid": bind_txid}}},
            bind_txid: {"confirmed_height": 749010, "inputs": [sv.make_segwit_input(_h32("obind-tx"), 0, witness_extra=[bind_seal["comp"]])], "opreturn_hex": sl.encode_opreturn(0x0C, sl.object_id(binding), reg_txid_hex=binding["registration"]["txid"], reg_vout=binding["registration"]["vout"]).hex(), "outputs": {}},
            _h32("ostat-tx"): {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(stat_pol)}}},
            _h32("oroster-tx"): {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_pol)}}},
            _h32("orecov-tx"): {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(rec_pol)}}},
            _h32("os1-vac"): {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_pol), "spent_by_txid": g1_init_txid}}},
            _h32("os2-vac"): {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_pol)}}},
            g1_init_txid: {
                "confirmed_height": 749020,
                "inputs": [make_policy_input(_h32("os1-vac"), 0, vac_pol)],
                "opreturn_hex": sl.encode_opreturn(0x12, sl.content_addr(g1_rec)).hex(),
                "outputs": {"0": {"script_pubkey_hex": _spk_hex(act_pol_1)}},
            },
        },
    }
    normalize_chain_fixture(chain, extra_policies=[vac_pol, stat_pol, rec_pol, act_pol_1, {"kind": "key", "pk": bind_seal["comp"]}], materialize_opreturn=False)
    origin_bundle = {
        "origin": origin_env,
        "origin_anchor_txid": origin_txid,
        "name_binding": binding,
        "name_binding_txid": bind_txid,
        "guardian_records": [g1_rec],
        "guardian_assents": [g1_assent],
        "roster_records": [],
        "initial_guardian_disclosures": {"1": {"salt_hex": salt_g1, "name_pin": g1_pin}},
        "opened_majority_unix": maj_unix,
        "majority_salt_hex": salt_maj,
    }
    return {
        "origin_bundle": origin_bundle,
        "contract": contract,
        "chain": chain,
        "trusted_origin_issuer_pins": [{"name": "id/civil-registry", "registration": reg_outpoint}],
        "_keys": {
            "reg_own": reg_own, "reg_cred": reg_cred, "disp": disp, "arb": arb,
            "ward_gr": ward_gr, "g1_gr": g1_gr, "g2_gr": g2_gr, "sch_gr": sch_gr,
            "stat_cap": stat_cap, "stat_end": stat_end,
        },
        "_origin_id": origin_id,
        "_maj_unix": maj_unix,
        "_rec_pol": rec_pol,
    }


def _contract_fx() -> dict[str, Any]:
    f = _base_invocation_fixture()
    f["executor_cfg"]["name"] = "id/station-a"
    f["executor_cfg"].pop("pin", None)
    f["executor_cfg"]["station_slot_bindings"] = {
        "station:id/station-a:slot1": [{"name": "id/alice", "owner_policy": f["_alice_owner_pol"], "registration": f["_alice_reg"]}]
    }
    c_salt = _h32("c0-salt")
    sess_cap = {"action": "agent/session", "target": "station:id/station-a:slot1", "quotas": [{"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}]}
    c0 = {"machine_terms": {"capabilities": [sess_cap]}, "text": "Isolated session terms"}
    cseal_a = _kp("cseal-a")
    cseal_b = _kp("cseal-b")
    cseal_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(cseal_a["comp"], cseal_b["comp"])}
    c_obj = {
        "clause_commitments": [sl.clause_commit(c_salt, c0)],
        "config_sha256": _h32("cfg-agreed"),
        "contract_salt": _h32("cs-root"),
        "genesis": GENESIS_MAIN,
        "machine_clause_indices": [0],
        "network": "main",
        "parties": [
            {"party_id": "client-1", "role": "client", "signing_policy": {"m": 1, "pks": [f["_keys"]["alice_gr"]["xonly"]]}},
            {"party_id": "worker-1", "role": "worker", "signing_policy": {"m": 1, "pks": [f["_keys"]["agent_req"]["xonly"]]}},
        ],
        "profile": "org.seallink/agent-session-v1",
        "seal": {"script_policy": cseal_pol, "txid": _h32("cseal-tx"), "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": 770000, "not_before_height": 749000},
    }
    cid = sl.object_id(c_obj)
    a1 = sl.sign_envelope({
        "expires_at": 1795400000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main",
        "nonce": _h32("ca-1"), "party_id": "client-1", "party_role": "client", "target_id": cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1",
    }, [f["_keys"]["alice_gr"]["sk"]])
    a2 = sl.sign_envelope({
        "expires_at": 1795400000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main",
        "nonce": _h32("ca-2"), "party_id": "worker-1", "party_role": "worker", "target_id": cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1",
    }, [f["_keys"]["agent_req"]["sk"]])
    a1_tx = _h32("ca-1-0x07-tx")
    a2_tx = _h32("ca-2-0x07-tx")
    gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    gp["executor"] = {"key": f["_keys"]["host_rcpt"]["xonly"], "name": "id/station-a"}
    gp["contract_id"] = cid
    gp["capabilities"] = [sess_cap]
    _reanchor_grant(f, gp)
    inv_p = copy.deepcopy(f["invocation"]["payload"])
    inv_p["action"] = "agent/session"
    inv_p["executor"] = gp["executor"]
    inv_p["target"] = "station:id/station-a:slot1"
    inv_p["arguments"] = {"config_sha256": _h32("cfg-agreed"), "op": "start", "session_slot": "slot1"}
    f["invocation"] = sl.sign_envelope(inv_p, [f["_keys"]["agent_req"]["sk"]])
    f["bundle"]["contract"] = c_obj
    f["bundle"]["contract_assents"] = [a1, a2]
    f["bundle"]["assent_anchors"] = {"client-1": {"txid": a1_tx}, "worker-1": {"txid": a2_tx}}
    f["bundle"]["disclosed_clauses"] = {"0": {"salt_hex": c_salt, "clause": c0}}
    # D22-FIX-17: Fund/confirm contract seal at height 749000 (MTP 1795218980 <= assent issued_at 1795219000, SPEC-05 §2.1)
    # and confirm assent 0x01 anchors at 749500 (MTP 1795219485 >= issued_at, >= seal_h, <= issuance_h 749998)!
    f["chain"]["txs"][_h32("cseal-tx")] = {"block_time": 1795218980, "confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(cseal_pol)}}}
    f["chain"]["txs"][a1_tx] = {"block_time": 1795219485, "confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(a1)).hex(), "outputs": {}}
    f["chain"]["txs"][a2_tx] = {"block_time": 1795219485, "confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(a2)).hex(), "outputs": {}}
    f["executor_cfg"]["runtime_config_sha256"] = _h32("cfg-agreed")
    normalize_chain_fixture(f["chain"], materialize_opreturn=False)
    return f


def _delegation_fx(notary_mode: str = "none", with_stop: bool = False) -> dict[str, Any]:
    if with_stop and notary_mode == "none":
        notary_mode = "optional_stop"
    f = _base_invocation_fixture()
    f["executor_cfg"]["name"] = "id/station-a"
    f["executor_cfg"]["station_slot_bindings"] = {
        "station:id/station-a:tools": [{"name": "id/alice", "owner_policy": f["_alice_owner_pol"], "registration": f["_alice_reg"]}]
    }
    del_k = _kp("del-key")
    cseal_iss = _kp("cseal-iss")
    row_k = _kp("row-coin")
    stop_k = _kp("stop-coin")
    pool_q = {"kind": "seallink/count", "max": "10", "resource": "station:id/station-a:tools", "unit": "calls", "window": "term"}
    row_q = {"kind": "seallink/count", "max": "2", "resource": "station:id/station-a:tools", "unit": "calls", "window": "term"}
    rng: dict[str, Any] = {"count": 2, "first": 0, "script_policy": {"kind": "key", "pk": row_k["comp"]}, "txid": _h32("row-tx")}
    if with_stop:
        rng["stop_txid"] = _h32("stop-tx")
        rng["stop_first"] = 0
        rng["stop_script_policy"] = {"kind": "key", "pk": stop_k["comp"]}
    parent_p = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    parent_p["executor"] = {"key": f["_keys"]["host_rcpt"]["xonly"], "name": "id/station-a"}
    parent_p["capabilities"] = [{"action": "agent/tool", "quotas": [pool_q], "target": "station:id/station-a:tools"}]
    tpl_obj: dict[str, Any] = {
        "capabilities": [{"action": "agent/tool", "quotas": [row_q], "target": "station:id/station-a:tools", "where": {"tool_name": {"in": ["pytest"]}}}],
        "executor": parent_p["executor"],
        "notary_mode": notary_mode,
        "recipient_rule": {"key": f["_keys"]["agent_req"]["xonly"], "mode": "exact_key"},
    }
    del_obj: dict[str, Any] = {
        "child_seal_key": cseal_iss["comp"],
        "groups": [{
            "ranges": [rng],
            "template": tpl_obj,
        }],
        "key": del_k["xonly"],
        "pools": [pool_q],
    }
    if notary_mode in ("optional_stop", "required_act"):
        not_own = _kp("notary-own")
        not_rk = _kp("notary-role")
        not_opol = {"kind": "key", "pk": not_own["comp"]}
        not_reg = {"txid": _h32("notary-reg"), "vout": 0}
        tpl_obj["notary_name"] = "id/notary-1"
        del_obj["notaries"] = [{
            "name": "id/notary-1",
            "owner_policy": not_opol,
            "registration": not_reg,
        }]
        # D22-FIX-17: Materialize id/notary-1 in chain.names so strict notary name resolution succeeds!
        f["chain"]["names"]["id/notary-1"] = sv.make_name_history(
            "id/notary-1", not_reg, not_opol, {"link": {"notary": not_rk["xonly"]}}, first_height=748000, update_height=749000
        )
    parent_p["delegate"] = del_obj
    parent_env = sl.sign_envelope(parent_p, [f["_keys"]["alice_gr"]["sk"]])
    pid = sl.object_id(parent_p)
    cseal_pol = {"kind": "key", "pk": cseal_iss["comp"]}
    child_p = {
        "capabilities": [{"action": "agent/tool", "quotas": [row_q], "target": "station:id/station-a:tools", "where": {"tool_name": {"eq": "pytest"}}}],
        "executor": parent_p["executor"],
        "genesis": GENESIS_MAIN,
        "network": "main",
        "not_after_height": 755000,
        "not_before_height": 750000,
        "parent": {"grant_id": pid, "ordinal": 1},
        "recent_block": parent_p["recent_block"],
        "recipient": {"key": f["_keys"]["agent_req"]["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": cseal_pol, "txid": _h32("child-seal-tx"), "vout": 0}},
        "type": "seallink-grant/1",
    }
    child_env = sl.sign_envelope(child_p, [del_k["sk"]])
    cid = sl.object_id(child_p)
    p_itx = _h32("p-iss-tx")
    c_itx = _h32("c-iss-tx")
    f["chain"]["txs"].pop(_h32("alice-iss-tx"), None)
    f["chain"]["txs"][_h32("alice-seal-tx")]["outputs"]["1"]["spent_by_txid"] = p_itx
    f["chain"]["txs"][p_itx] = {
        "confirmed_height": 749998,
        "inputs": [sv.make_segwit_input(_h32("alice-seal-tx"), 1, witness_extra=[f["_keys"]["alice_own"]["comp"]])],
        "opreturn_hex": sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(parent_env), "grant_id": pid, "type": "seallink-issuance/1"}).hex()).hex(),
        "outputs": {},
    }
    f["chain"]["txs"][c_itx] = {
        "confirmed_height": 749999,
        "inputs": [
            sv.make_segwit_input(_h32("row-tx"), 0, witness_extra=[row_k["comp"]]),
            sv.make_segwit_input(_h32("child-seal-tx"), 1, witness_extra=[cseal_iss["comp"]]),
        ],
        "opreturn_hex": sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(child_env), "grant_id": cid, "type": "seallink-issuance/1"}).hex()).hex(),
        "outputs": {},
    }
    row_spk_hex = _spk_hex({"kind": "key", "pk": row_k["comp"]})
    f["chain"]["txs"][_h32("row-tx")] = {
        "confirmed_height": 749985,
        "outputs": {
            "0": {"script_pubkey_hex": row_spk_hex, "spent_by_txid": c_itx},
            "1": {"script_pubkey_hex": row_spk_hex},
        },
    }
    f["chain"]["txs"][_h32("child-seal-tx")] = {
        "confirmed_height": 749995,
        "inputs": [sv.make_segwit_input(_h32("cseal-fund"), 0)],
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(cseal_pol)}, "1": {"script_pubkey_hex": _spk_hex(cseal_pol), "spent_by_txid": c_itx}},
    }
    if with_stop:
        stop_pol = {"kind": "key", "pk": stop_k["comp"]}
        f["chain"]["txs"][_h32("stop-tx")] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": _spk_hex(stop_pol)}}}
        f["_stop_pol"] = stop_pol
    normalize_chain_fixture(f["chain"], materialize_opreturn=False)
    # D22-FIX-17: Supply host-observed raw_input_hex + executed_resource_path for agent/tool (PROFILE-agent-v1 §4)!
    raw_in = b'{"cmd":"pytest","args":["-q"]}'
    inv_p = copy.deepcopy(f["invocation"]["payload"])
    inv_p["action"] = "agent/tool"
    inv_p["executor"] = parent_p["executor"]
    inv_p["target"] = "station:id/station-a:tools"
    inv_p["arguments"] = {"input_sha256": sl.sha256(raw_in).hex(), "max_output_bytes": "1024", "resource_path": "/workspace/tests", "tool_name": "pytest"}
    inv_p["proof_path"] = [{"grant_id": pid, "issuance_txid": p_itx}, {"grant_id": cid, "issuance_txid": c_itx}]
    f["invocation"] = sl.sign_envelope(inv_p, [f["_keys"]["agent_req"]["sk"]])
    f["raw_input_hex"] = raw_in.hex()
    f["executed_resource_path"] = "/workspace/tests"
    f["bundle"]["grants"] = [parent_env, child_env]
    f["_del_k"] = del_k
    return f


def make_policy_input(
    prev_txid: str,
    prev_vout: int,
    policy: dict[str, Any],
    *,
    sighash: int = 0x01,
) -> dict[str, Any]:
    """Construct a Profile-W SegWit v0 input whose trailing witness item matches compile_script_policy(policy)."""
    spk, ws = sl.compile_script_policy(policy)
    wit = _policy_witness_for_spk(policy, sighash=sighash)
    if wit is not None:
        return {
            "prev_txid": prev_txid,
            "prev_vout": prev_vout,
            "script_sig_hex": "",
            "prevout_script_pubkey_hex": spk.hex(),
            "witness": wit,
        }
    if ws is None:
        return sv.make_segwit_input(
            prev_txid,
            prev_vout,
            sighash=sighash,
            witness_extra=[policy["pk"]],
            prevout_script_pubkey_hex=spk.hex(),
        )
    sig_hex = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + f"{sighash:02x}"
    return {
        "prev_txid": prev_txid,
        "prev_vout": prev_vout,
        "script_sig_hex": "",
        "prevout_script_pubkey_hex": spk.hex(),
        "witness": ["", sig_hex, sig_hex, ws.hex()],
    }


def _strip_private(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_private(v) for k, v in obj.items() if not k.startswith("_")}
    if isinstance(obj, list):
        return [_strip_private(v) for v in obj]
    return obj


def execute_matrix_case(case: dict[str, Any], *, require_jsonschema: bool = True) -> str | None:
    """Execute one refusal-coverage-matrix case using ONLY seallink_verifier / seallink_ref.
    Returns the computed refusal code (or None if admitted). NEVER reads case['expected_refusal'].
    """
    runner = case["runner"]
    inp = case["inputs"]
    if "enabled_modules" in inp:
        eff_mods = inp["enabled_modules"]
    elif case.get("module") in sv.ALL_OPTIONAL_MODULES:
        eff_mods = ["core", case["module"]]
    else:
        eff_mods = None
    v = sv.Tier1Verifier(
        enabled_profiles=frozenset({"seallink_v2"}) if runner in {"pqc_wire_v2", "controller_v2", "core_v2"} else frozenset({"seallink_v1"}),
        pinned_network=inp.get("pinned_network", "main"),
        pinned_genesis=inp.get("pinned_genesis", GENESIS_MAIN),
        operator_min_depth=inp.get("operator_min_depth", 1),
        allow_window_only=inp.get("allow_window_only", False),
        trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"),
        enforce_schemas=True,
        require_jsonschema=require_jsonschema,
        enabled_modules=eff_mods,
    )
    _def_scope_m = (v.pinned_network, v.pinned_genesis)

    def _from_j_m(cfg_j: dict[str, Any]) -> sv.FencedJournal:
        return sv.FencedJournal.from_dict(cfg_j, default_chain_scope=_def_scope_m)

    if runner == "wire_raw":
        ok, res = v.verify_wire_bytes(bytes.fromhex(inp["raw_hex"]), max_bytes_override=inp.get("max_bytes"))
        return None if ok else res
    if runner == "core_v2":
        journal = sv.FencedJournalV2(_h32("core-v2"), chain_scope=_def_scope_m)
        result = v.admit_and_reserve_v2(inp["invocation"], inp["grant"], inp["presentation"],
                                        sv.ChainView(inp["chain"]), inp["executor_cfg"], journal)
        assert not journal.entries and journal.external_witness["pos"] == 0
        return result.refusal_code
    if runner == "controller_v2":
        return v.resolve_controller_v2(inp["name"], sv.ChainView(inp["chain"]), inp["proof_bundle"])[1]
    if runner == "pqc_wire_v2":
        ok, result = v.verify_wire_v2(inp["envelope"], policy_cfg=inp.get("policy_cfg"))
        return None if ok else result
    if runner == "script_parse":
        try:
            sl.parse_name_output(bytes.fromhex(inp["script_hex"]))
            return None
        except ValueError as exc:
            return str(exc)
    if runner == "opreturn_decode":
        try:
            sl.decode_opreturn(bytes.fromhex(inp["script_hex"]))
            return None
        except ValueError as exc:
            return str(exc)
    if runner == "invocation":
        chain = sv.ChainView(inp["chain"])
        journal = _from_j_m(inp["journal"])
        res = v.verify_invocation(
            inp["invocation"],
            inp["bundle"],
            chain,
            journal,
            inp["executor_cfg"],
            use_txid=inp.get("use_txid"),
            actual_message_meta=inp.get("actual_message_meta"),
            raw_body_bytes=bytes.fromhex(inp["raw_body_hex"]) if inp.get("raw_body_hex") is not None else None,
            raw_input_bytes=bytes.fromhex(inp["raw_input_hex"]) if inp.get("raw_input_hex") is not None else None,
            raw_brief_bytes=bytes.fromhex(inp["raw_brief_hex"]) if inp.get("raw_brief_hex") is not None else None,
            executed_resource_path=inp.get("executed_resource_path"),
        )
        return res.refusal_code
    if runner == "assent":
        chain = sv.ChainView(inp["chain"])
        res = v.verify_assent(
            inp["assent"],
            inp["contract"],
            inp.get("origin_bundle"),
            chain,
            origin_bundles_by_oid=inp.get("origin_bundles_by_oid"),
        )
        return res.refusal_code
    if runner == "origin_status":
        chain = sv.ChainView(inp["chain"])
        _, err = v.verify_origin_and_status(inp["origin_bundle"], chain, assert_binding_id=inp.get("assert_binding_id"))
        return err
    if runner == "credential":
        chain = sv.ChainView(inp["chain"])
        journal = _from_j_m(inp["journal"]) if "journal" in inp else None
        res = v.verify_credential(
            inp["credential"],
            inp.get("anchor_txid"),
            chain,
            journal=journal,
            log_ctx=inp.get("log_ctx"),
            allow_reinstatement=inp.get("allow_reinstatement", True),
            trusted_epoch_anchor=inp.get("trusted_epoch_anchor"),
        )
        return res.refusal_code
    if runner == "notary_act":
        chain = sv.ChainView(inp["chain"])
        journal = _from_j_m(inp["journal"]) if "journal" in inp else None
        res = v.verify_notary_act(
            inp["notary_act"],
            inp.get("anchor_txid"),
            chain,
            journal=journal,
            log_ctx=inp.get("log_ctx"),
            allow_reinstatement=inp.get("allow_reinstatement", True),
            trusted_epoch_anchor=inp.get("trusted_epoch_anchor"),
            withdrawal_doc=inp.get("withdrawal_doc"),
        )
        return res.refusal_code
    if runner == "auth_challenge":
        chain = sv.ChainView(inp["chain"])
        journal = _from_j_m(inp["journal"])
        res = v.verify_auth_challenge(
            inp["challenge"],
            chain,
            journal,
            inp["service_id"],
            inp.get("manifests"),
            auth_proof=inp.get("auth_proof"),
            expected_audience=inp.get("expected_audience"),
            expected_rp_id=inp.get("expected_rp_id"),
            expected_origin_hosts=inp.get("expected_origin_hosts") or inp.get("expected_hosts"),
            origin_bundle=inp.get("origin_bundle"),
            account_upgraded=inp.get("account_upgraded", False),
            executor_cfg=inp.get("executor_cfg"),
        )
        return res.refusal_code
    if runner == "owner_command":
        chain = sv.ChainView(inp["chain"])
        journal = _from_j_m(inp["journal"]) if "journal" in inp else None
        res = v.verify_owner_command(
            inp["command"],
            inp.get("device_proof"),
            inp["is_foreign_service"],
            chain,
            journal=journal,
            trust_root_pin=inp.get("trust_root_pin"),
            expected_target_executor=inp.get("expected_target_executor"),
            expected_rp_id=inp.get("expected_rp_id"),
            expected_hosts=inp.get("expected_origin_hosts") or inp.get("expected_hosts"),
            owner_manifest=inp.get("owner_manifest"),
            presented_manifests=inp.get("manifests"),
            origin_bundle=inp.get("origin_bundle"),
            paired_statement=inp.get("paired_statement") or inp.get("config_statement"),
            paired_statement_device_proof=inp.get("paired_statement_device_proof"),
            expected_config_bytes=(inp["expected_config_bytes"].encode("utf-8") if isinstance(inp.get("expected_config_bytes"), str) else None),
            executor_cfg=inp.get("executor_cfg"),
        )
        return res.refusal_code
    if runner == "bearer_session":
        chain = sv.ChainView(inp["chain"])
        journal = _from_j_m(inp["journal"])
        res = v.verify_bearer_session(
            inp["token"],
            inp["slot_binding"],
            chain,
            journal,
            grant_env=inp.get("grant_env"),
            parent_grant_env=inp.get("parent_grant_env"),
            contract_env=inp.get("contract_env"),
            framework_contract_env=inp.get("framework_contract_env"),
            disclosed_clauses=inp.get("disclosed_clauses"),
            framework_disclosed_clauses=inp.get("framework_disclosed_clauses"),
            executor_cfg=inp.get("executor_cfg"),
            presented_manifests=inp.get("manifests"),
            origin_bundle=inp.get("origin_bundle"),
            origin_bundles_by_oid=inp.get("origin_bundles_by_oid"),
            action=inp.get("action"),
            target=inp.get("target"),
            arguments=inp.get("arguments"),
            actual_message_meta=inp.get("actual_message_meta"),
            raw_body_bytes=bytes.fromhex(inp["raw_body_hex"]) if inp.get("raw_body_hex") is not None else None,
            raw_brief_bytes=bytes.fromhex(inp["raw_brief_hex"]) if inp.get("raw_brief_hex") is not None else None,
            raw_input_bytes=bytes.fromhex(inp["raw_input_hex"]) if inp.get("raw_input_hex") is not None else None,
            executed_resource_path=inp.get("executed_resource_path"),
        )
        return res.refusal_code
    if runner == "migration":
        chain = sv.ChainView(inp["chain"])
        journal = _from_j_m(inp["journal"])
        res = v.verify_migration(
            inp["migration"],
            inp["export_bundle"],
            journal,
            chain,
            inp.get("manifests"),
            holder_assent=inp.get("holder_assent"),
            dest_accept_stmt=inp.get("dest_accept_stmt"),
            origin_bundle=inp.get("origin_bundle"),
            origin_bundles_by_oid=inp.get("origin_bundles_by_oid"),
            local_executor_pin=inp.get("local_executor_pin"),
            mode=inp.get("mode", "activate"),
        )
        return res.refusal_code
    if runner == "federation":
        chain = sv.ChainView(inp["chain"]) if "chain" in inp else None
        journal = _from_j_m(inp["journal"]) if "journal" in inp else None
        res = v.verify_federation_disclosure(inp["policy"], inp["peer_ctx"], inp["grant"], chain=chain, presented_manifests=inp.get("manifests"), journal=journal)
        return res.refusal_code
    if runner == "log_checkpoint":
        chain = sv.ChainView(inp["chain"])
        journal = _from_j_m(inp["journal"]) if "journal" in inp else None
        res = v.verify_log_checkpoint(
            inp["checkpoint"],
            inp.get("checkpoint_txid"),
            chain,
            prev_cp_env=inp.get("prev_checkpoint"),
            prev_cp_txid=inp.get("prev_checkpoint_txid"),
            genesis_seal=inp.get("genesis_seal"),
            journal=journal,
            required_depth=inp.get("required_depth"),
            trusted_epoch_anchor=inp.get("trusted_epoch_anchor"),
            head_inclusion_proof=inp.get("head_inclusion_proof"),
            head_consistency_proof=inp.get("head_consistency_proof"),
            reorg_prev_checkpoint=inp.get("reorg_prev_checkpoint"),
            reorg_prev_checkpoint_txid=inp.get("reorg_prev_checkpoint_txid"),
            reorg_prev_checkpoints_proof=inp.get("reorg_prev_checkpoints_proof"),
            reorg_prev_consistency_proof=inp.get("reorg_prev_consistency_proof"),
        )
        return res.refusal_code
    if runner == "artifact_ticket":
        chain = sv.ChainView(inp["chain"])
        journal = _from_j_m(inp["journal"]) if "journal" in inp else None
        res = v.verify_artifact_ticket(
            inp["ticket"],
            inp["policy"],
            chain,
            journal=journal,
            provisional_revocations=inp.get("provisional_revocations"),
        )
        return res.refusal_code
    raise ValueError(f"Unknown matrix runner: {runner}")


def build_refusal_coverage_matrix() -> dict[str, Any]:
    cases: list[dict[str, Any]] = []

    MODULE_BY_CODE = {
        "SESSION_INVALID": "bearer-sessions",
        "SERVICE_MIGRATION_INVALID": "service-migration",
        "FEDERATION_POLICY_DENIED": "federated-screening",
        "TICKET_PROOF_INVALID": "artifact-notarization",
        "ARTIFACT_POLICY_DENIED": "artifact-notarization",
    }

    def add(
        code: str,
        rule: str,
        runner: str,
        inputs: dict[str, Any],
        *,
        module: str | None = None,
        normalize_chain: bool = True,
        allow_malformed_chain: bool = False,
    ) -> None:
        preserve_orphans = inputs.get("_preserve_orphan_txids", ()) if isinstance(inputs, dict) else ()
        preserve_no_bt = inputs.get("_preserve_missing_block_time_txids", ()) if isinstance(inputs, dict) else ()
        preserve_bad_wit = inputs.get("_preserve_bad_witness_txids", ()) if isinstance(inputs, dict) else ()
        clean_inputs = _strip_private(inputs)
        ensure_guardian_assent_anchors_in_inputs(clean_inputs, preserve_missing_block_time_txids=preserve_no_bt)
        if normalize_chain and "chain" in clean_inputs and isinstance(clean_inputs["chain"], dict):
            normalize_chain_fixture(
                clean_inputs["chain"],
                preserve_orphan_txids=preserve_orphans,
                preserve_missing_block_time_txids=preserve_no_bt,
                preserve_bad_witness_txids=preserve_bad_wit,
                wire_context=clean_inputs,
                upgrade_witness_w=(code != "CHAIN_TX_CONSTRUCTION"),
                strip_bare_opreturn=(code not in ("CHAIN_FRAME_INVALID", "CHAIN_TX_CONSTRUCTION")),
                preserve_blocks_integrity=(runner == "chain_obs" or code in ("CHAIN_OBSERVATION_VOID", "CHAIN_UNHEALTHY", "CHAIN_CLOCK_ERROR")),
            )
        mod = module if module is not None else MODULE_BY_CODE.get(code, "core")
        case: dict[str, Any] = {"code": code, "module": mod, "rule": rule, "runner": runner, "inputs": clean_inputs, "expected_refusal": code}
        if allow_malformed_chain:
            case["allow_malformed_chain"] = True
        got = execute_matrix_case(case)
        assert got == code, f"Matrix case {code} failed self-check: got {got!r}"
        cases.append(case)

    # ---- 1. WIRE_* (13 codes) ----
    add("WIRE_SIZE", "SL-WIRE-001", "wire_raw", {"raw_hex": b'{"a":"01234567890123456789"}'.hex(), "max_bytes": 16})
    add("WIRE_JSON", "SL-WIRE-002", "wire_raw", {"raw_hex": (b"\xef\xbb\xbf" + b'{"a":1}').hex()})
    add("WIRE_DUPLICATE", "SL-WIRE-003", "wire_raw", {"raw_hex": b'{"a":1,"a":2}'.hex()})
    add("WIRE_VALUE", "SL-WIRE-004", "wire_raw", {"raw_hex": b'{"a":null}'.hex()})
    add("WIRE_NUMBER", "SL-WIRE-007", "wire_raw", {"raw_hex": b'{"a":1.5}'.hex()})
    # WIRE_INTEGER: window_only > 12 blocks
    fx_wi = _base_invocation_fixture()
    gp_wi = copy.deepcopy(fx_wi["bundle"]["grants"][0]["payload"])
    gp_wi["revocation"] = {"mode": "window_only"}
    gp_wi["not_after_height"] = 750100
    g_wi = sl.sign_envelope(gp_wi, [fx_wi["_keys"]["alice_gr"]["sk"]])
    add("WIRE_INTEGER", "SL-WIRE-008", "wire_raw", {"raw_hex": sl.jcs_encode(g_wi).hex()})
    add("WIRE_STRING", "SL-WIRE-005", "wire_raw", {"raw_hex": b'{"a":"bad\x7fstr"}'.hex()})
    add("WIRE_NOT_CANONICAL", "SL-WIRE-006", "wire_raw", {"raw_hex": b'{"b":1,"a":2}'.hex()})
    add("WIRE_TYPE", "SL-WIRE-010", "wire_raw", {"raw_hex": b'{"type":"seallink-unknown/99"}'.hex()})
    # WIRE_MEMBER: single-defect unknown member on valid typed object (W-9: missing type is WIRE_TYPE)
    fx_wm = _base_invocation_fixture()
    gp_wm = copy.deepcopy(fx_wm["bundle"]["grants"][0]["payload"])
    gp_wm["unknown_field"] = 1
    g_wm = sl.sign_envelope(gp_wm, [fx_wm["_keys"]["alice_gr"]["sk"]])
    add("WIRE_MEMBER", "SL-WIRE-010", "wire_raw", {"raw_hex": sl.jcs_encode(g_wm).hex()})
    # WIRE_KEY: invalid x-only pubkey (not on secp256k1)
    bad_pk = None
    for cand in range(1, 200):
        hx = f"{cand:064x}"
        if not sl.is_valid_xonly_pubkey(hx):
            bad_pk = hx
            break
    assert bad_pk is not None
    fx_wk = _base_invocation_fixture()
    g_wk = copy.deepcopy(fx_wk["bundle"]["grants"][0])
    g_wk["signatures"]["policy"]["pks"] = [bad_pk]
    add("WIRE_KEY", "SL-WIRE-012", "wire_raw", {"raw_hex": sl.jcs_encode(g_wk).hex()})
    # WIRE_SIGNATURE: tampered signature byte
    fx_ws = _base_invocation_fixture()
    g_ws = copy.deepcopy(fx_ws["bundle"]["grants"][0])
    s0 = g_ws["signatures"]["sigs"][0]["sig"]
    g_ws["signatures"]["sigs"][0]["sig"] = ("0" if s0[0] != "0" else "1") + s0[1:]
    add("WIRE_SIGNATURE", "SL-WIRE-013", "wire_raw", {"raw_hex": sl.jcs_encode(g_ws).hex()})
    # WIRE_CONSTRAINT: unsorted `in` array
    fx_wc = _base_invocation_fixture()
    gp_wc = copy.deepcopy(fx_wc["bundle"]["grants"][0]["payload"])
    gp_wc["capabilities"][0]["where"] = {"folder": {"in": ["Zeta", "Alpha"]}}
    g_wc = sl.sign_envelope(gp_wc, [fx_wc["_keys"]["alice_gr"]["sk"]])
    add("WIRE_CONSTRAINT", "SL-WIRE-016", "wire_raw", {"raw_hex": sl.jcs_encode(g_wc).hex()})

    # ---- 2. CHAIN_* & SEAL_* (13 codes) ----
    fx = _base_invocation_fixture()
    fx["chain"]["genesis"] = _h32("wrong-genesis")
    add("CHAIN_MISMATCH", "SL-LDGR-003", "invocation", fx)

    fx = _base_invocation_fixture()
    fx["chain"]["in_ibd"] = True
    add("CHAIN_UNHEALTHY", "SL-LDGR-008", "invocation", fx)

    fx = _base_invocation_fixture()
    fx["chain"]["comparison_peers"] = [{"id": "peer-1", "healthy": True, "height": 750011, "hash_at_tip": _h32("peer-ahead")}]
    add("CHAIN_NODE_DISAGREEMENT", "SL-LDGR-008", "invocation", fx)

    fx = _base_invocation_fixture()
    fx["chain"]["clock_watermark"] = fx["chain"]["now"] + 100
    add("CHAIN_CLOCK_ERROR", "SL-LDGR-008", "invocation", fx)

    fx = _base_invocation_fixture()
    fx["chain"]["tip_header_time"] = fx["chain"]["now"] - 6000
    fx["chain"]["tip_median_time_past"] = fx["chain"]["tip_header_time"] - 5
    add("CHAIN_TIP_STALE", "SL-LDGR-008", "invocation", fx)

    fx = _base_invocation_fixture()
    fx["chain"]["rebracket_tip"] = {"height": 750011, "hash": _h32("tip-changed")}
    add("CHAIN_OBSERVATION_VOID", "SL-LDGR-008", "invocation", fx, allow_malformed_chain=True)

    legacy_tail = bytes.fromhex("76a914" + "11" * 20 + "88ac")
    bad_name_script = sl.encode_name_output("NAME_UPDATE", legacy_tail, name=b"id/alice", value=b"{}")
    add("CHAIN_SCRIPT_UNSUPPORTED", "SL-LDGR-005", "script_parse", {"script_hex": bad_name_script.hex()})

    fx = _base_invocation_fixture()
    # Non-empty scriptSig on issuance tx input -> violates Witness Profile W!
    fx["chain"]["txs"][_h32("alice-iss-tx")]["inputs"][0]["script_sig_hex"] = "483045"
    add("CHAIN_TX_CONSTRUCTION", "SL-LDGR-009", "invocation", fx)

    reserved_06 = bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x06, 0x22, 0x01]) + bytes.fromhex(_h32("r06")) + bytes([0x00])
    add("CHAIN_FRAME_INVALID", "SL-LDGR-010", "opreturn_decode", {"script_hex": reserved_06.hex()})

    fx = _base_invocation_fixture()
    fx["chain"]["txs"][_h32("alice-iss-tx")]["confirmed_height"] = 750010
    fx["operator_min_depth"] = 6
    add("CHAIN_DEPTH_INSUFFICIENT", "SL-LDGR-008", "invocation", fx)

    fx = _base_invocation_fixture()
    fx["chain"]["blocks"] = {_h32("recent-blk-749990"): 749000}
    add("CHAIN_RECENCY_INVALID", "SL-LDGR-008", "invocation", fx)

    fx = _base_invocation_fixture()
    del fx["chain"]["txs"][_h32("alice-seal-tx")]["outputs"]["0"]
    add("SEAL_UNAVAILABLE", "SL-LDGR-011", "invocation", fx)

    fx = _base_invocation_fixture()
    _rev_sp_tx = _h32("revoke-tx")
    _rev_seal_pol = fx["bundle"]["grants"][0]["payload"]["revocation"]["seal"]["script_policy"]
    fx["chain"]["txs"][_h32("alice-seal-tx")]["outputs"]["0"]["spent_by_txid"] = _rev_sp_tx
    fx["chain"]["txs"][_rev_sp_tx] = {
        "confirmed_height": 750005,
        "inputs": [make_policy_input(_h32("alice-seal-tx"), 0, _rev_seal_pol)],
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(_rev_seal_pol), "value_sat": 990000}},
    }
    add("SEAL_SPENT", "SL-LDGR-011", "invocation", fx)

    # ---- 3. NAME_*, MANIFEST_*, AUTH_*, DEVICE_* (14 codes — ALL derived from history/scripts!) ----
    fx = _base_invocation_fixture()
    del fx["chain"]["names"]["id/alice"]
    add("NAME_NOT_FOUND", "SL-IDEN-004", "invocation", fx)

    fx = _base_invocation_fixture()
    # Last update at 714010 + D(36000) == 750010 == tip_height -> derived NAME_EXPIRED!
    fx["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice",
        fx["_alice_reg"],
        fx["_alice_owner_pol"],
        {"link": {"grant": fx["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(fx["_alice_man"]), "s": 1}},
        first_height=710000,
        update_height=714010,
    )
    add("NAME_EXPIRED", "SL-LDGR-003", "invocation", fx)

    fx = _base_invocation_fixture()
    other_k = _kp("hijacker")
    fx["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice",
        fx["_alice_reg"],
        {"kind": "key", "pk": other_k["comp"]},
        {"link": {"grant": fx["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(fx["_alice_man"]), "s": 1}},
    )
    add("NAME_OWNER_MISMATCH", "SL-IDEN-004", "invocation", fx)

    fx = _base_invocation_fixture()
    # Funding-wallet FIRSTUPDATE with no owner-authored SIGHASH_ALL NAME_UPDATE -> derived NAME_WRITER_UNVERIFIED!
    fx["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice",
        fx["_alice_reg"],
        fx["_alice_owner_pol"],
        {"link": {"grant": fx["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(fx["_alice_man"]), "s": 1}},
        first_height=749000,
        first_only=True,
    )
    add("NAME_WRITER_UNVERIFIED", "SL-LDGR-007", "invocation", fx)

    fx = _base_invocation_fixture()
    # Truncated history chain -> derived NAME_HISTORY_UNAVAILABLE!
    fx["chain"]["names"]["id/alice"]["history_truncated"] = True
    add("NAME_HISTORY_UNAVAILABLE", "SL-IDEN-004", "invocation", fx)

    fx = _base_invocation_fixture()
    # Role key reused across grant and nostr inside encoded NAME_UPDATE script -> derived NAME_VALUE_INVALID!
    dup_pk = fx["_keys"]["alice_gr"]["xonly"]
    fx["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice",
        fx["_alice_reg"],
        fx["_alice_owner_pol"],
        {"link": {"grant": dup_pk}, "nostr": dup_pk},
    )
    add("NAME_VALUE_INVALID", "SL-IDEN-003", "invocation", fx)

    fx = _base_invocation_fixture()
    # Name update AFTER recent_block (749990) rotates link.grant -> derived NAME_ROLE_CHANGED!
    rot_gr = _kp("alice-grant-rotated")
    fx["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice",
        fx["_alice_reg"],
        fx["_alice_owner_pol"],
        {"link": {"grant": fx["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(fx["_alice_man"]), "s": 1}},
        first_height=748000,
        update_height=749000,
        extra_updates=[{
            "txid": _h32("alice-role-rot-upd"),
            "confirmed_height": 749995,
            "value": {"link": {"grant": rot_gr["xonly"]}, "m": {"h": sl.content_addr(fx["_alice_man"]), "s": 1}},
        }],
    )
    add("NAME_ROLE_CHANGED", "SL-IDEN-003", "invocation", fx)

    # MANIFEST_* via executor_ref
    def _eref_fx() -> dict[str, Any]:
        f = _base_invocation_fixture()
        gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
        del gp["executor"]
        gp["executor_ref"] = {"label": "work", "provider_of": "id/alice", "service_type": "mail"}
        _reanchor_grant(f, gp)
        return f

    fx = _eref_fx()
    fx["bundle"]["manifests"] = {}
    fx["chain"]["manifests"] = {}
    add("MANIFEST_UNAVAILABLE", "SL-IDEN-009", "invocation", fx)

    fx = _eref_fx()
    bad_man = copy.deepcopy(fx["_alice_man"])
    bad_man["seq"] = 99
    fx["bundle"]["manifests"] = {"id/alice": bad_man}
    fx["chain"]["manifests"] = {}
    add("MANIFEST_MISMATCH", "SL-IDEN-009", "invocation", fx)

    fx = _eref_fx()
    fx["journal"]["manifest_heads"] = [{
        "anchoring_txid": fx["chain"]["names"]["id/alice"]["updates"][-1]["txid"],
        "anchoring_txid_active": True,
        "name": "id/alice",
        "reg_key": f"{_h32('alice-reg')}:0",
        "seq": 5,
        "sha256": _h32("newer-man"),
    }]
    add("MANIFEST_ROLLBACK", "SL-IDEN-008", "invocation", fx)

    # AUTH_* (3 codes — Draft 2020-12 schema-valid AuthChallenge with network/genesis/auth_alg!)
    auth_k = _kp("auth-key")
    auth_seal_k = _kp("auth-seal")
    auth_chal_p = {
        "auth_alg": "bip340",
        "auth_pubkey": auth_k["xonly"],
        "expires_at": 1795220005,
        "genesis": GENESIS_MAIN,
        "issued_at": 1795219950,
        "name": "id/alice",
        "network": "main",
        "nonce": _h32("auth-n1"),
        "service_id": "id/mail-host-a",
        "type": "seallink-auth-challenge/1",
    }
    auth_chal = sl.sign_envelope(auth_chal_p, [auth_k["sk"]])
    fx_a = _base_invocation_fixture()
    add("AUTH_CHALLENGE_EXPIRED", "SL-IDEN-010", "auth_challenge", {
        "challenge": auth_chal,
        "chain": fx_a["chain"],
        "journal": {"journal_id": _h32("aj"), "auth_nonces": {_h32("auth-n1"): {"purpose": "auth-challenge", "used": False, "service_id": "id/mail-host-a", "issued_at": 1795219950, "expires_at": 1795220005}}},
        "service_id": "id/mail-host-a",
        "manifests": fx_a["bundle"]["manifests"],
    })

    auth_chal_p2 = {**auth_chal_p, "issued_at": 1795220000, "expires_at": 1795220100}
    auth_chal2 = sl.sign_envelope(auth_chal_p2, [auth_k["sk"]])
    add("AUTH_CHALLENGE_INVALID", "SL-IDEN-010", "auth_challenge", {
        "challenge": auth_chal2,
        "chain": fx_a["chain"],
        "journal": {"journal_id": _h32("aj2"), "auth_nonces": {_h32("auth-n1"): {"purpose": "auth-challenge", "used": True, "service_id": "id/mail-host-a", "issued_at": 1795220000, "expires_at": 1795220100}}},
        "service_id": "id/mail-host-a",
        "manifests": fx_a["bundle"]["manifests"],
    })

    add("AUTH_KEY_UNPINNED", "SL-IDEN-010", "auth_challenge", {
        "challenge": auth_chal2,
        "chain": fx_a["chain"],
        "journal": {"journal_id": _h32("aj3"), "auth_nonces": {_h32("auth-n1"): {"purpose": "auth-challenge", "used": False, "service_id": "id/mail-host-a", "issued_at": 1795220000, "expires_at": 1795220100}}},
        "service_id": "id/mail-host-a",
        "manifests": fx_a["bundle"]["manifests"],
    })

    # DEVICE_UNAUTHORIZED (strictly Draft 2020-12 schema-valid OwnerCommand + DeviceEntryProof!)
    dev_k = _kp("dev-l1")
    cmd_p = {
        "arguments": {"scope": "all"},
        "command": "keyholder-halt",
        "exp": 1795220300,
        "genesis": GENESIS_MAIN,
        "iat": 1795220000,
        "level": 2,
        "network": "main",
        "nonce": _h32("cmd-n1"),
        "owner": "id/alice",
        "target_executor": "id/station-a",
        "type": "seallink-owner-command/1",
    }
    cmd_env = sl.sign_envelope(cmd_p, [dev_k["sk"]])
    _, dev_proofs = make_salted_device_set(
        "id/alice",
        [{
            "alg": "bip340",
            "ceiling": 1,
            "key": dev_k["xonly"],
            "label": "laptop",
            "presence": False,
            "seal": {"script_policy": {"kind": "key", "pk": auth_seal_k["comp"]}, "txid": _h32("dseal"), "vout": 0},
        }],
    )
    add("DEVICE_UNAUTHORIZED", "SL-IDEN-011", "owner_command", {
        "command": cmd_env,
        "device_proof": dev_proofs[0],
        "is_foreign_service": True,
        "chain": fx_a["chain"],
    })

    # ---- 4. ORIGIN_*, WARD_*, GUARDIAN_*, SUBJECT_*, RECOVERY_* (10 codes) ----
    of = _base_origin_fixture()
    other_reg_k = _kp("other-trusted-reg")
    add("ORIGIN_UNVERIFIED", "SL-ORIG-002", "origin_status", {
        "origin_bundle": of["origin_bundle"],
        "chain": of["chain"],
        "trusted_origin_issuer_pins": [{
            "name": "id/other-trusted-registry",
            "registration": {"txid": _h32("other-reg-tx"), "vout": 0},
        }],
    })

    of = _base_origin_fixture()
    nb_old = of["origin_bundle"]["name_binding"]
    of["chain"]["names"]["id/child-leo"] = sv.make_name_history(
        "id/child-leo",
        nb_old["registration"],
        nb_old["owner_policy"],
        {"link": {"origin": _h32("other-origin")}},
        first_height=749005,
        update_height=749015,
        firstupdate_self_funded=True,
    )
    normalize_chain_fixture(of["chain"])
    add("ORIGIN_BINDING_INVALID", "SL-ORIG-003", "origin_status", {
        "origin_bundle": of["origin_bundle"],
        "chain": of["chain"],
        "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"],
    })

    of = _base_origin_fixture()
    _stat_pol_inc = of["origin_bundle"]["origin"]["payload"]["status_seal"]["script_policy"]
    of["chain"]["txs"][_h32("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = _h32("unpresented-status-spend")
    of["chain"]["txs"][_h32("unpresented-status-spend")] = {
        "confirmed_height": 750050,
        "inputs": [make_policy_input(_h32("ostat-tx"), 0, _stat_pol_inc)],
        "opreturn_hex": sl.encode_opreturn(0x09, _h32("unknown-doc")).hex(),
        "outputs": {},
    }
    normalize_chain_fixture(of["chain"])
    add("ORIGIN_STATUS_INCOMPLETE", "SL-ORIG-002", "origin_status", {
        "origin_bundle": of["origin_bundle"],
        "chain": of["chain"],
        "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"],
    })

    of = _base_origin_fixture()
    assent_alone = sl.sign_envelope(
        {
            "expires_at": 1795400000,
            "genesis": GENESIS_MAIN,
            "issued_at": 1795220000,
            "network": "main",
            "nonce": _h32("wa-1"),
            "party_id": "student-1",
            "party_name": "id/child-leo",
            "party_role": "student_ward",
            "target_id": sl.object_id(of["contract"]),
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        },
        [of["_keys"]["ward_gr"]["sk"]],
    )
    add("WARD_AUTONOMOUS_FORBIDDEN", "SL-ORIG-006", "assent", {
        "assent": assent_alone,
        "contract": of["contract"],
        "origin_bundle": of["origin_bundle"],
        "chain": of["chain"],
        "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"],
    })

    of = _base_origin_fixture()
    assent_inactive = sl.sign_guardian_envelope(
        {
            "expires_at": 1795400000,
            "genesis": GENESIS_MAIN,
            "guardian_context": {"event_class": "contract_assent", "origin_id": of["_origin_id"], "revision": 1, "ward_name": "id/child-leo"},
            "issued_at": 1795220000,
            "network": "main",
            "nonce": _h32("wi-2"),
            "party_id": "student-1",
            "party_name": "id/child-leo",
            "party_role": "student_ward",
            "target_id": sl.object_id(of["contract"]),
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        },
        [{"slot": 2, "revision": 1, "guardian_name": "id/parent-b", "signers": [of["_keys"]["g2_gr"]["sk"]]}],
    )
    add("GUARDIAN_INACTIVE", "SL-ORIG-007", "assent", {
        "assent": assent_inactive,
        "contract": of["contract"],
        "origin_bundle": of["origin_bundle"],
        "chain": of["chain"],
        "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"],
    })

    of = _base_origin_fixture()
    assent_1of2 = sl.sign_guardian_envelope(
        {
            "expires_at": 1795400000,
            "genesis": GENESIS_MAIN,
            "guardian_context": {"event_class": "contract_assent", "origin_id": of["_origin_id"], "revision": 1, "ward_name": "id/child-leo"},
            "issued_at": 1795220000,
            "network": "main",
            "nonce": _h32("wq-1"),
            "party_id": "student-1",
            "party_name": "id/child-leo",
            "party_role": "student_ward",
            "target_id": sl.object_id(of["contract"]),
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        },
        [{"slot": 1, "revision": 1, "guardian_name": "id/parent-a", "signers": [of["_keys"]["g1_gr"]["sk"]]}],
    )
    add("GUARDIAN_QUORUM_UNMET", "SL-ORIG-005", "assent", {
        "assent": assent_1of2,
        "contract": of["contract"],
        "origin_bundle": of["origin_bundle"],
        "chain": of["chain"],
        "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"],
    })

    of = _base_origin_fixture()
    # Majority reached (t_low >= maj_unix), but ward name.updates[] has NOT transferred to fresh subject owner_policy!
    of["chain"]["credible_utc_interval"] = [of["_maj_unix"] + 100, of["_maj_unix"] + 200]
    add("GUARDIAN_TRANSFER_PENDING", "SL-ORIG-011", "origin_status", {
        "origin_bundle": of["origin_bundle"],
        "chain": of["chain"],
        "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"],
    })

    of = _base_origin_fixture()
    of["chain"]["credible_utc_interval"] = [of["_maj_unix"] - 10, of["_maj_unix"] + 10]
    add("GUARDIAN_TIME_BOUNDARY", "SL-ORIG-010", "origin_status", {
        "origin_bundle": of["origin_bundle"],
        "chain": of["chain"],
        "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"],
    })

    of = _base_origin_fixture()
    end_env = sl.sign_envelope(
        {
            "basis_sha256": _h32("end-basis"),
            "genesis": GENESIS_MAIN,
            "issued_at": 1795220000,
            "issuer": of["origin_bundle"]["origin"]["payload"]["issuer"],
            "network": "main",
            "origin_id": of["_origin_id"],
            "reason": "dematerialization",
            "status_prev_outpoint": {"txid": _h32("ostat-tx"), "vout": 0},
            "type": "seallink-end/1",
        },
        [of["_keys"]["reg_cred"]["sk"]],
    )
    end_txid = _h32("end-spend-tx")
    of["chain"]["txs"][_h32("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = end_txid
    of["chain"]["txs"][end_txid] = {"confirmed_height": 750050, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex(), "outputs": {}}
    of["origin_bundle"]["end_record"] = end_env
    add("SUBJECT_ENDED", "SL-ORIG-012", "origin_status", {
        "origin_bundle": of["origin_bundle"],
        "chain": of["chain"],
        "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"],
    })

    of = _base_origin_fixture()
    rec_binding = {
        "binding_mode": "recovery",
        "genesis": GENESIS_MAIN,
        "name": "id/child-leo-recovered",
        "network": "main",
        "next_recovery_policy": of["_rec_pol"],
        "next_recovery_vout": 0,
        "origin_id": of["_origin_id"],
        "owner_policy": of["origin_bundle"]["name_binding"]["owner_policy"],
        "registration": {"txid": _h32("oleo-new-reg"), "vout": 0},
        "seq": 2,
        "supersedes_binding_id": sl.object_id(of["origin_bundle"]["name_binding"]),
        "type": "seallink-name-binding/1",
    }
    rec_txid = _h32("orec-0x0c-tx")
    rec_id = sl.object_id(rec_binding)
    of["chain"]["names"][rec_binding["name"]] = sv.make_name_history(
        rec_binding["name"], rec_binding["registration"], rec_binding["owner_policy"],
        {"link": {"origin": of["_origin_id"]}}, first_height=750010, update_height=750020,
    )
    of["chain"]["txs"][_h32("orecov-tx")]["outputs"]["0"]["spent_by_txid"] = rec_txid
    of["chain"]["txs"][rec_txid] = {
        "confirmed_height": 750050,
        "opreturn_hex": sl.encode_opreturn(0x0C, rec_id, reg_txid_hex=rec_binding["registration"]["txid"], reg_vout=rec_binding["registration"]["vout"]).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(of["_rec_pol"])}},
    }
    # Live owner broadcasts owner-authored SIGHASH_ALL NAME_UPDATE with OP_RETURN 0x10 RECOVERY_CANCEL!
    leo_upds = of["chain"]["names"]["id/child-leo"]["updates"]
    prev_leo = leo_upds[-1]
    cancel_spk, _ = sl.compile_script_policy(prev_leo["owner_policy"])
    cancel_val = sl.jcs_encode({"link": {"origin": of["_origin_id"]}})
    leo_upds.append({
        "op": "NAME_UPDATE",
        "txid": _h32("leo-0x10-cancel-tx"),
        "vout": 0,
        "confirmed_height": 750060,
        "block_time": 1795220000,
        "owner_policy": prev_leo["owner_policy"],
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", cancel_spk, name=b"id/child-leo", value=cancel_val).hex(),
        "prev_input": {"txid": prev_leo["txid"], "vout": prev_leo["vout"], "witness_policy": prev_leo["owner_policy"], "sighash_bytes": [0x01]},
        "opreturn_hex": sl.encode_opreturn(0x10, rec_id).hex(),
    })
    of["origin_bundle"]["recovery_bindings"] = [rec_binding]
    add("RECOVERY_FORBIDDEN", "SL-ORIG-014", "origin_status", {
        "origin_bundle": of["origin_bundle"],
        "chain": of["chain"],
        "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"],
        "assert_binding_id": rec_id,
    })

    # ---- 5. CONTRACT_*, CRED_*, NOTARY_* (11 codes) ----
    # Reuse top-level _contract_fx() (with anchored 0x07 assents & station_slot_bindings)!

    fx = _contract_fx()
    del fx["bundle"]["contract"]
    add("CONTRACT_NOT_PRESENTED", "SL-CONT-002", "invocation", fx)

    fx = _contract_fx()
    fx["bundle"]["contract"]["contract_salt"] = _h32("wrong-salt")
    add("CONTRACT_ID_MISMATCH", "SL-CONT-002", "invocation", fx)

    fx = _contract_fx()
    fx["bundle"]["contract_assents"] = fx["bundle"]["contract_assents"][:1]
    add("CONTRACT_ASSENT_INVALID", "SL-CONT-004", "invocation", fx)

    fx = _contract_fx()
    del fx["bundle"]["contract"]["seal"]
    new_cid = sl.object_id(fx["bundle"]["contract"])
    gp_cs = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp_cs["contract_id"] = new_cid
    _reanchor_grant(fx, gp_cs)
    fx["bundle"]["contract_assents"] = [
        sl.sign_envelope({**a["payload"], "target_id": new_cid}, [sk])
        for a, sk in zip(fx["bundle"]["contract_assents"], [fx["_keys"]["alice_gr"]["sk"], fx["_keys"]["agent_req"]["sk"]])
    ]
    fx["chain"]["txs"][_h32("ca-1-0x07-tx")]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.content_addr(fx["bundle"]["contract_assents"][0])).hex()
    fx["chain"]["txs"][_h32("ca-2-0x07-tx")]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.content_addr(fx["bundle"]["contract_assents"][1])).hex()
    add("CONTRACT_SEAL_MISSING", "SL-CONT-005", "invocation", fx)

    fx = _contract_fx()
    fx["bundle"]["disclosed_clauses"] = {}
    add("CONTRACT_TERMS_MISMATCH", "SL-CONT-002", "invocation", fx)

    fx = _contract_fx()
    fx["executor_cfg"]["runtime_config_sha256"] = _h32("different-runtime-config")
    add("CONTRACT_CONFIG_MISMATCH", "SL-CONT-006", "invocation", fx)

    # CRED_* (4 codes — strictly Draft 2020-12 schema-valid Credential with claims & issued_at!)
    def _cred_fx(lifecycle: str = "revocable", break_h_c: int | None = None) -> dict[str, Any]:
        iss_own = _kp("cred-iss-own")
        iss_cr = _kp("cred-iss-cr")
        cseal_k = _kp("cred-seal")
        cseal_pol = {"kind": "key", "pk": cseal_k["comp"]}
        iss_owner_pol = {"kind": "key", "pk": iss_own["comp"]}
        iss_reg = {"txid": _h32("ciss-reg"), "vout": 0}
        cp: dict[str, Any] = {
            "claim_commitments": {"verified": sl.clause_commit(_h32("cs1"), {"verified": True})},
            "claims": {"verified": True},
            "credential_kind": "subject-claim",
            "genesis": GENESIS_MAIN,
            "issued_at": 1795220000,
            "issuer": {
                "name": "id/issuer-a",
                "owner_policy": iss_owner_pol,
                "registration": iss_reg,
                "role_policy": {"m": 1, "pks": [iss_cr["xonly"]]},
            },
            "lifecycle": lifecycle,
            "network": "main",
            "not_before_height": 749000,
            "not_after_height": 760000,
            "subject": {"key": _kp("subj")["xonly"], "mode": "key"},
            "type": "seallink-credential/1",
        }
        if lifecycle == "revocable":
            cp["revocation_seal"] = {"script_policy": cseal_pol, "txid": _h32("cr-seal-tx"), "vout": 0}
        c_env = sl.sign_envelope(cp, [iss_cr["sk"]])
        atx = _h32("cr-anchor-tx")
        base_hist = sv.make_name_history(
            "id/issuer-a", iss_reg, iss_owner_pol, {"link": {"cred": iss_cr["xonly"]}},
            first_height=748000, update_height=749000,
        )
        prev_u = base_hist["updates"][-1]
        extra_upds = None
        if break_h_c is not None:
            brk_obj = {
                "compromised_policy": {"m": 1, "pks": [iss_cr["xonly"]]},
                "genesis": GENESIS_MAIN,
                "h_c": break_h_c,
                "issuer": {"name": "id/issuer-a", "registration": iss_reg},
                "name_input": {"txid": prev_u["txid"], "vout": prev_u["vout"]},
                "role": "cred",
                "type": "seallink-credential-break/1",
            }
            extra_upds = [{
                "txid": _h32("ciss-0x0b-break-tx"),
                "confirmed_height": 749600,
                "value": {"link": {"cred": _kp("cred-iss-cr-new")["xonly"]}},
                "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk_obj).hex(), 0x00, h_c=break_h_c).hex(),
            }]
        chain = sync_chain_tip({
            "network": "main",
            "genesis": GENESIS_MAIN,
            "tip_height": 750010,
            "tip_hash": _h32("ctip"),
            "tip_header_time": 1795220000,
            "tip_first_sight": 1795220005,
            "now": 1795220010,
            "names": {
                "id/issuer-a": sv.make_name_history(
                    "id/issuer-a", iss_reg, iss_owner_pol, {"link": {"cred": iss_cr["xonly"]}},
                    first_height=748000, update_height=749000, extra_updates=extra_upds,
                ),
            },
            "txs": {
                atx: {"confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(c_env)).hex(), "outputs": {}},
                _h32("cr-seal-tx"): {"confirmed_height": 749400, "outputs": {"0": {"script_pubkey_hex": _spk_hex(cseal_pol)}}},
            },
        })
        return {"credential": c_env, "anchor_txid": atx, "chain": chain}

    cf = _cred_fx()
    cf["anchor_txid"] = None
    add("CRED_ANCHOR_MISSING", "SL-CONT-008", "credential", cf)

    cf = _cred_fx("eternal", break_h_c=749400)  # anchor 749500 >= h_c 749400 -> derived 0x0b CRED_ISSUER_CLOSED!
    add("CRED_ISSUER_CLOSED", "SL-CONT-009", "credential", cf)

    cf = _cred_fx()
    sync_chain_tip(cf["chain"], height=760000)
    add("CRED_WINDOW_CLOSED", "SL-CONT-010", "credential", cf)

    cf = _cred_fx("revocable")
    cause_tx = _h32("cause-spend")
    cf["chain"]["txs"][_h32("cr-seal-tx")]["outputs"]["0"]["spent_by_txid"] = cause_tx
    wdr_obj = {
        "cause_sha256": _h32("cause-reason"),
        "credential_id": sl.object_id(cf["credential"]["payload"]),
        "genesis": GENESIS_MAIN,
        "type": "seallink-credential-withdrawal/1",
    }
    cf["chain"]["txs"][cause_tx] = {
        "confirmed_height": 750005,
        "opreturn_hex": sl.encode_opreturn(0x0A, sl.signing_digest(wdr_obj).hex()).hex(),
        "outputs": {},
    }
    add("CRED_REVOKED_FOR_CAUSE", "SL-CONT-010", "credential", cf)

    # ---- 6. GRANT_*, INVOKE_*, QUOTA_*, SESSION_*, JOURNAL_* (20 codes) + NOTARY_REQUIRED ----
    # Reuse top-level _delegation_fx (which sets station_slot_bindings and enforces notary_mode="optional_stop" when with_stop=True)!

    fx = _delegation_fx(notary_mode="required_act")
    add("NOTARY_REQUIRED", "SL-GRNT-011", "invocation", fx)

    fx = _base_invocation_fixture()
    gid_0 = sl.object_id(fx["bundle"]["grants"][0]["payload"])
    fx["journal"]["closures"] = {gid_0: {"cause": "SEAL_SPENT", "subject_id": gid_0, "subject_kind": "grant"}}
    add("GRANT_CLOSED", "SL-GRNT-012", "invocation", fx)

    fx = _base_invocation_fixture()
    sync_chain_tip(fx["chain"], height=760000)
    add("GRANT_WINDOW_CLOSED", "SL-GRNT-004", "invocation", fx)

    fx = _base_invocation_fixture()
    gp_wo = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp_wo["revocation"] = {"mode": "window_only"}
    gp_wo["not_after_height"] = 750012
    g_wo_env = sl.sign_envelope(gp_wo, [fx["_keys"]["alice_gr"]["sk"]])
    gid_wo = sl.object_id(gp_wo)
    fx["bundle"]["grants"] = [g_wo_env]
    inv_wo_p = copy.deepcopy(fx["invocation"]["payload"])
    inv_wo_p["proof_path"] = [{"grant_id": gid_wo}]
    fx["invocation"] = sl.sign_envelope(inv_wo_p, [fx["_keys"]["agent_req"]["sk"]])
    add("GRANT_SEAL_REQUIRED", "SL-GRNT-004", "invocation", fx)

    fx = _base_invocation_fixture()
    fx["executor_cfg"]["name"] = "id/different-executor"
    add("GRANT_EXECUTOR_MISMATCH", "SL-GRNT-012", "invocation", fx)

    fx = _base_invocation_fixture()
    gp_erf = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    del gp_erf["executor"]
    gp_erf["executor_ref"] = {"label": "work", "provider_of": "id/alice", "service_type": "mail"}
    gp_erf["capabilities"] = [{"action": "mail/send", "target": "mailbox:id/alice:work"}]
    _reanchor_grant(fx, gp_erf)
    inv_p_erf = copy.deepcopy(fx["invocation"]["payload"])
    inv_p_erf["action"] = "mail/send"
    inv_p_erf["arguments"] = {"body_sha256": _h32("b"), "size_bytes": "10", "subject": "hi", "to": "b@example.org"}
    fx["invocation"] = sl.sign_envelope(inv_p_erf, [fx["_keys"]["agent_req"]["sk"]])
    add("GRANT_EXECUTOR_REF_FORBIDDEN", "SL-GRNT-003", "invocation", fx)

    fx = _base_invocation_fixture()
    gp_cr = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp_cr["capabilities"] = [{
        "action": "agent/session",
        "quotas": [{"kind": "seallink/count", "max": "1", "resource": "station:id/mail-host-a:s1", "unit": "starts", "window": "term"}],
        "target": "station:id/mail-host-a:s1",
    }]
    _reanchor_grant(fx, gp_cr)
    inv_p_cr = copy.deepcopy(fx["invocation"]["payload"])
    inv_p_cr["action"] = "agent/session"
    inv_p_cr["target"] = "station:id/mail-host-a:s1"
    inv_p_cr["arguments"] = {"config_sha256": _h32("c"), "op": "start", "session_slot": "s1"}
    fx["invocation"] = sl.sign_envelope(inv_p_cr, [fx["_keys"]["agent_req"]["sk"]])
    add("GRANT_CONTRACT_REQUIRED", "SL-CONT-001", "invocation", fx)

    fx = _base_invocation_fixture()
    gp_tf = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp_tf["terms_text"] = "Read politely."
    _reanchor_grant(fx, gp_tf)
    add("GRANT_TEXT_FORBIDDEN", "SL-GRNT-005", "invocation", fx)

    # GRANT_TARGET_UNAUTHORIZED (B-1): foreign issuer id/mallory issuing a grant targeting mailbox:id/alice:work!
    fx = _base_invocation_fixture()
    mal_own = _kp("mallory-own")
    mal_gr = _kp("mallory-gr")
    mal_opol = {"kind": "key", "pk": mal_own["comp"]}
    mal_reg = {"txid": _h32("mallory-reg"), "vout": 0}
    fx["chain"]["names"]["id/mallory"] = sv.make_name_history(
        "id/mallory", mal_reg, mal_opol, {"link": {"grant": mal_gr["xonly"]}}, first_height=748000, update_height=749000
    )
    gp_tu = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp_tu["issuer"] = {"name": "id/mallory", "owner_policy": mal_opol, "registration": mal_reg, "role_policy": {"m": 1, "pks": [mal_gr["xonly"]]}}
    _reanchor_grant(fx, gp_tu, signer_sk=mal_gr["sk"])
    add("GRANT_TARGET_UNAUTHORIZED", "SL-MAIL-003", "invocation", fx)

    fx = _delegation_fx()
    p_nodel = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    del p_nodel["delegate"]
    p_env_nd = sl.sign_envelope(p_nodel, [fx["_keys"]["alice_gr"]["sk"]])
    pid_nd = sl.object_id(p_nodel)
    fx["chain"]["txs"][_h32("p-iss-tx")]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(p_env_nd), "grant_id": pid_nd, "type": "seallink-issuance/1"}).hex()).hex()
    c_p_nd = copy.deepcopy(fx["bundle"]["grants"][1]["payload"])
    c_p_nd["parent"]["grant_id"] = pid_nd
    c_env_nd = sl.sign_envelope(c_p_nd, [fx["_del_k"]["sk"]])
    cid_nd = sl.object_id(c_p_nd)
    fx["bundle"]["grants"] = [p_env_nd, c_env_nd]
    inv_nd = copy.deepcopy(fx["invocation"]["payload"])
    inv_nd["proof_path"] = [{"grant_id": pid_nd, "issuance_txid": _h32("p-iss-tx")}, {"grant_id": cid_nd, "issuance_txid": _h32("c-iss-tx")}]
    fx["invocation"] = sl.sign_envelope(inv_nd, [fx["_keys"]["agent_req"]["sk"]])
    add("GRANT_NOT_DELEGABLE", "SL-GRNT-009", "invocation", fx)

    fx = _delegation_fx()
    c_wide = copy.deepcopy(fx["bundle"]["grants"][1]["payload"])
    c_wide["capabilities"][0]["where"] = {"tool_name": {"eq": "rm-rf"}}
    c_env_w = sl.sign_envelope(c_wide, [fx["_del_k"]["sk"]])
    cid_w = sl.object_id(c_wide)
    fx["chain"]["txs"][_h32("c-iss-tx")]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(c_env_w), "grant_id": cid_w, "type": "seallink-issuance/1"}).hex()).hex()
    fx["bundle"]["grants"][1] = c_env_w
    inv_w = copy.deepcopy(fx["invocation"]["payload"])
    inv_w["proof_path"][1]["grant_id"] = cid_w
    fx["invocation"] = sl.sign_envelope(inv_w, [fx["_keys"]["agent_req"]["sk"]])
    add("GRANT_CHILD_WIDER", "SL-GRNT-010", "invocation", fx)

    fx = _delegation_fx()
    # Child issuance tx inputs[] omit the ordinal row coin -> derived GRANT_ROW_INVALID!
    fx["chain"]["txs"][_h32("c-iss-tx")]["inputs"] = [sv.make_segwit_input(_h32("child-seal-tx"), 1)]
    add("GRANT_ROW_INVALID", "SL-GRNT-009", "invocation", fx)

    fx = _delegation_fx(with_stop=True)
    _stop_sp_tx = _h32("notary-stop-spend")
    fx["chain"]["txs"][_h32("stop-tx")]["outputs"]["0"]["spent_by_txid"] = _stop_sp_tx
    fx["chain"]["txs"][_stop_sp_tx] = {
        "confirmed_height": 750005,
        "inputs": [make_policy_input(_h32("stop-tx"), 0, fx["_stop_pol"])],
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(fx["_stop_pol"]), "value_sat": 990000}},
    }
    add("GRANT_ROW_STOPPED", "SL-GRNT-011", "invocation", fx)

    fx = _base_invocation_fixture()
    inv_ad = copy.deepcopy(fx["invocation"]["payload"])
    inv_ad["action"] = "mail/list"
    inv_ad["arguments"] = {"folder": "Invoices", "page": 0}  # Schema-valid MailListArgs!
    fx["invocation"] = sl.sign_envelope(inv_ad, [fx["_keys"]["agent_req"]["sk"]])
    add("INVOKE_ACTION_DENIED", "SL-GRNT-012", "invocation", fx)

    fx = _base_invocation_fixture()
    inv_cf = copy.deepcopy(fx["invocation"]["payload"])
    inv_cf["arguments"]["folder"] = "Personal"
    fx["invocation"] = sl.sign_envelope(inv_cf, [fx["_keys"]["agent_req"]["sk"]])
    add("INVOKE_CONSTRAINT_FAILED", "SL-WIRE-016", "invocation", fx)

    fx = _base_invocation_fixture()
    fx["chain"]["now"] = fx["invocation"]["payload"]["exp"]
    add("INVOKE_TIME_INVALID", "SL-GRNT-006", "invocation", fx)

    fx = _base_invocation_fixture()
    gid_ir = sl.object_id(fx["bundle"]["grants"][0]["payload"])
    fx["journal"]["initial_entries"] = [{
        "kind": "reservation",
        "body": {
            "action": "mail/read",
            "expires_at": 1795220300,
            "grant_id": gid_ir,
            "invocation_id": _h32("different-inv-id"),
            "nonce": fx["invocation"]["payload"]["nonce"],
            "recorded_at": 1795220000,
            "reservations": [],
        },
    }]
    add("INVOKE_REPLAY", "SL-GRNT-007", "invocation", fx)

    fx = _base_invocation_fixture()
    gp_qe = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp_qe["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "1", "resource": "mailbox:id/alice:work", "unit": "reads", "window": "term"}]
    _reanchor_grant(fx, gp_qe)
    gid_qe = sl.object_id(gp_qe)
    fx["journal"]["quotas_used"] = [{
        "scope": f"own:{gid_qe}",
        "quota_key": ["seallink/count", "mailbox:id/alice:work", "reads", "term"],
        "bucket_id": "term",
        "used": 1,
    }]
    add("QUOTA_EXCEEDED", "SL-GRNT-007", "invocation", fx)

    fx = _base_invocation_fixture()
    gp_qr = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp_qr["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "reads", "window": "seconds:3600"}]
    _reanchor_grant(fx, gp_qr)
    fx["journal"]["quota_watermarks"] = [{"qkey": ["seallink/count", "mailbox:id/alice:work", "reads", "seconds:3600"], "watermark": fx["chain"]["now"] + 60}]
    add("QUOTA_CLOCK_REGRESSION", "SL-GRNT-007", "invocation", fx)

    exp_tok = _h32("expired-bearer-token")
    add("SESSION_INVALID", "SL-GRNT-013", "bearer_session", {
        "token": exp_tok,
        "slot_binding": "slot-1",
        "chain": fx["chain"],
        "journal": {
            "journal_id": _h32("sj"),
            "sessions": {
                sl.sha256(exp_tok.encode("utf-8")).hex(): {"grant_id": _h32("g"), "slot_binding": "slot-1", "exp": 1795219000, "closed": False}
            },
        },
    })

    fx = _base_invocation_fixture()
    fx["journal"]["witness_readable"] = False
    add("JOURNAL_LOST", "SL-GRNT-014", "invocation", fx)

    fx = _base_invocation_fixture()
    fx["journal"]["write_token_active"] = False
    add("JOURNAL_FENCED", "SL-GRNT-014", "invocation", fx)

    # ---- 7. SERVICE_*, FEDERATION_* (3 codes — ALL schema-valid & derived!) ----
    fx = _eref_fx()
    empty_man = copy.deepcopy(fx["_alice_man"])
    empty_man["providers"] = []
    em_h = sl.content_addr(empty_man)
    fx["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice",
        fx["_alice_reg"],
        fx["_alice_owner_pol"],
        {"link": {"grant": fx["_keys"]["alice_gr"]["xonly"]}, "m": {"h": em_h, "s": 1}},
    )
    fx["bundle"]["manifests"][em_h] = empty_man
    fx["chain"]["manifests"][em_h] = empty_man
    add("SERVICE_PROVIDER_UNBOUND", "SL-SERV-001", "invocation", fx)

    # SERVICE_MIGRATION_INVALID: Draft 2020-12 schema-valid MigrationManifest & MigrationExportBundle signed by real source_executor
    # receipt_key, carrying a canonical MigrationInventory leaking a forbidden dkim.pem execution secret (single-fault isolated: dest_executor registered & valid!).
    fx_mig = _base_invocation_fixture()
    dest_own = _kp("mail-host-b-own")
    dest_rcpt = _kp("mail-host-b-rcpt")
    dest_opol = {"kind": "key", "pk": dest_own["comp"]}
    dest_reg = {"txid": _h32("host-b-reg"), "vout": 0}
    dest_pin_mig = {"name": "id/mail-host-b", "owner_policy": dest_opol, "registration": dest_reg}
    dest_man = {
        "network": "main",
        "owner": "id/mail-host-b",
        "seq": 1,
        "service": {
            "actions": ["mail/list", "mail/read", "mail/send"],
            "endpoint": "https://mail-b.example/seallink/v1",
            "receipt_key": dest_rcpt["xonly"],
            "service_type": "mail",
            "tls_spki_sha256": _h32("host-b-spki"),
        },
        "type": "seallink-manifest/1",
    }
    dest_man_h = sl.content_addr(dest_man)
    fx_mig["chain"]["names"]["id/mail-host-b"] = sv.make_name_history(
        "id/mail-host-b", dest_reg, dest_opol, {"m": {"h": dest_man_h, "s": 1}}, first_height=748000, update_height=749000
    )
    fx_mig["chain"]["manifests"][dest_man_h] = dest_man
    fx_mig["bundle"]["manifests"][dest_man_h] = dest_man
    mig_inv_obj = {
        "holder_name": "id/alice",
        "items": [
            {"media_type": "message/rfc822", "path": "mail/msg-1.eml", "sha256": _h32("msg-blob-1"), "size_bytes": "512"},
            {"media_type": "application/x-pem-file", "path": "secrets/dkim.pem", "sha256": _h32("leaked-dkim"), "size_bytes": "1024"},
        ],
        "label": "work",
        "migration_id": _h32("mig-id-1"),
        "service_type": "mail",
    }
    inv_sha = sl.sha256(sl.jcs_encode(mig_inv_obj)).hex()
    mig_p = {
        "dest_executor": dest_pin_mig,
        "genesis": GENESIS_MAIN,
        "holder": {"name": "id/alice", "owner_policy": fx_mig["_alice_owner_pol"], "registration": fx_mig["_alice_reg"]},
        "inventory_sha256": inv_sha,
        "issued_at": 1795220000,
        "journal_commitment": _h32("jc"),
        "journal_pos": 10,
        "label": "work",
        "migration_id": _h32("mig-id-1"),
        "network": "main",
        "outstanding_exposure": [],
        "service_type": "mail",
        "source_executor": {"name": "id/mail-host-a", "owner_policy": fx_mig["_host_owner_pol"], "registration": fx_mig["_host_reg"]},
        "type": "seallink-migration/1",
    }
    mig_env = sl.sign_envelope(mig_p, [fx_mig["_keys"]["host_rcpt"]["sk"]])
    add("SERVICE_MIGRATION_INVALID", "SL-SERV-002", "migration", {
        "migration": mig_env,
        "local_executor_pin": dest_pin_mig,
        "mode": "stage",
        "export_bundle": {
            "inventory": mig_inv_obj,
            "source_journal_commitment": _h32("jc"),
            "source_journal_pos": 10,
        },
        "chain": fx_mig["chain"],
        "manifests": fx_mig["bundle"]["manifests"],
        "journal": {"journal_id": _h32("mj")},
    })

    # FEDERATION_POLICY_DENIED: valid L2 OwnerCommand + route_hops passing through screening_agent (single-fault isolated)!
    fx_fed = _base_invocation_fixture()
    peer_b_own = _kp("fed-peer-b-own")
    peer_b_req = _kp("fed-peer-b-req")
    peer_b_opol = {"kind": "key", "pk": peer_b_own["comp"]}
    peer_b_reg = {"txid": _h32("fed-peer-b-reg"), "vout": 0}
    fx_fed["chain"]["names"]["id/peer-b"] = sv.make_name_history(
        "id/peer-b", peer_b_reg, peer_b_opol, {"link": {"grant": peer_b_req["xonly"]}}, first_height=748000, update_height=749000
    )
    gp_fed = copy.deepcopy(fx_fed["bundle"]["grants"][0]["payload"])
    gp_fed["recipient"] = {"mode": "name", "name": "id/peer-b", "owner_policy": peer_b_opol, "registration": peer_b_reg}
    _reanchor_grant(fx_fed, gp_fed)
    fed_gid = sl.object_id(gp_fed)
    l2_dev = _kp("fed-l2-dev")
    l2_seal_k = _kp("fed-l2-seal")
    l2_seal_pol = {"kind": "key", "pk": l2_seal_k["comp"]}
    fx_fed["chain"]["txs"][_h32("fed-l2-seal-tx")] = {
        "confirmed_height": 749990,
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(l2_seal_pol)}},
    }
    l2_dev_head, l2_dev_proofs = make_salted_device_set(
        "id/alice",
        [{
            "alg": "bip340",
            "ceiling": 2,
            "key": l2_dev["xonly"],
            "label": "yubikey-l2",
            "presence": True,
            "seal": {"script_policy": l2_seal_pol, "txid": _h32("fed-l2-seal-tx"), "vout": 0},
        }],
    )
    alice_fed_man = copy.deepcopy(fx_fed["_alice_man"])
    alice_fed_man["sets"] = {"devices": {"seq": 1, "sha256": sl.content_addr(l2_dev_head)}}
    alice_fed_man_h = sl.content_addr(alice_fed_man)
    fx_fed["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice",
        fx_fed["_alice_reg"],
        fx_fed["_alice_owner_pol"],
        {"link": {"grant": fx_fed["_keys"]["alice_gr"]["xonly"]}, "m": {"h": alice_fed_man_h, "s": 1}},
        first_height=748000,
        update_height=749000,
    )
    fx_fed["chain"]["manifests"][alice_fed_man_h] = alice_fed_man
    fx_fed["bundle"]["manifests"][alice_fed_man_h] = alice_fed_man
    pii_fields_map = {"email": _h32("alice-email-val")}
    pii_fields_sha = sl.pii_disclosure_digest("id/alice", "id/peer-b", "id/mail-host-a", pii_fields_map)
    l2_cmd = sl.sign_envelope(
        {
            "arguments": {
                "fields_sha256": pii_fields_sha,
                "grant_id": fed_gid,
                "recipient_name": "id/peer-b",
                "route_mode": "direct",
            },
            "command": "approve-pii-disclosure",
            "exp": 1795220300,
            "genesis": GENESIS_MAIN,
            "iat": 1795220000,
            "level": 2,
            "network": "main",
            "nonce": _h32("fed-l2-nonce"),
            "owner": "id/alice",
            "target_executor": "id/mail-host-a",
            "type": "seallink-owner-command/1",
        },
        [l2_dev["sk"]],
    )
    add("FEDERATION_POLICY_DENIED", "SL-SERV-004", "federation", {
        "policy": {
            "disclosure_fields": pii_fields_map,
            "expected_target_executor": "id/mail-host-a",
            "local_executor_name": "id/mail-host-a",
            "trust_root_pin": {"name": "id/alice", "owner_policy": fx_fed["_alice_owner_pol"], "registration": fx_fed["_alice_reg"]},
            "trusted_peers": ["id/peer-b"],
        },
        "peer_ctx": {
            "fields_sha256": pii_fields_sha,
            "issuance_txid": fx_fed["invocation"]["payload"]["proof_path"][0]["issuance_txid"],
            "peer_id": "id/peer-b",
            "phase": "pii_disclosure",
            "route_hops": [
                {"actor": "id/screener-bot", "role": "screening_agent"},
                {"actor": "id/peer-b", "role": "counterparty"},
            ],
            "approval_command": l2_cmd,
            "device_proof": l2_dev_proofs[0],
        },
        "grant": fx_fed["bundle"]["grants"][0],
        "chain": fx_fed["chain"],
        "manifests": fx_fed["bundle"]["manifests"],
        "journal": {"journal_id": _h32("fed-j")},
    })

    # ACTION_UNSUPPORTED: core-only verifier (optional modules disabled) MUST refuse optional module requests fail-closed (D8-B3)
    fx_au = _base_invocation_fixture()
    add("ACTION_UNSUPPORTED", "SL-GRNT-013", "bearer_session", {
        "enabled_modules": ["core"],
        "token": _h32("disabled-mod-tok"),
        "slot_binding": "slot-1",
        "chain": fx_au["chain"],
        "journal": {"journal_id": _h32("au-j")},
    }, module="core")

    # ---- draft.11/16: LOG_COMPROMISED, LOG_ENTRY_REVOKED, TICKET_PROOF_INVALID, ARTIFACT_POLICY_DENIED ----
    not_own = _kp("mat-notary-own")
    not_role = _kp("mat-notary-role")
    not_seal = _kp("mat-notary-seal")
    not_pol = {"kind": "key", "pk": not_own["comp"]}
    not_seal_pol = {"kind": "key", "pk": not_seal["comp"]}
    not_reg = {"txid": _h32("mat-notary-reg"), "vout": 0}
    not_issuer = {"name": "id/notary-m1", "owner_policy": not_pol, "registration": not_reg, "role_policy": {"m": 1, "pks": [not_role["xonly"]]}}
    not_pin = {"name": "id/notary-m1", "registration": not_reg}
    gen_seal_tx = _h32("mat-log-gen-tx")
    cp1_tx = _h32("mat-log-cp1-tx")
    mat_log_id = sl.compute_log_id("main", GENESIS_MAIN, "notary", "id/notary-m1", not_reg, {"txid": gen_seal_tx, "vout": 0})
    art_id_obj = {"digest": _h32("mat-artifact-bin"), "scheme": "sha256"}
    art_tid = sl.artifact_target_id(art_id_obj)
    nact_p = {
        "act_kind": "artifact-notarization",
        "attested_at": 1795220000,
        "details": {"artifact_identity": art_id_obj, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": GENESIS_MAIN,
        "lifecycle": "log_tracked",
        "log_id": mat_log_id,
        "network": "main",
        "notary": not_issuer,
        "target_sha256": art_tid,
        "tip_hash": fx_au["chain"]["tip_hash"],
        "tip_height": fx_au["chain"]["tip_height"],
        "type": "seallink-notary/1",
    }
    nact_env = sl.sign_envelope(nact_p, [not_role["sk"]])
    b_root, b_proofs = sl.build_log_batch_root([sl.log_entry_digest(0x01, sl.content_addr(nact_env))])
    cp1_p = {
        "batch_count": 1,
        "batch_root": b_root,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": {"txid": gen_seal_tx, "vout": 0},
        "issuer": not_issuer,
        "log_id": mat_log_id,
        "network": "main",
        "next_log_policy": not_seal_pol,
        "next_log_vout": 1,
        "prev_log_outpoint": {"txid": gen_seal_tx, "vout": 0},
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp1_env = sl.sign_envelope(cp1_p, [not_role["sk"]])
    ch_log = copy.deepcopy(fx_au["chain"])
    ch_log["names"]["id/notary-m1"] = sv.make_name_history(
        "id/notary-m1", not_reg, not_pol, {"link": {"notary": not_role["xonly"]}}, first_height=749000, update_height=749100
    )
    ch_log["txs"][gen_seal_tx] = {"confirmed_height": 749150, "outputs": {"0": {"script_pubkey_hex": _spk_hex(not_seal_pol), "spent_by_txid": cp1_tx}}}
    ch_log["txs"][cp1_tx] = {
        "block_hash": _h32("mat-blk-749200"),
        "confirmed_height": 749200,
        "inputs": [sv.make_segwit_input(gen_seal_tx, 0)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(not_seal_pol)}},
    }
    add("LOG_COMPROMISED", "SL-CONT-012", "log_checkpoint", {
        "chain": ch_log,
        "checkpoint": cp1_env,
        "checkpoint_txid": cp1_tx,
        "journal": {
            "closures": {
                f"log:{mat_log_id}": {
                    "cause": "LOG_COMPROMISED",
                    "observed_at": 1795220000,
                    "subject": {"log_id": mat_log_id, "role": "notary", "subject_kind": "log"},
                }
            },
            "journal_id": _h32("mat-log-j"),
        },
    })
    # LOG_ENTRY_REVOKED: non-closing reversible 0x14 SMT revocation state for a log_tracked notary act
    mat_rev_dk = f"act:{sl.object_id(nact_p)}|*"
    mat_rev_env = sl.sign_envelope({
        "denial_key": mat_rev_dk,
        "genesis": GENESIS_MAIN,
        "issued_at": 1795220000,
        "issuer": not_issuer,
        "log_id": mat_log_id,
        "network": "main",
        "reason_code": "suspended",
        "role": "notary",
        "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }, [not_role["sk"]])
    mat_rev_b_root, mat_rev_b_proofs = sl.build_log_batch_root([
        sl.log_entry_digest(0x01, sl.content_addr(nact_env)),
        sl.log_entry_digest(0x02, sl.content_addr(mat_rev_env)),
    ])
    mat_rev_kv = {mat_rev_dk: sl.content_addr(mat_rev_env)}
    mat_rev_d_root = sl.smt_root(mat_rev_kv)
    cp1_rev_p = {
        **cp1_p,
        "batch_count": 2,
        "batch_root": mat_rev_b_root,
        "cumulative_entries_count": 2,
        "denials_root": mat_rev_d_root,
    }
    cp1_rev_env = sl.sign_envelope(cp1_rev_p, [not_role["sk"]])
    cp1_rev_tx = _h32("mat-log-cp1-rev-tx")
    ch_log_rev = copy.deepcopy(ch_log)
    ch_log_rev["txs"][gen_seal_tx]["outputs"]["0"]["spent_by_txid"] = cp1_rev_tx
    ch_log_rev["txs"][cp1_rev_tx] = {
        "block_hash": _h32("mat-blk-749200"),
        "confirmed_height": 749200,
        "inputs": [sv.make_segwit_input(gen_seal_tx, 0)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_rev_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(not_seal_pol)}},
    }
    add("LOG_ENTRY_REVOKED", "SL-CONT-012", "notary_act", {
        "chain": ch_log_rev,
        "notary_act": nact_env,
        "log_ctx": {
            "batch_proof": mat_rev_b_proofs[sl.log_entry_digest(0x01, sl.content_addr(nact_env))],
            "checkpoint": cp1_rev_env,
            "checkpoint_txid": cp1_rev_tx,
            "head_checkpoint": cp1_rev_env,
            "head_checkpoint_txid": cp1_rev_tx,
            "smt_proof": sl.smt_prove(mat_rev_kv, mat_rev_dk),
            "state_record": mat_rev_env,
        },
    })
    act_smt_ok = sl.smt_prove({}, f"act:{sl.object_id(nact_p)}|*")
    tgt_smt_ok = sl.smt_prove({}, f"target:{art_tid}|*")
    mat_ticket_ok = {
        "artifact_identity": art_id_obj,
        "genesis": GENESIS_MAIN,
        "network": "main",
        "notarizations": [{
            "act_smt_proof": act_smt_ok,
            "batch_proof": b_proofs[sl.log_entry_digest(0x01, sl.content_addr(nact_env))],
            "checkpoint": cp1_env,
            "checkpoint_txid": cp1_tx,
            "notary_act": nact_env,
            "target_smt_proof": tgt_smt_ok,
        }],
        "target_sha256": art_tid,
        "type": "seallink-ticket/1",
    }
    mat_gk_pol = {
        "allow_reinstatement": False,
        "mode": "standard",
        "quorum_m": 1,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [{"log_id": mat_log_id, "notary_pin": not_pin}],
    }
    mat_ticket_bad = copy.deepcopy(mat_ticket_ok)
    mat_ticket_bad["target_sha256"] = _h32("wrong-target-sha")
    add("TICKET_PROOF_INVALID", "SL-ARTF-001", "artifact_ticket", {
        "chain": ch_log,
        "policy": mat_gk_pol,
        "ticket": mat_ticket_bad,
    })
    mat_gk_pol_quorum2 = copy.deepcopy(mat_gk_pol)
    mat_gk_pol_quorum2["quorum_m"] = 2
    add("ARTIFACT_POLICY_DENIED", "SL-ARTF-003", "artifact_ticket", {
        "chain": ch_log,
        "policy": mat_gk_pol_quorum2,
        "ticket": mat_ticket_ok,
    })

    # The v2 policy gate forbids classical application authority before crypto;
    # existing v1 matrix cases and their signatures remain unchanged.
    from build_pqc_wire_v2_suite import crypto_policy_refusal_fixture
    add("CRYPTO_POLICY_DENIED", "SL-WIRE-022", "pqc_wire_v2", {"envelope": crypto_policy_refusal_fixture()})

    # Adjacent controls distinguish a withheld genesis from a signed false actor ID.
    from build_controller_continuity_v2_suite import matrix_inputs
    for code, inputs in matrix_inputs():
        add(code, "SL-IDEN-014", "controller_v2", inputs, normalize_chain=False)

    # Adjacent controls distinguish withheld bilateral evidence from a false proof.
    from build_core_authority_v2_suite import matrix_inputs as core_inputs
    for code, inputs in core_inputs():
        inputs.update(pinned_network=inputs["chain"]["network"], pinned_genesis=inputs["chain"]["genesis"])
        add(code, "SL-GRNT-015", "core_v2", inputs, normalize_chain=False)

    # Verify 100% coverage against registry/refusal-codes.json
    reg_codes = {e["code"] for e in json.loads((ROOT / "registry" / "refusal-codes.json").read_text(encoding="utf-8"))["codes"]}
    built_codes = {c["code"] for c in cases}
    missing = sorted(reg_codes - built_codes)
    extra = sorted(built_codes - reg_codes)
    assert not missing and not extra, f"Refusal matrix coverage mismatch: missing={missing}, extra={extra}"

    return {
        "suite": "refusal-coverage-matrix",
        "version": VERSION,
        "description": "Executable 95/95 refusal-code conformance matrix with Draft 2020-12 schema-validated semantic fixtures, explicit module selection tags, and derived ChainView evidence.",
        "total_registered_codes": len(reg_codes),
        "total_covered_codes": len(built_codes),
        "cases": sorted(cases, key=lambda c: c["code"]),
    }
