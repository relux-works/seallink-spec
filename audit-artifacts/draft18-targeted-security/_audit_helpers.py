#!/usr/bin/env python3
"""Shared local helpers for SealLink v1.0.0-draft.18 audit PoCs.

Imports unmodified tools/seallink_ref.py and tools/seallink_verifier.py directly
from repository root and builds schema-valid, Witness-Profile-W-compliant fixtures.
"""

from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = REPO_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import seallink_ref as sl  # type: ignore[import-not-found]
import seallink_verifier as sv  # type: ignore[import-not-found]

HAS_JSONSCHEMA = importlib.util.find_spec("jsonschema") is not None
MAIN_GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def make_verifier(**kwargs: Any) -> sv.Tier1Verifier:
    kwargs.setdefault("enabled_modules", sv.ALL_OPTIONAL_MODULES)
    kwargs.setdefault("require_jsonschema", HAS_JSONSCHEMA)
    return sv.Tier1Verifier(**kwargs)


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"audit-d18:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"audit-d18-h:{label}".encode("utf-8")).hex()


def bh(height: int) -> str:
    return h32(f"blk-{height}")


def make_chain(tip_h: int = 750500, now: int = 1770000000) -> dict[str, Any]:
    blks = {bh(h): h for h in range(tip_h - 4000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 4000, tip_h + 1)}
    fund_k = kp("default-funder")
    fund_txid = h32("default-fund-tx")
    return {
        "network": "main",
        "genesis": MAIN_GENESIS,
        "tip_height": tip_h,
        "tip_hash": bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": bh(tip_h)},
            "end": {"height": tip_h, "hash": bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_txid: {
                "block_hash": bh(tip_h - 3500),
                "block_time": btimes[str(tip_h - 3500)],
                "confirmed_height": tip_h - 3500,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_txid": fund_txid,
        "_fund_k": fund_k,
    }


def w_input(
    ch: dict[str, Any],
    prev_txid: str | None = None,
    prev_vout: int = 0,
    *,
    key_info: dict[str, Any] | None = None,
    sighash: int = 0x01,
) -> dict[str, Any]:
    ptx = prev_txid or ch["_fund_txid"]
    ki = key_info or ch["_fund_k"]
    return sv.make_segwit_input(
        ptx,
        prev_vout,
        sighash=sighash,
        witness_extra=[ki["pk33"]],
        prevout_script_pubkey_hex=ki["p2wpkh_spk"],
    )


def add_tx(
    ch: dict[str, Any],
    txid: str,
    height: int,
    outputs: dict[str, Any],
    *,
    inputs: list[dict[str, Any]] | None = None,
    opreturn_hex: str | None = None,
    version: int | None = None,
) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    tx: dict[str, Any] = {
        "block_hash": bh(height),
        "block_time": ch["block_times"][str(height)],
        "confirmed_height": height,
        "inputs": inputs if inputs is not None else [w_input(ch)],
        "outputs": outs,
    }
    if version is not None:
        tx["version"] = version
    ch["txs"][txid] = tx


def add_name(
    ch: dict[str, Any],
    name: str,
    reg: dict[str, Any],
    owner_pol: dict[str, Any],
    val_obj: dict[str, Any] | str,
    *,
    first_h: int = 748000,
    upd_h: int = 749000,
    extra_updates: list[dict[str, Any]] | None = None,
    first_only: bool = False,
    firstupdate_self_funded: bool | None = None,
) -> dict[str, Any]:
    rec = sv.make_name_history(
        name,
        reg,
        owner_pol,
        val_obj,
        first_height=first_h,
        update_height=upd_h,
        extra_updates=extra_updates,
        first_only=first_only,
        firstupdate_self_funded=firstupdate_self_funded,
    )
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def clean_ch(ch: dict[str, Any]) -> sv.ChainView:
    raw = {k: copy.deepcopy(v) for k, v in ch.items() if not k.startswith("_")}
    return sv.ChainView(raw)
