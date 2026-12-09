#!/usr/bin/env python3
"""
PoC for H-S2-11 (Class I, MEDIUM):
ChainView Schema-vs-Prose & Reference Verifier Bugs (`tools/seallink_verifier.py` + `conformance/schemas/chainview.schema.json`):
  1. Class I (`check_chain_observation:2777`): `best_header_height < tip_height` (e.g., 50 < 100, impossible on
     a healthy node) passes strict Draft 2020-12 `chainview.schema.json` AND `check_chain_observation` (`-50 <= 1`),
     while unsigned uint64 subtraction in Go/Rust panics or wraps to `CHAIN_UNHEALTHY`.
  2. Class I (`_tx_confirmed_height:2218`): Simultaneous `confirmed_height` + `block_hash` + `in_mempool: True`
     passes strict `chainview.schema.json` and is treated as CONFIRMED by `_tx_confirmed_height`.
  3. Class I (`check_rebracket:2845-2868`): `rebracket_tip` on the EXACT SAME `(tip_height, tip_hash)` can
     override `header_time`/`first_sight` with newer forged timestamps to bypass `CHAIN_TIP_STALE`!
  4. Class II schema-vs-prose contrasts: `sighash_bytes: []` and undocumented `expired: true`/`expires_at_height: 1`
     pass strict `chainview.schema.json` while defended/ignored only in code (`L3190`, `L3566`).
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def _validate_chainview_schema(cv_raw: dict) -> list[str]:
    resources = []
    for sp in list((ROOT / "schemas").glob("*.schema.json")) + list((ROOT / "conformance" / "schemas").glob("*.schema.json")):
        doc = json.loads(sp.read_text(encoding="utf-8"))
        resources.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)))
    cv_doc = json.loads((ROOT / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8"))
    val = Draft202012Validator(cv_doc, registry=Registry().with_resources(resources))
    return [e.message for e in val.iter_errors(cv_raw)]


def main() -> None:
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/Hex64", "zz", require_jsonschema=True) == "WIRE_MEMBER"
    gen = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=gen, enforce_schemas=True, require_jsonschema=True)

    tip_h = 100
    tip_hash = sl.sha256(b"h-s2-11-tip").hex()
    now = 1700004500  # 3500s after tip_header_time = 1700001000 (<= 3600s)
    base_cv = {
        "network": "regtest",
        "genesis": gen,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "now": now,
        "clock_watermark": now - 10,
        "tip_header_time": 1700001000,
        "tip_first_sight": 1700001000,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "best_header_height": tip_h,
        "comparison_peers": [{"id": "p1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": tip_hash, "now": now},
            "end": {"height": tip_h, "hash": tip_hash, "now": now},
        },
        "blocks": {tip_hash: tip_h},
        "names": {},
        "txs": {},
    }

    # =========================================================================
    # BUG 1: best_header_height < tip_height (50 < 100) passes schema & check_chain_observation!
    # =========================================================================
    cv_hdr_lt_tip = {**base_cv, "best_header_height": 50}
    assert not _validate_chainview_schema(cv_hdr_lt_tip)
    assert v.check_chain_observation(sv.ChainView(cv_hdr_lt_tip)) is None, "Expected Class I bypass for best_header_height < tip_height"
    # Negative control: best_header_height = tip_h + 2 (> lag_limit=1) IS rejected CHAIN_UNHEALTHY
    assert v.check_chain_observation(sv.ChainView({**base_cv, "best_header_height": tip_h + 2})) == "CHAIN_UNHEALTHY"

    # =========================================================================
    # BUG 2: Simultaneous confirmed_height + block_hash + in_mempool=True accepted as confirmed!
    # =========================================================================
    txid_dual = sl.sha256(b"h-s2-11-dual").hex()
    cv_dual = {
        **base_cv,
        "txs": {
            txid_dual: {
                "confirmed_height": tip_h,
                "block_hash": tip_hash,
                "in_mempool": True,  # Contradictory!
                "outputs": {"0": {"script_pubkey_hex": "0014" + "11" * 20, "value_sat": 1000}},
            }
        },
    }
    assert not _validate_chainview_schema(cv_dual)
    cv_dual_obj = sv.ChainView(cv_dual)
    assert v._tx_confirmed_height(cv_dual_obj.get_tx(txid_dual), cv_dual_obj) == tip_h
    assert v._is_genuine_mempool_tx(cv_dual_obj.get_tx(txid_dual)) is False

    # =========================================================================
    # BUG 3: rebracket_tip on the SAME tip_hash overrides header_time/first_sight
    # to bypass CHAIN_TIP_STALE (tools/seallink_verifier.py:2845-2868)!
    # =========================================================================
    # Opening snapshot: tip_header_time=1700001000, now=1700004500 -> age=3500 <= 3600 (fresh).
    # Closing rebracket_tip: SAME tip_hash, now=1700005000 -> TRUE age=4000 > 3600 (STALE!),
    # yet forged rebracket_tip.header_time & first_sight = 1700004900 bypasses CHAIN_TIP_STALE!
    cv_stale_bypass = {
        **base_cv,
        "rebracket_tip": {
            "height": tip_h,
            "hash": tip_hash,
            "now": 1700005000,
            "header_time": 1700004900,  # contradicts tip_header_time=1700001000 for identical tip_hash!
            "first_sight": 1700004900,  # contradicts tip_first_sight=1700001000 for identical tip_hash!
        },
    }
    assert not _validate_chainview_schema(cv_stale_bypass)
    assert v.check_chain_observation(sv.ChainView(cv_stale_bypass), risk_class=1) is None, (
        "Expected Class I CHAIN_TIP_STALE bypass via rebracket_tip header_time/first_sight override"
    )
    # Negative control: same rebracket_tip.now=1700005000 WITHOUT overriding header_time/first_sight refuses CHAIN_TIP_STALE!
    cv_stale_ctrl = {**base_cv, "rebracket_tip": {"height": tip_h, "hash": tip_hash, "now": 1700005000}}
    assert v.check_chain_observation(sv.ChainView(cv_stale_ctrl), risk_class=1) == "CHAIN_TIP_STALE"

    # =========================================================================
    # CLASS II CONTRASTS: sighash_bytes: [] & expired: true pass chainview.schema.json
    # =========================================================================
    pol1 = {"kind": "key", "pk": sl.compressed_pubkey(sl.sha256(b"h-s2-11-p1"))}
    spk1, _ = sl.compile_script_policy(pol1)
    t0, t1 = sl.sha256(b"11-t0").hex(), sl.sha256(b"11-t1").hex()
    cv_schema_traps = {
        **base_cv,
        "names": {
            "id/trap": {
                "registration": {"txid": t0, "vout": 0},
                "expired": True,
                "expires_at_height": 1,
                "updates": [
                    {
                        "op": "NAME_FIRSTUPDATE", "txid": t0, "vout": 0, "confirmed_height": 100, "block_hash": tip_hash,
                        "owner_policy": pol1, "firstupdate_self_funded": True,
                        "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/trap", rand=b"\x11" * 20, value=b"{}").hex(),
                    },
                    {
                        "op": "NAME_UPDATE", "txid": t1, "vout": 0, "confirmed_height": 100, "block_hash": tip_hash,
                        "owner_policy": pol1,
                        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/trap", value=b"{}").hex(),
                        "prev_input": {"txid": t0, "vout": 0, "witness_policy": pol1, "sighash_bytes": []},  # empty array!
                    },
                ],
            }
        },
    }
    assert not _validate_chainview_schema(cv_schema_traps)
    # Code defends against sighash_bytes: [] (non-owner-authored -> NAME_WRITER_UNVERIFIED) and ignores expired: True
    _, err_w = v.resolve_name("id/trap", sv.ChainView(cv_schema_traps), require_writer=True)
    assert err_w == "NAME_WRITER_UNVERIFIED"
    nrec_nw, err_nw = v.resolve_name("id/trap", sv.ChainView(cv_schema_traps), require_writer=False)
    assert err_nw is None and nrec_nw is not None  # ignored expired: True!

    print("PASS H-S2-11 (Class I, MEDIUM): Confirmed best_header_height < tip_height bypass (L2777), dual confirmed+in_mempool acceptance (L2218), rebracket_tip same-hash timestamp override bypassing CHAIN_TIP_STALE (L2845-2868), plus Class II schema traps.")


if __name__ == "__main__":
    main()
