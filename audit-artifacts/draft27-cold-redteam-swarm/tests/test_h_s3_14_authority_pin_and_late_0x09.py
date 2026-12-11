#!/usr/bin/env python3
"""Round-2 Counterexample — H-S3-14 (Badge I on Sub-item 4 / tier-3; Badge II on Sub-items 1-3 / tier-2)

Sub-item 4 (Badge I live in tools/seallink_verifier.py:7224-7238, 7405, 7475):
Because seallink-origin/1's 0x09 anchor spends no single-use UTXO, any observer of a public origin/1
whose status_seal was terminally ended by seallink-end/1 at h_end ∈ [h_1, h_firstupdate) can broadcast
a duplicate 0x09 anchor tx_2 at h_2 ∈ (h_end, h_firstupdate) and submit origin_anchor_txid = tx_2.
Line 7475 (`if h_spend < h_origin: break`) skips seallink-end/1 and flips terminal SUBJECT_ENDED
(with durable origin closure) into retryable ORIGIN_STATUS_INCOMPLETE (zero durable closure)!
(Sub-items 1-3 — authority (name,registration) matching, guardian-less agent capacity/1, and 0x0d
revision/slot checks — are defended in tools/seallink_verifier.py:7491, 7524, 9938-9939 and proven
Badge II in r2-sec3.md.)
"""
from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env and (Path(env) / "tools" / "seallink_verifier.py").is_file():
        return Path(env)
    for p in Path(__file__).resolve().parents:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd()
    return Path("/home/agent/seallink-spec")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

import seallink_ref as sl
from seallink_verifier import (
    ALL_OPTIONAL_MODULES,
    ChainView,
    FencedJournal,
    Tier1Verifier,
    make_name_history,
    make_segwit_input,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
_SCHEMA_CACHE: dict[str, Any] = {}


def _get_validator(schema_ref: str) -> Draft202012Validator:
    if not _SCHEMA_CACHE:
        resources = []
        id_by_rel: dict[str, str] = {}
        for folder in ("schemas", "conformance/schemas"):
            for sp in sorted((REPO_ROOT / folder).glob("*.schema.json")):
                doc = json.loads(sp.read_text(encoding="utf-8"))
                uri = doc.get("$id", f"https://seallink.org/{folder}/{sp.name}")
                id_by_rel[f"{folder}/{sp.name}"] = uri
                resources.append((uri, Resource.from_contents(doc, default_specification=DRAFT202012)))
        _SCHEMA_CACHE["reg"] = Registry().with_resources(resources)
        _SCHEMA_CACHE["ids"] = id_by_rel
        _SCHEMA_CACHE["vals"] = {}
    if schema_ref not in _SCHEMA_CACHE["vals"]:
        if "#" in schema_ref:
            path_part, ptr = schema_ref.split("#", 1)
            sub = {"$ref": f"{_SCHEMA_CACHE['ids'][path_part]}#{ptr}"}
        else:
            sub = {"$ref": _SCHEMA_CACHE["ids"][schema_ref]}
        _SCHEMA_CACHE["vals"][schema_ref] = Draft202012Validator(sub, registry=_SCHEMA_CACHE["reg"])
    return _SCHEMA_CACHE["vals"][schema_ref]


def assert_schema_valid(schema_ref: str, obj: Any) -> None:
    errs = list(_get_validator(schema_ref).iter_errors(obj))
    if errs:
        raise AssertionError(f"Schema validation failed for {schema_ref}: {errs[0].message} at {list(errs[0].path)}")


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s3-14:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"h-s3-14:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _make_chain(tip_h: int = 750500, now: int = 1770000000) -> dict[str, Any]:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": _bh(tip_h),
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
            "start": {"height": tip_h, "hash": _bh(tip_h)},
            "end": {"height": tip_h, "hash": _bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_txid: {
                "block_hash": _bh(tip_h - 2999),
                "block_time": btimes[str(tip_h - 2999)],
                "confirmed_height": tip_h - 2999,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_txid": fund_txid,
        "_fund_k": fund_k,
    }


def _w_input(ch: dict[str, Any], prev_txid: str | None = None, prev_vout: int = 0, *, key_info: dict[str, Any] | None = None) -> dict[str, Any]:
    ptx = prev_txid or ch["_fund_txid"]
    ki = key_info or ch["_fund_k"]
    return make_segwit_input(ptx, prev_vout, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])


def _add_tx(ch: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": _bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [_w_input(ch)],
        "outputs": outs,
    }


def _add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int, upd_h: int) -> dict[str, Any]:
    rec = make_name_history(
        name, reg, owner_pol, val_obj,
        first_height=first_h, update_height=upd_h, firstupdate_self_funded=True,
    )
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = _bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def _clean_ch(ch: dict[str, Any]) -> ChainView:
    raw = {k: v for k, v in ch.items() if not k.startswith("_")}
    assert_schema_valid("conformance/schemas/chainview.schema.json", raw)
    return ChainView(raw)


def _build_scenario(*, use_late_duplicate_0x09: bool) -> tuple[Tier1Verifier, dict[str, Any], ChainView, FencedJournal]:
    ch = _make_chain(tip_h=750500, now=1770000000)
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    k_bs, k_ss = _kp("bseal"), _kp("sseal")
    kb1 = _kp("b1")

    iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {
        "name": "id/reg",
        "owner_policy": ki_o["owner_pol"],
        "registration": iss_reg,
        "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]},
    }
    _add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748050)

    bseal_tx, sseal_tx = _h32("bseal"), _h32("sseal")
    _add_tx(ch, bseal_tx, 748100, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch, sseal_tx, 748100, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})

    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": kb1["owner_pol"]},
        "genesis": GENESIS,
        "issuer": iss_role_pin,
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "agent",
        "request_sha256": _h32("orig-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kb1["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    assert_schema_valid("schemas/origin.schema.json", orig_env)
    oid = sl.object_id(orig_p)
    orig_caddr = sl.content_addr(orig_env)

    # Original 0x09 anchor at h_1 = 748200
    orig_atx_1 = _h32("orig-atx-1")
    _add_tx(ch, orig_atx_1, 748200, {}, opreturn_hex=sl.encode_opreturn(0x09, orig_caddr).hex())

    # Lawful seallink-end/1 spends status_seal at h_end = 748210 (terminally ending the origin!)
    end_p = {
        "basis_sha256": _h32("end-basis"),
        "genesis": GENESIS,
        "issued_at": ch["block_times"]["748210"],
        "issuer": iss_role_pin,
        "network": "main",
        "origin_id": oid,
        "reason": "dematerialization",
        "status_prev_outpoint": {"txid": sseal_tx, "vout": 0},
        "type": "seallink-end/1",
    }
    end_env = sl.sign_envelope(end_p, [ki_cred["sk"]])
    assert_schema_valid("schemas/guardian.schema.json#/$defs/EndRecord", end_env)
    end_tx = _h32("end-tx")
    ch["txs"][sseal_tx]["outputs"]["0"]["spent_by_txid"] = end_tx
    _add_tx(
        ch, end_tx, 748210, {},
        inputs=[_w_input(ch, sseal_tx, 0, key_info=k_ss)],
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex(),
    )

    # Duplicate 0x09 anchor broadcast by observer at h_2 = 748250 ∈ (h_end=748210, h_fu=748300)!
    orig_atx_2 = _h32("orig-atx-2")
    _add_tx(ch, orig_atx_2, 748250, {}, opreturn_hex=sl.encode_opreturn(0x09, orig_caddr).hex())

    b1_reg = {"txid": _h32("b1-fu"), "vout": 0}
    b1_obj = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/b1",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb1["owner_pol"],
        "registration": b1_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_id = sl.object_id(b1_obj)
    bind_tx = _h32("bind-tx")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    _add_tx(
        ch, bind_tx, 748400, {},
        inputs=[_w_input(ch, bseal_tx, 0, key_info=k_bs)],
        opreturn_hex=sl.encode_opreturn(0x0c, b1_id, reg_txid_hex=b1_reg["txid"], reg_vout=0).hex(),
    )
    _add_name(ch, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748300, upd_h=748450)

    ob = {
        "origin": orig_env,
        "origin_anchor_txid": orig_atx_2 if use_late_duplicate_0x09 else orig_atx_1,
        "name_binding": b1_obj,
        "name_binding_txid": bind_tx,
        "end_record": end_env,
    }
    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES)
    j = FencedJournal(_h32(f"j-{use_late_duplicate_0x09}"), chain_scope=("main", GENESIS))
    return v, ob, _clean_ch(ch), j


def test_regression_control() -> None:
    """Negative control: using the authentic h_1=748200 0x09 anchor returns terminal SUBJECT_ENDED
    and persists durable origin closure (journal.pos == 1)."""
    v, ob, ch, j = _build_scenario(use_late_duplicate_0x09=False)
    st, err = v.verify_origin_and_status(ob, ch, journal=j)
    assert (st, err) == (None, "SUBJECT_ENDED"), f"Expected SUBJECT_ENDED, got {(st, err)!r}"
    assert j.pos == 1, f"Expected durable SUBJECT_ENDED closure written, got j.pos={j.pos}"


def test_demonstration_gap() -> None:
    """Positive control (H-S3-14 Sub-item 4 Badge I): presenting a late duplicate 0x09 anchor tx_2
    at h_2=748250 ∈ (h_end=748210, h_fu=748300) MUST still recognize terminal seallink-end/1
    (SUBJECT_ENDED + durable closure), NOT mask it behind retryable ORIGIN_STATUS_INCOMPLETE!"""
    v, ob, ch, j = _build_scenario(use_late_duplicate_0x09=True)
    st, err = v.verify_origin_and_status(ob, ch, journal=j)
    assert (st, err) == (None, "SUBJECT_ENDED") and j.pos == 1, (
        f"H-S3-14 Sub-item 4 Badge I confirmed: late duplicate 0x09 anchor at h_2=748250 triggered "
        f"tools/seallink_verifier.py:7475 (`h_spend < h_origin`) and flipped terminal SUBJECT_ENDED "
        f"(durable closure) into retryable err={err!r} with j.pos={j.pos}!"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION_CONTROL_FAILED: {type(exc).__name__}: {exc}")
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"GAP_CONFIRMED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED_ERROR: {type(exc).__name__}: {exc}")
        sys.exit(4)
    print("GAP_FIXED_OR_NOT_REPRODUCED")
    sys.exit(3 if expect_gap else 0)
