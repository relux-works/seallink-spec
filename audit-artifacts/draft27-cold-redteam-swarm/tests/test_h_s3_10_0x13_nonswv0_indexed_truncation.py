#!/usr/bin/env python3
"""Round-2 Counterexample — H-S3-10 (Badge I, tier-1)

0x13 non-SegWit-v0 inertness check (D26-FIX-09 / F-02) bypassed when b2_reg IS indexed in chain.names
with history_truncated=True (AND SPEC-04 §6.1(2)(1) orders (iv) truncation check before (v) SegWit-v0):
In tools/seallink_verifier.py:8517-8553 and 9030-9053, _is_sw_v0_hex() is checked ONLY inside
`if b2_name is None or b2_nrec is None:`! Whenever a legacy P2PKH / Taproot b2_reg IS present in
chain.names with history_truncated=True (the standard cold-observer state for an unsupported_script
legacy FIRSTUPDATE!) and tx13 spends an output of b2_reg, _validate_0x13_onchain skips _is_sw_v0_hex,
hits line 8649/8679, and fails closed ORIGIN_STATUS_INCOMPLETE — bricking B_1 (and any later 0x0c)!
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
    sk = sl.deterministic_privkey(f"h-s3-10:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"h-s3-10:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _encode_firstupdate_script(name: str, val_bytes: bytes, trailing_spk: bytes) -> str:
    def _push(b: bytes) -> bytes:
        n = len(b)
        if n == 0:
            return b"\x00"
        if n <= 75:
            return bytes([n]) + b
        return b"\x4c" + bytes([n]) + b
    # OP_NAME_FIRSTUPDATE (0x52) <name> <rand20> <value> OP_2DROP OP_2DROP <trailing_spk>
    return (b"\x52" + _push(name.encode("utf-8")) + _push(b"\x11" * 20) + _push(val_bytes) + b"\x6d\x6d" + trailing_spk).hex()


def _encode_update_script(name: str, val_bytes: bytes, trailing_spk: bytes) -> str:
    def _push(b: bytes) -> bytes:
        n = len(b)
        if n == 0:
            return b"\x00"
        if n <= 75:
            return bytes([n]) + b
        return b"\x4c" + bytes([n]) + b
    # OP_NAME_UPDATE (0x53) <name> <value> OP_2DROP OP_DROP <trailing_spk>
    return (b"\x53" + _push(name.encode("utf-8")) + _push(val_bytes) + b"\x6d\x75" + trailing_spk).hex()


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


def _add_tx(ch: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None, version: int | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    tx: dict[str, Any] = {
        "block_hash": _bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [_w_input(ch)],
        "outputs": outs,
    }
    if version is not None:
        tx["version"] = version
    ch["txs"][txid] = tx


def _add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int, upd_h: int, extra_updates: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rec = make_name_history(
        name, reg, owner_pol, val_obj,
        first_height=first_h, update_height=upd_h,
        extra_updates=extra_updates, firstupdate_self_funded=True,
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


def _build_scenario(*, index_b2_in_names: bool) -> tuple[Tier1Verifier, dict[str, Any], ChainView]:
    ch = _make_chain(tip_h=750500, now=1770000000)
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    k_bs, k_ss = _kp("bseal"), _kp("sseal")
    kb1, kb2_leg = _kp("b1"), _kp("b2-leg")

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
        "origin_class": "person",
        "request_sha256": _h32("orig-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kb1["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    assert_schema_valid("schemas/origin.schema.json", orig_env)
    oid = sl.object_id(orig_p)
    orig_atx = _h32("orig-atx")
    _add_tx(ch, orig_atx, 748200, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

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

    # Legacy P2PKH target b2_reg (non-SegWit-v0 FIRSTUPDATE trailing script 76a914...88ac)
    # followed by a SegWit NAME_UPDATE T_offer creating a SegWit consent_utxo at vout 1!
    b2_reg = {"txid": _h32("b2-legacy-fu"), "vout": 0}
    p2pkh_spk = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(kb2_leg["pk33"])) + b"\x88\xac"
    fu_spk_hex = _encode_firstupdate_script("id/b2-legacy", b"{}", p2pkh_spk)
    _add_tx(
        ch, b2_reg["txid"], 748500,
        {"0": {"script_pubkey_hex": fu_spk_hex, "value_sat": 1000}},
        version=0x7100,
    )
    offer_tx = _h32("b2-legacy-offer")
    upd_spk_hex = _encode_update_script("id/b2-legacy", b"{}", bytes.fromhex(kb2_leg["p2wpkh_spk"]))
    _add_tx(
        ch, offer_tx, 748600,
        {
            "0": {"script_pubkey_hex": upd_spk_hex, "value_sat": 1000},
            "1": {"script_pubkey_hex": kb2_leg["p2wpkh_spk"], "value_sat": 1000},
        },
        version=0x7100,
    )
    if index_b2_in_names:
        ch["names"]["id/b2-legacy"] = {
            "history_truncated": True,
            "first_error_height": 748500,
            "registration": b2_reg,
            "updates": [
                {
                    "block_hash": _bh(748500),
                    "block_time": ch["block_times"]["748500"],
                    "confirmed_height": 748500,
                    "firstupdate_self_funded": False,
                    "op": "NAME_FIRSTUPDATE",
                    "output_script_hex": fu_spk_hex,
                    "owner_policy": {"kind": "unsupported_script", "spk_hex": p2pkh_spk.hex()},
                    "txid": b2_reg["txid"],
                    "vout": 0,
                },
                {
                    "block_hash": _bh(748600),
                    "block_time": ch["block_times"]["748600"],
                    "confirmed_height": 748600,
                    "op": "NAME_UPDATE",
                    "output_script_hex": upd_spk_hex,
                    "owner_policy": kb2_leg["owner_pol"],
                    "txid": offer_tx,
                    "vout": 0,
                },
            ],
        }

    # tx13 on B_1 at h = 749000 targeting legacy P2PKH b2_reg and spending offer_tx:1
    tx13_id = _h32("tx13-legacy")
    f13 = sl.encode_opreturn(0x13, _h32("cand-leg"), b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    b1_rec = _add_name(
        ch, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}},
        first_h=748300, upd_h=748450,
        extra_updates=[{"txid": tx13_id, "confirmed_height": 749000, "value": {}, "opreturn_hex": f13}],
    )
    _add_tx(ch, b1_rec["updates"][1]["txid"], 748450, {"0": {"script_pubkey_hex": kb1["p2wpkh_spk"], "value_sat": 1000}}, version=0x7100)
    _add_tx(
        ch, tx13_id, 749000, {},
        inputs=[_w_input(ch, b1_rec["updates"][1]["txid"], 0, key_info=kb1), _w_input(ch, offer_tx, 1, key_info=kb2_leg)],
        opreturn_hex=f13,
        version=0x7100,
    )

    ob = {
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "name_binding": b1_obj,
        "name_binding_txid": bind_tx,
    }
    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES)
    return v, ob, _clean_ch(ch)


def test_regression_control() -> None:
    """Negative control: when legacy P2PKH b2_reg is ONLY in chain.txs (not in chain.names),
    lines 8551/9051 render tx13 inert and B_1 admits cleanly."""
    v, ob, ch = _build_scenario(index_b2_in_names=False)
    st, err = v.verify_origin_and_status(ob, ch)
    assert err is None and st is not None and st["binding"]["name"] == "id/b1", f"Expected inert 0x13 (ADMIT id/b1), got {(st, err)!r}"


def test_demonstration_gap() -> None:
    """Positive control (H-S3-10 Badge I): under SPEC-04 §6.1(2)(1)(v) (D26-FIX-09 / F-02), a 0x13
    targeting a legacy P2PKH b2_reg MUST ALWAYS be inert and NEVER brick B_1 with ORIGIN_STATUS_INCOMPLETE —
    including when b2_reg IS indexed in chain.names with history_truncated=True!"""
    v, ob, ch = _build_scenario(index_b2_in_names=True)
    st, err = v.verify_origin_and_status(ob, ch)
    assert err is None and st is not None and st["binding"]["name"] == "id/b1", (
        f"H-S3-10 Badge I confirmed: tools/seallink_verifier.py:8551/9051 skipped _is_sw_v0_hex because "
        f"b2_name was indexed in chain.names, hit line 8679 on history_truncated=True, and bricked B_1 "
        f"with err={err!r} instead of rendering the non-SegWit-v0 0x13 inert!"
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
