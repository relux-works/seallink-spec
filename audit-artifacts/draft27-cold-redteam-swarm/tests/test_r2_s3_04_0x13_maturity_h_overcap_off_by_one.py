#!/usr/bin/env python3
"""Round-2 Counterexample — R2-S3-04 (New Round-2 Code Bug, Badge I, tier-2)

Off-by-one maturity-height over-cap abort on 0x13 VOLUNTARY_REBIND (tools/seallink_verifier.py:9207):
B_1's 0x10 cancellation window for a 0x13 maturing at H = h_13 + D is strictly [h_13, H - 1]
(SPEC-04 §6(2) L213: "if proposing B_1 exceeds 16,384 updates BEFORE maturity, pending_reb aborts
deterministically as aborted_b2_invalid"; line 8970 sets win_end_r = min(deadline - 1, eval_h)).
Yet Phase 2 maturity at tools/seallink_verifier.py:9207 checks:
    if self._binding_history_over_cap(nrec_b1_mat, H):
        b2_oc_st = "invalid"
inclusive of exact maturity height H instead of H - 1!
Thus when B_1 remains strictly within max_history_steps throughout the entire [h_13, H - 1]
cancellation window (zero veto silencing!), and update #(max_history_steps + 1) lands on B_1 at
exact maturity height H (outside the cancellation window!), line 9207 retroactively aborts the
already-matured 0x13 as `aborted_b2_invalid` instead of promoting B_2!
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
    sk = sl.deterministic_privkey(f"r2-s3-04:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"r2-s3-04:{label}".encode("utf-8")).hex()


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


def _build_scenario(*, extra_b1_update_height: int) -> tuple[Tier1Verifier, dict[str, Any], ChainView]:
    # Use configurable max_history_steps=5 to test exact boundary (5th update vs 6th update at H vs H+1)
    ch = _make_chain(tip_h=750500, now=1770000000)
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    k_bs, k_ss = _kp("bseal"), _kp("sseal")
    kb1, kb2 = _kp("b1"), _kp("b2")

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

    b2_reg = {"txid": _h32("b2-fu"), "vout": 0}
    offer_tx = _h32("b2-offer")
    b2_obj = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": offer_tx, "vout": 1},
        "delay_blocks": 144,
        "genesis": GENESIS,
        "name": "id/b2",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb2["owner_pol"],
        "registration": b2_reg,
        "seq": 2,
        "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    assert_schema_valid("schemas/guardian.schema.json#/$defs/NameBinding", b2_obj)
    b2_id = sl.object_id(b2_obj)
    tx13_id = _h32("tx13-cap")
    f13 = sl.encode_opreturn(0x13, b2_id, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()

    # B_1 updates: #1 (748300 FU), #2 (748450), #3 (749000 tx13), #4 (749050), #5 (749100) -> EXACTLY 5 == max_history_steps through H-1=749143!
    # #6 lands at extra_b1_update_height (749144 == exact maturity H, or 749145 == H + 1)!
    b1_rec = _add_name(
        ch, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}},
        first_h=748300, upd_h=748450,
        extra_updates=[
            {"txid": tx13_id, "confirmed_height": 749000, "value": {}, "opreturn_hex": f13},
            {"txid": _h32("b1-u4"), "confirmed_height": 749050, "value": {}},
            {"txid": _h32("b1-u5"), "confirmed_height": 749100, "value": {}},
            {"txid": _h32("b1-u6"), "confirmed_height": extra_b1_update_height, "value": {}},
        ],
    )
    _add_tx(ch, b1_rec["updates"][1]["txid"], 748450, {"0": {"script_pubkey_hex": kb1["p2wpkh_spk"], "value_sat": 1000}}, version=0x7100)
    b2_rec = _add_name(
        ch, "id/b2", b2_reg, kb2["owner_pol"], {},
        first_h=748700, upd_h=748800,
        extra_updates=[
            {"txid": offer_tx, "confirmed_height": 748900, "value": {}},
            {"txid": _h32("b2-step3"), "confirmed_height": 749144, "value": {"link": {"origin": oid}}},
        ],
    )
    _add_tx(ch, b2_rec["updates"][1]["txid"], 748800, {"0": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}}, version=0x7100)
    _add_tx(ch, offer_tx, 748900, {"1": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}}, inputs=[_w_input(ch, b2_rec["updates"][1]["txid"], 0, key_info=kb2)], version=0x7100)
    _add_tx(ch, tx13_id, 749000, {}, inputs=[_w_input(ch, b1_rec["updates"][1]["txid"], 0, key_info=kb1), _w_input(ch, offer_tx, 1, key_info=kb2)], opreturn_hex=f13, version=0x7100)

    ob = {
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "name_binding": b1_obj,
        "name_binding_txid": bind_tx,
        "voluntary_rebind_bindings": [b2_obj],
    }
    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], max_history_steps=5, enabled_modules=ALL_OPTIONAL_MODULES)
    return v, ob, _clean_ch(ch)


def test_regression_control() -> None:
    """Negative control: when B_1's 6th update lands at H + 1 = 749145 (after maturity H = 749144),
    B_2 promotes cleanly."""
    v, ob, ch = _build_scenario(extra_b1_update_height=749145)
    st, err = v.verify_origin_and_status(ob, ch)
    assert err is None and st is not None and st["binding"]["name"] == "id/b2", f"Expected B_2 promoted, got {(st, err)!r}"


def test_demonstration_gap() -> None:
    """Positive control (R2-S3-04 Badge I): B_1 had <= 5 updates throughout the ENTIRE [749000, 749143]
    cancellation window (zero 0x10 veto silencing). Update #6 landing on B_1 at exact maturity H=749144
    (outside the cancellation window!) MUST NOT retroactively abort pending_reb as aborted_b2_invalid!"""
    v, ob, ch = _build_scenario(extra_b1_update_height=749144)
    st, err = v.verify_origin_and_status(ob, ch)
    assert err is None and st is not None and st["binding"]["name"] == "id/b2", (
        f"R2-S3-04 Badge I confirmed: tools/seallink_verifier.py:9207 checked _binding_history_over_cap(nrec_b1_mat, H) "
        f"inclusive of maturity block H=749144 instead of H-1=749143, aborting valid 0x13 as aborted_b2_invalid! "
        f"got st_name={st['binding']['name'] if st else None!r}, err={err!r}"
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
