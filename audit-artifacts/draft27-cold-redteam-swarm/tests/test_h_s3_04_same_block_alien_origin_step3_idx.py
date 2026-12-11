#!/usr/bin/env python3
"""Round-2 Counterexample — H-S3-04 (Badge II — Rulebook-Only / Clean-Room Divergence, tier-2)

- Code defense (verified live in test_regression_control):
  tools/seallink_verifier.py:7047-7070 (_check_b2_step3_activated_onchain) scans ALL owner-authored
  updates with `uh >= since_h` in chronological updates[] order, rejecting same-block pre-activation
  alien `link.origin != origin_id` (blocking single-block chained-0x13 taint laundering onto B_3!)
  AND records ONLY the FIRST matching update (`if not activated:`) as `step3_u_idx`!
- Rulebook gap (verified in test_demonstration_gap):
  SPEC-04 §6.1(2) L257 narrows the H-S3-06 invariant to the open height interval `(h_13 + D, h_act)`
  (which is EMPTY for same-block u_1 < u_2 at h_act and misses h == h_13 + D!), and §6.1(3) L259/L261
  never specifies whether `step3_u_idx` is the FIRST vs LAST matching activation update in block H.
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
    sk = sl.deterministic_privkey(f"h-s3-04:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"h-s3-04:{label}".encode("utf-8")).hex()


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


def test_regression_control() -> None:
    """Prove tools/seallink_verifier.py:7047-7070 ALREADY defends BOTH parts of H-S3-04:
    (1) Same-block pre-activation alien link.origin (u_1=alien, u_2=oid, u_3=0x13->B_3 at H=748800)
        keeps awaiting_activation=True and blocks chained-0x13 taint laundering (ORIGIN_BINDING_INVALID)!
    (2) Clean same-block multi-update activation (u_1=oid, u_2=0x13->B_3, u_3=oid at H=748800) records
        FIRST update u_1 as step3_u_idx, letting u_2 cleanly promote B_3!"""
    def _run(*, include_same_block_alien: bool) -> tuple[dict[str, Any] | None, str | None]:
        ch = _make_chain(tip_h=750500, now=1770000000)
        ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
        k_bs, k_ss = _kp("bseal"), _kp("sseal")
        kb1, kb2, kb3 = _kp("b1"), _kp("b2"), _kp("b3")

        iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
        iss_pin = {"name": "id/reg", "registration": iss_reg}
        iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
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
        b1_obj = {"binding_mode": "initial", "genesis": GENESIS, "name": "id/b1", "network": "main", "origin_id": oid, "owner_policy": kb1["owner_pol"], "registration": b1_reg, "seq": 1, "type": "seallink-name-binding/1"}
        b1_id = sl.object_id(b1_obj)
        bind_tx = _h32("bind-tx")
        ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
        _add_tx(ch, bind_tx, 748400, {}, inputs=[_w_input(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, b1_id, reg_txid_hex=b1_reg["txid"], reg_vout=0).hex())

        b2_reg, offer2_tx = {"txid": _h32("b2-fu"), "vout": 0}, _h32("b2-offer")
        b2_obj = {"binding_mode": "voluntary", "consent_outpoint": {"txid": offer2_tx, "vout": 1}, "delay_blocks": 144, "genesis": GENESIS, "name": "id/b2", "network": "main", "origin_id": oid, "owner_policy": kb2["owner_pol"], "registration": b2_reg, "seq": 2, "supersedes_binding_id": b1_id, "type": "seallink-name-binding/1"}
        b2_id = sl.object_id(b2_obj)
        tx13_1 = _h32("tx13-1")
        f13_1 = sl.encode_opreturn(0x13, b2_id, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
        b1_rec = _add_name(ch, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748300, upd_h=748450, extra_updates=[{"txid": tx13_1, "confirmed_height": 748600, "value": {}, "opreturn_hex": f13_1}])
        _add_tx(ch, b1_rec["updates"][1]["txid"], 748450, {"0": {"script_pubkey_hex": kb1["p2wpkh_spk"], "value_sat": 1000}}, version=0x7100)

        b3_reg, offer3_tx = {"txid": _h32("b3-fu"), "vout": 0}, _h32("b3-offer")
        b3_obj = {"binding_mode": "voluntary", "consent_outpoint": {"txid": offer3_tx, "vout": 1}, "delay_blocks": 144, "genesis": GENESIS, "name": "id/b3", "network": "main", "origin_id": oid, "owner_policy": kb3["owner_pol"], "registration": b3_reg, "seq": 3, "supersedes_binding_id": b2_id, "type": "seallink-name-binding/1"}
        b3_id = sl.object_id(b3_obj)
        tx13_2 = _h32("tx13-2")
        f13_2 = sl.encode_opreturn(0x13, b3_id, b2_reg_txid_hex=b3_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()

        if include_same_block_alien:
            b2_extras = [
                {"txid": offer2_tx, "confirmed_height": 748550, "value": {}},
                {"txid": _h32("b2-alien"), "confirmed_height": 748800, "value": {"link": {"origin": _h32("alien-oid")}}},
                {"txid": _h32("b2-act"), "confirmed_height": 748800, "value": {"link": {"origin": oid}}},
                {"txid": tx13_2, "confirmed_height": 748800, "value": {}, "opreturn_hex": f13_2},
            ]
            prev_tx_for_13_2 = _h32("b2-act")
        else:
            b2_extras = [
                {"txid": offer2_tx, "confirmed_height": 748550, "value": {}},
                {"txid": _h32("b2-act-1"), "confirmed_height": 748800, "value": {"link": {"origin": oid}}},
                {"txid": tx13_2, "confirmed_height": 748800, "value": {}, "opreturn_hex": f13_2},
                {"txid": _h32("b2-act-2"), "confirmed_height": 748800, "value": {"link": {"origin": oid}}},
            ]
            prev_tx_for_13_2 = _h32("b2-act-1")

        b2_rec = _add_name(ch, "id/b2", b2_reg, kb2["owner_pol"], {}, first_h=748400, upd_h=748500, extra_updates=b2_extras)
        _add_tx(ch, b2_rec["updates"][1]["txid"], 748500, {"0": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}}, version=0x7100)
        _add_tx(ch, offer2_tx, 748550, {"1": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}}, inputs=[_w_input(ch, b2_rec["updates"][1]["txid"], 0, key_info=kb2)], version=0x7100)
        _add_tx(ch, tx13_1, 748600, {}, inputs=[_w_input(ch, b1_rec["updates"][1]["txid"], 0, key_info=kb1), _w_input(ch, offer2_tx, 1, key_info=kb2)], opreturn_hex=f13_1, version=0x7100)
        _add_tx(ch, prev_tx_for_13_2, 748800, {"0": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}}, version=0x7100)

        b3_rec = _add_name(ch, "id/b3", b3_reg, kb3["owner_pol"], {}, first_h=748600, upd_h=748700, extra_updates=[
            {"txid": offer3_tx, "confirmed_height": 748750, "value": {}},
            {"txid": _h32("b3-act"), "confirmed_height": 748950, "value": {"link": {"origin": oid}}},
        ])
        _add_tx(ch, b3_rec["updates"][1]["txid"], 748700, {"0": {"script_pubkey_hex": kb3["p2wpkh_spk"], "value_sat": 1000}}, version=0x7100)
        _add_tx(ch, offer3_tx, 748750, {"1": {"script_pubkey_hex": kb3["p2wpkh_spk"], "value_sat": 1000}}, inputs=[_w_input(ch, b3_rec["updates"][1]["txid"], 0, key_info=kb3)], version=0x7100)
        _add_tx(ch, tx13_2, 748800, {}, inputs=[_w_input(ch, prev_tx_for_13_2, 0, key_info=kb2), _w_input(ch, offer3_tx, 1, key_info=kb3)], opreturn_hex=f13_2, version=0x7100)

        ob = {"origin": orig_env, "origin_anchor_txid": orig_atx, "name_binding_txid": bind_tx, "voluntary_rebind_bindings": [b2_obj, b3_obj]}
        v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES)
        return v.verify_origin_and_status(ob, _clean_ch(ch))

    # Defense (1): same-block alien link.origin blocks taint laundering onto B_3!
    st_bad, err_bad = _run(include_same_block_alien=True)
    assert (st_bad, err_bad) == (None, "ORIGIN_BINDING_INVALID"), f"Expected code defense ORIGIN_BINDING_INVALID, got {(st_bad, err_bad)!r}"
    # Defense (2): first matching update in block H sets step3_u_idx, allowing u_2 (0x13) before u_3 (second link.origin) to promote B_3!
    st_ok, err_ok = _run(include_same_block_alien=False)
    assert err_ok is None and st_ok is not None and st_ok["binding"]["name"] == "id/b3", f"Expected B_3 promoted via first step3_u_idx, got {(st_ok, err_ok)!r}"


def test_demonstration_gap() -> None:
    """Rulebook-only gap (H-S3-04 Badge II): SPEC-04 §6.1(2) L257 states the H-S3-06 alien link.origin
    invariant strictly as the open height interval `(h_13 + D, h_act)` (excluding same-block u_idx < step3_u_idx
    and exact maturity h_13 + D), and §6.1(3) L259/L261 omits specifying FIRST vs LAST step3_u_idx!"""
    spec_text = (REPO_ROOT / "spec" / "SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
    has_open_interval_bug = "open gap **`(h_13 + D, h_act)`**" in spec_text
    assert not has_open_interval_bug, (
        "H-S3-04 Badge II confirmed: SPEC-04 §6.1(2) L257 still restricts H-S3-06 alien link.origin "
        "to the open height interval `(h_13 + D, h_act)` (which excludes same-block u_1 < u_2 at h_act!), "
        "diverging from tools/seallink_verifier.py:7047-7070 (`uh >= since_h` + first `step3_u_idx`)."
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
