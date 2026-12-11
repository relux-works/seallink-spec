#!/usr/bin/env python3
"""Round-2 Counterexample — H-S3-03 (Badge I, tier-1)

Phase-1 / Phase-2b 0x13 Step-3 activation black hole after aborted_rec_invalid clears a pending_rec
opened during awaiting_activation:
- B_1 -> B_2 (0x13, h_13=748600, D=144 -> matures at H=748744, awaiting_activation=True).
- At h_rec=748750, invalid 0x0c T_rec targeting B_1 opens pending_rec (deadline=748894).
- At H=748760 (while pending_rec is open), B_2 confirms a completely valid owner-authored
  OP_NAME_UPDATE writing {"link": {"origin": oid}}.
- At H=748894: Phase 1 skips Step-3 activation (pending_rec is not None); Phase 2 aborts T_rec
  as aborted_rec_invalid (pending_rec = None); Phase 2b (SPEC-04 §6.1(3) L261 &
  tools/seallink_verifier.py:9281) checks `awaiting_activation_since == H` (748744 != 748894) -> SKIPPED!
- Thereafter awaiting_activation stays STUCK True for the rest of the automaton loop!
  A valid subsequent 0x13 voluntary rebind B_2 -> B_3 at H=749000 (maturing 749144, activating 749150)
  is NEVER EVEN SCHEDULED and silently DROPPED (verifier stays on B_2 instead of promoting B_3)!
- Even worse (non-monotonic Heisenbug): adding an unrelated cancelled 0x0c at H=748950 wakes Phase 1,
  clears awaiting_activation, and suddenly causes the exact same H=749000 B_2 -> B_3 0x13 to promote B_3!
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
SIG_HEX = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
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
    sk = sl.deterministic_privkey(f"h-s3-03:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"h-s3-03:{label}".encode("utf-8")).hex()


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


def _build_scenario(*, act_h: int) -> tuple[Tier1Verifier, dict[str, Any], ChainView]:
    ch = _make_chain(tip_h=750500, now=1770000000)
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kd, ka = _kp("disp"), _kp("arb")
    k_bs, k_ss = _kp("bseal"), _kp("sseal")
    kb1, kb2, kb3 = _kp("b1"), _kp("b2"), _kp("b3")

    iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {
        "name": "id/reg",
        "owner_policy": ki_o["owner_pol"],
        "registration": iss_reg,
        "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]},
    }
    _add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748050)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    bseal_tx, sseal_tx, rseal_tx = _h32("bseal"), _h32("sseal"), _h32("rseal")
    _add_tx(ch, bseal_tx, 748100, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch, sseal_tx, 748100, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch, rseal_tx, 748100, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})

    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": kb1["owner_pol"]},
        "genesis": GENESIS,
        "issuer": iss_role_pin,
        "name_recovery": {
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 144,
            "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0},
        },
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

    # 0x13 #1: B_1 -> B_2 at h_13 = 748600, D = 144 -> matures at H = 748744 (awaiting_activation = True)
    b2_reg = {"txid": _h32("b2-fu"), "vout": 0}
    offer2_tx = _h32("b2-offer")
    b2_obj = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": offer2_tx, "vout": 1},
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
    tx13_1 = _h32("tx13-1")
    f13_1 = sl.encode_opreturn(0x13, b2_id, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    b1_rec = _add_name(
        ch, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}},
        first_h=748300, upd_h=748450,
        extra_updates=[{"txid": tx13_1, "confirmed_height": 748600, "value": {}, "opreturn_hex": f13_1}],
    )
    _add_tx(ch, b1_rec["updates"][1]["txid"], 748450, {"0": {"script_pubkey_hex": kb1["p2wpkh_spk"], "value_sat": 1000}}, version=0x7100)

    # Invalid 0x0c at h_rec = 748750 (while B_2 awaiting_activation == True) targeting B_1 -> aborted_rec_invalid at H = 748894!
    rec_bad_tx = _h32("rec-bad-selfref")
    ch["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rec_bad_tx
    _add_tx(
        ch, rec_bad_tx, 748750,
        {"1": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}},
        inputs=[{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0c, _h32("bad-rec-cid"), reg_txid_hex=b1_reg["txid"], reg_vout=0).hex(),
    )

    # 0x13 #2: B_2 -> B_3 at H = 749000 (AFTER Step-3 activation at act_h AND AFTER aborted_rec_invalid at 748894!)
    b3_reg = {"txid": _h32("b3-fu"), "vout": 0}
    offer3_tx = _h32("b3-offer")
    b3_obj = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": offer3_tx, "vout": 1},
        "delay_blocks": 144,
        "genesis": GENESIS,
        "name": "id/b3",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb3["owner_pol"],
        "registration": b3_reg,
        "seq": 3,
        "supersedes_binding_id": b2_id,
        "type": "seallink-name-binding/1",
    }
    assert_schema_valid("schemas/guardian.schema.json#/$defs/NameBinding", b3_obj)
    b3_id = sl.object_id(b3_obj)
    tx13_2 = _h32("tx13-2")
    f13_2 = sl.encode_opreturn(0x13, b3_id, b2_reg_txid_hex=b3_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()

    b2_rec = _add_name(
        ch, "id/b2", b2_reg, kb2["owner_pol"], {},
        first_h=748400, upd_h=748500,
        extra_updates=[
            {"txid": offer2_tx, "confirmed_height": 748550, "value": {}},
            {"txid": _h32("b2-step3-act"), "confirmed_height": act_h, "value": {"link": {"origin": oid}}},
            {"txid": tx13_2, "confirmed_height": 749000, "value": {}, "opreturn_hex": f13_2},
        ],
    )
    _add_tx(ch, b2_rec["updates"][1]["txid"], 748500, {"0": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}}, version=0x7100)
    _add_tx(ch, offer2_tx, 748550, {"1": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}}, inputs=[_w_input(ch, b2_rec["updates"][1]["txid"], 0, key_info=kb2)], version=0x7100)
    _add_tx(ch, tx13_1, 748600, {}, inputs=[_w_input(ch, b1_rec["updates"][1]["txid"], 0, key_info=kb1), _w_input(ch, offer2_tx, 1, key_info=kb2)], opreturn_hex=f13_1, version=0x7100)
    _add_tx(ch, b2_rec["updates"][3]["txid"], act_h, {"0": {"script_pubkey_hex": kb2["p2wpkh_spk"], "value_sat": 1000}}, version=0x7100)

    b3_rec = _add_name(
        ch, "id/b3", b3_reg, kb3["owner_pol"], {},
        first_h=748800, upd_h=748900,
        extra_updates=[
            {"txid": offer3_tx, "confirmed_height": 748950, "value": {}},
            {"txid": _h32("b3-step3-act"), "confirmed_height": 749150, "value": {"link": {"origin": oid}}},
        ],
    )
    _add_tx(ch, b3_rec["updates"][1]["txid"], 748900, {"0": {"script_pubkey_hex": kb3["p2wpkh_spk"], "value_sat": 1000}}, version=0x7100)
    _add_tx(ch, offer3_tx, 748950, {"1": {"script_pubkey_hex": kb3["p2wpkh_spk"], "value_sat": 1000}}, inputs=[_w_input(ch, b3_rec["updates"][1]["txid"], 0, key_info=kb3)], version=0x7100)
    _add_tx(ch, tx13_2, 749000, {}, inputs=[_w_input(ch, b2_rec["updates"][3]["txid"], 0, key_info=kb2), _w_input(ch, offer3_tx, 1, key_info=kb3)], opreturn_hex=f13_2, version=0x7100)

    ob = {
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "name_binding_txid": bind_tx,
        "voluntary_rebind_bindings": [b2_obj, b3_obj],
    }
    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES)
    return v, ob, _clean_ch(ch)


def test_regression_control() -> None:
    """Negative control: when B_2's Step-3 activation confirms at H = 748895 (1 block AFTER aborted_rec_invalid
    at 748894), Phase 1 runs with pending_rec=None, activates B_2, and B_2 -> B_3 0x13 cleanly promotes B_3."""
    v, ob, ch = _build_scenario(act_h=748895)
    st, err = v.verify_origin_and_status(ob, ch)
    assert err is None and st is not None, f"Expected ADMIT B_3, got err={err!r}"
    assert st["binding"]["name"] == "id/b3" and st["binding"]["seq"] == 3, st["binding"]


def test_demonstration_gap() -> None:
    """Positive control (H-S3-03 Badge I): when B_2's valid Step-3 activation confirms at H = 748760
    (>= 748744, during the aborted 0x0c window [748750, 748894)), Phase 2b's `awaiting_activation_since == H`
    guard skips activation at 748894, leaving awaiting_activation stuck True and silently dropping the valid
    subsequent B_2 -> B_3 0x13 at H = 749000!"""
    v, ob, ch = _build_scenario(act_h=748760)
    st, err = v.verify_origin_and_status(ob, ch)
    assert err is None and st is not None, f"Unexpected refusal: {err!r}"
    assert st["binding"]["name"] == "id/b3" and st["binding"]["seq"] == 3, (
        f"H-S3-03 Badge I confirmed: Phase 2b skipped Step-3 activation after aborted_rec_invalid at 748894 "
        f"(tools/seallink_verifier.py:9281 awaiting_activation_since == H), leaving awaiting_activation stuck True "
        f"and silently dropping B_2 -> B_3 0x13 at 749000! active binding stuck at {st['binding']['name']!r} seq={st['binding']['seq']}"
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
