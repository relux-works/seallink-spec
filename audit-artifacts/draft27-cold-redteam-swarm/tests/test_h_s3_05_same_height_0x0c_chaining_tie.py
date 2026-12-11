#!/usr/bin/env python3
"""Round-2 Counterexample — H-S3-05 (Badge II — Rulebook-Only / Clean-Room Divergence, tier-2)

- Code behavior (verified live in test_regression_control):
  (1) Same-block chained T_rec_1 -> T_rec_2 at H=748600 (no 0x10): tools/seallink_verifier.py:9448-9455
      re-loops `cur_h = H` after Phase 4b, burning continuation recovery_seal in Iteration 2 while
      maturing T_rec_1 cleanly at H=748744 (`ADMIT B_2, recovery_burned=True`) instead of failing
      ORIGIN_STATUS_INCOMPLETE at H=748744!
  (2) Same-height Phase-3 0x10(H_1) on pending_rec_1 + second 0x0c T_rec_2 at H=748650:
      tools/seallink_verifier.py:9313-9367 cancels pending_rec_1 in Phase 3, refreshes rec_spend_h,
      and opens T_rec_2 in Phase 4 (`RECOVERY_FORBIDDEN, recovery_burned=False`).
- Rulebook gap (verified in test_demonstration_gap):
  SPEC-04 §6.1(3) L262-L264 specifies NEITHER the post-Phase-4b same-height `cur_h = H` re-loop
  for chained same-block 0x0c spends NOR the Phase-3 tie rule between 0x10 on pending_rec_1 and
  a same-height T_rec_2, causing opposite ADMIT vs RECOVERY_FORBIDDEN vs ORIGIN_STATUS_INCOMPLETE
  verdicts across clean-room implementations.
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
    sk = sl.deterministic_privkey(f"h-s3-05:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"h-s3-05:{label}".encode("utf-8")).hex()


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
    """Prove tools/seallink_verifier.py:9313-9367 & 9448-9455 cleanly handle BOTH H-S3-05 scenarios."""
    ch = _make_chain(tip_h=750500, now=1770000000)
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kd, ka = _kp("disp"), _kp("arb")
    k_bs, k_ss = _kp("bseal"), _kp("sseal")
    kb1, kb2, kb3 = _kp("b1"), _kp("b2"), _kp("b3")

    iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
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
        "name_recovery": {"arbiter_pk": ka["pk33"], "delay_blocks": 144, "disposer_pk": kd["pk33"], "mode": "dual_party_delayed", "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0}},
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
    b2_reg = {"txid": _h32("b2-fu"), "vout": 0}
    b2_obj = {"binding_mode": "recovery", "genesis": GENESIS, "name": "id/b2", "network": "main", "next_recovery_policy": vac_pol, "next_recovery_vout": 1, "origin_id": oid, "owner_policy": kb2["owner_pol"], "registration": b2_reg, "seq": 2, "supersedes_binding_id": b1_id, "type": "seallink-name-binding/1"}
    b2_id = sl.object_id(b2_obj)
    b3_reg = {"txid": _h32("b3-fu"), "vout": 0}
    b3_obj = {"binding_mode": "recovery", "genesis": GENESIS, "name": "id/b3", "network": "main", "next_recovery_policy": vac_pol, "next_recovery_vout": 1, "origin_id": oid, "owner_policy": kb3["owner_pol"], "registration": b3_reg, "seq": 2, "supersedes_binding_id": b1_id, "type": "seallink-name-binding/1"}
    b3_id = sl.object_id(b3_obj)
    _add_name(ch, "id/b2", b2_reg, kb2["owner_pol"], {"link": {"origin": oid}}, first_h=748500, upd_h=748550)
    _add_name(ch, "id/b3", b3_reg, kb3["owner_pol"], {"link": {"origin": oid}}, first_h=748500, upd_h=748550)

    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES)

    # Scenario 1: Same-block T_rec_1 -> T_rec_2 at H = 748600 (no 0x10)
    ch1 = copy.deepcopy(ch)
    _add_name(ch1, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748300, upd_h=748450)
    rec1_tx, rec2_tx = _h32("rec1"), _h32("rec2")
    ch1["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rec1_tx
    _add_tx(ch1, rec1_tx, 748600, {"1": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000, "spent_by_txid": rec2_tx}}, inputs=[{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}], opreturn_hex=sl.encode_opreturn(0x0c, b2_id, reg_txid_hex=b2_reg["txid"], reg_vout=0).hex())
    _add_tx(ch1, rec2_tx, 748600, {"1": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}}, inputs=[{"prev_txid": rec1_tx, "prev_vout": 1, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}], opreturn_hex=sl.encode_opreturn(0x0c, b3_id, reg_txid_hex=b3_reg["txid"], reg_vout=0).hex())
    ob1 = {"origin": orig_env, "origin_anchor_txid": orig_atx, "name_binding_txid": bind_tx, "recovery_bindings": [b2_obj]}
    st1, err1 = v.verify_origin_and_status(ob1, _clean_ch(ch1))
    assert err1 is None and st1 is not None and st1["binding"]["name"] == "id/b2" and st1["recovery_burned"] is True, (st1, err1)

    # Scenario 2: Same-height Phase-3 0x10(b2_id) + T_rec_2 at H = 748650 (evaluated at at_height=748660)
    ch2 = copy.deepcopy(ch)
    _add_name(ch2, "id/b1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748300, upd_h=748450, extra_updates=[
        {"txid": _h32("b1-cancel"), "confirmed_height": 748650, "value": {}, "opreturn_hex": sl.encode_opreturn(0x10, b2_id).hex()}
    ])
    ch2["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rec1_tx
    _add_tx(ch2, rec1_tx, 748600, {"1": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000, "spent_by_txid": rec2_tx}}, inputs=[{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}], opreturn_hex=sl.encode_opreturn(0x0c, b2_id, reg_txid_hex=b2_reg["txid"], reg_vout=0).hex())
    _add_tx(ch2, rec2_tx, 748650, {"1": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}}, inputs=[{"prev_txid": rec1_tx, "prev_vout": 1, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}], opreturn_hex=sl.encode_opreturn(0x0c, b3_id, reg_txid_hex=b3_reg["txid"], reg_vout=0).hex())
    ob2 = {"origin": orig_env, "origin_anchor_txid": orig_atx, "name_binding": b1_obj, "name_binding_txid": bind_tx, "recovery_bindings": [b3_obj]}
    st2, err2 = v.verify_origin_and_status(ob2, _clean_ch(ch2), at_height=748660)
    assert (st2, err2) == (None, "RECOVERY_FORBIDDEN"), (st2, err2)
    st2_fin, err2_fin = v.verify_origin_and_status(ob2, _clean_ch(ch2))
    assert err2_fin is None and st2_fin is not None and st2_fin["binding"]["name"] == "id/b3" and st2_fin["recovery_burned"] is False, (st2_fin, err2_fin)


def test_demonstration_gap() -> None:
    """Rulebook-only gap (H-S3-05 Badge II): SPEC-04 §6.1(3) L262-L264 omits BOTH the post-Phase-4b
    same-height re-loop rule for chained T_rec_1 -> T_rec_2 AND the Phase-3 tie rule for 0x10 on
    pending_rec vs same-height T_rec_2 (specifying Phase 3 tie only for pending_reb)."""
    spec_text = (REPO_ROOT / "spec" / "SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
    p3_start = spec_text.index("Phase 3")
    p4b_end = spec_text.index("Phase 4b") + 500
    phase_block = spec_text[p3_start:p4b_end]
    has_reloop_rule = ("re-loop" in phase_block.lower()) or ("same height" in phase_block.lower() and "recovery_seal" in phase_block.lower()) or ("cur_h = h" in phase_block.lower())
    has_pending_rec_tie = ("pending_rec" in phase_block and "0x10" in phase_block and "continuation" in phase_block.lower())
    assert has_reloop_rule and has_pending_rec_tie, (
        "H-S3-05 Badge II confirmed: SPEC-04 §6.1(3) Phases 3-4b specify NEITHER the post-Phase-4b "
        "same-height re-loop for chained T_rec_1 -> T_rec_2 (tools/seallink_verifier.py:9448-9455) "
        "NOR the Phase-3 0x10-on-pending_rec vs T_rec_2 tie rule (tools/seallink_verifier.py:9313-9367)."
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
