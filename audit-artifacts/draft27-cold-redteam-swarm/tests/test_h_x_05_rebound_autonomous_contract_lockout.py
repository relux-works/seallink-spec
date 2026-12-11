#!/usr/bin/env python3
"""Round-2 Counterexample — H-X-05 (Badge I on Probe B / tier-2; Badge II on Probe A / tier-2)

Autonomous 0x13 voluntary-rebind contract lockout (SPEC-04 §6.1 -> SPEC-05 §2.1, §2.3):
When an autonomous origin-certified actor (id/alice, B_1, link.grant = G_1) concludes a contract C
(listing party.name_pin = B_1, signing_policy = G_1; schemas/contract.schema.json forbids
ward_origin_id on autonomous parties) and later performs a lawful 0x13 VOLUNTARY_REBIND to
(id/alice2, B_2, link.grant = G_2):
- B_1 is cleared to "{}" and permanently refuses ORIGIN_BINDING_INVALID on live resolution.
- When id/alice2 signs seallink-termination/1 (branch = "either_party") under B_2's live G_2
  (supplying origin_bundle proving B_1 -> B_2), tools/seallink_verifier.py:18133-18194 fails
  WIRE_SIGNATURE (and even keeping G_1 fails ORIGIN_BINDING_INVALID at line 18247)!
- Meanwhile, routine in-place link.grant rotation G_1 -> G_2 on B_1 (without 0x13) ADMITs cleanly!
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
    sk = sl.deterministic_privkey(f"h-x-05:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"h-x-05:{label}".encode("utf-8")).hex()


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


def _build_scenario(*, perform_0x13_rebind: bool) -> tuple[Tier1Verifier, dict[str, Any], dict[str, Any], dict[str, Any], ChainView]:
    ch = _make_chain(tip_h=750500, now=1770000000)
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    k_bs, k_ss = _kp("bseal"), _kp("sseal")
    ka1, ka1_g1, ka1_g2, ka2, kb, kb_g = (
        _kp("alice-b1"), _kp("alice-g1"), _kp("alice-g2"), _kp("alice-b2"), _kp("bob-o"), _kp("bob-g")
    )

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
        "claims": {"intended_name": "id/alice", "intended_owner_policy": ka1["owner_pol"]},
        "genesis": GENESIS,
        "issuer": iss_role_pin,
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "person",
        "request_sha256": _h32("orig-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": ka1["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    assert_schema_valid("schemas/origin.schema.json", orig_env)
    oid = sl.object_id(orig_p)
    orig_atx = _h32("orig-atx")
    _add_tx(ch, orig_atx, 748200, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    a1_reg = {"txid": _h32("a1-fu"), "vout": 0}
    a1_obj = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/alice",
        "network": "main",
        "origin_id": oid,
        "owner_policy": ka1["owner_pol"],
        "registration": a1_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    a1_id = sl.object_id(a1_obj)
    bind_tx = _h32("bind-tx")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    _add_tx(
        ch, bind_tx, 748400, {},
        inputs=[_w_input(ch, bseal_tx, 0, key_info=k_bs)],
        opreturn_hex=sl.encode_opreturn(0x0c, a1_id, reg_txid_hex=a1_reg["txid"], reg_vout=0).hex(),
    )

    bob_reg = {"txid": _h32("bob-fu"), "vout": 0}
    _add_name(ch, "id/bob", bob_reg, kb["owner_pol"], {"link": {"grant": kb_g["xonly"]}}, first_h=748000, upd_h=748100)

    # Contract C concluded at h=748500 between autonomous id/alice (B_1, G_1) and id/bob!
    seal_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(ka1["pk33"], kb["pk33"])}
    c_seal_tx = _h32("c-seal-tx")
    _add_tx(ch, c_seal_tx, 748490, {"0": {"script_pubkey_hex": sl.compile_script_policy(seal_pol)[0].hex(), "value_sat": 1000}})
    contract_obj = {
        "clause_commitments": [_h32("cl-0")],
        "contract_salt": _h32("c-salt"),
        "genesis": GENESIS,
        "network": "main",
        "parties": [
            {
                "name_pin": {"name": "id/alice", "owner_policy": ka1["owner_pol"], "registration": a1_reg},
                "party_id": "alice",
                "role": "client",
                "signing_policy": {"m": 1, "pks": [ka1_g1["xonly"]]},
            },
            {
                "name_pin": {"name": "id/bob", "owner_policy": kb["owner_pol"], "registration": bob_reg},
                "party_id": "bob",
                "role": "provider",
                "signing_policy": {"m": 1, "pks": [kb_g["xonly"]]},
            },
        ],
        "profile": "service/v1",
        "seal": {"script_policy": seal_pol, "txid": c_seal_tx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": 760000, "not_before_height": 748500},
    }
    assert_schema_valid("schemas/contract.schema.json#/$defs/Contract", contract_obj)

    ob: dict[str, Any] = {
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "name_binding": a1_obj,
        "name_binding_txid": bind_tx,
    }
    if not perform_0x13_rebind:
        # Negative control: routine in-place link.grant rotation G_1 -> G_2 on B_1 (without 0x13)
        _add_name(
            ch, "id/alice", a1_reg, ka1["owner_pol"], {"link": {"grant": ka1_g1["xonly"], "origin": oid}},
            first_h=748300, upd_h=748450,
            extra_updates=[{"txid": _h32("a1-rot-g2"), "confirmed_height": 749000, "value": {"link": {"grant": ka1_g2["xonly"], "origin": oid}}}],
        )
    else:
        # Positive control: lawful 0x13 VOLUNTARY_REBIND id/alice (B_1) -> id/alice2 (B_2, link.grant = G_2)!
        a2_reg = {"txid": _h32("a2-fu"), "vout": 0}
        offer_tx = _h32("a2-offer")
        a2_obj = {
            "binding_mode": "voluntary",
            "consent_outpoint": {"txid": offer_tx, "vout": 1},
            "delay_blocks": 144,
            "genesis": GENESIS,
            "name": "id/alice2",
            "network": "main",
            "origin_id": oid,
            "owner_policy": ka2["owner_pol"],
            "registration": a2_reg,
            "seq": 2,
            "supersedes_binding_id": a1_id,
            "type": "seallink-name-binding/1",
        }
        assert_schema_valid("schemas/guardian.schema.json#/$defs/NameBinding", a2_obj)
        a2_id = sl.object_id(a2_obj)
        tx13_id = _h32("a1-tx13")
        f13 = sl.encode_opreturn(0x13, a2_id, b2_reg_txid_hex=a2_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
        a1_rec = _add_name(
            ch, "id/alice", a1_reg, ka1["owner_pol"], {"link": {"grant": ka1_g1["xonly"], "origin": oid}},
            first_h=748300, upd_h=748450,
            extra_updates=[{"txid": tx13_id, "confirmed_height": 749000, "value": {}, "opreturn_hex": f13}],
        )
        _add_tx(ch, a1_rec["updates"][1]["txid"], 748450, {"0": {"script_pubkey_hex": ka1["p2wpkh_spk"], "value_sat": 1000}}, version=0x7100)
        a2_rec = _add_name(
            ch, "id/alice2", a2_reg, ka2["owner_pol"], {},
            first_h=748700, upd_h=748800,
            extra_updates=[
                {"txid": offer_tx, "confirmed_height": 748900, "value": {}},
                {"txid": _h32("a2-step3"), "confirmed_height": 749144, "value": {"link": {"grant": ka1_g2["xonly"], "origin": oid}}},
            ],
        )
        _add_tx(ch, a2_rec["updates"][1]["txid"], 748800, {"0": {"script_pubkey_hex": ka2["p2wpkh_spk"], "value_sat": 1000}}, version=0x7100)
        _add_tx(ch, offer_tx, 748900, {"1": {"script_pubkey_hex": ka2["p2wpkh_spk"], "value_sat": 1000}}, inputs=[_w_input(ch, a2_rec["updates"][1]["txid"], 0, key_info=ka2)], version=0x7100)
        _add_tx(ch, tx13_id, 749000, {}, inputs=[_w_input(ch, a1_rec["updates"][1]["txid"], 0, key_info=ka1), _w_input(ch, offer_tx, 1, key_info=ka2)], opreturn_hex=f13, version=0x7100)
        ob["voluntary_rebind_bindings"] = [a2_obj]

    # Alice terminates C using her live link.grant key G_2!
    term_p = {
        "contract_id": sl.object_id(contract_obj),
        "genesis": GENESIS,
        "issued_at": ch["now"],
        "network": "main",
        "reason": "voluntary exit",
        "termination_branch": "either_party",
        "type": "seallink-termination/1",
    }
    term_env = sl.sign_envelope(term_p, [ka1_g2["sk"]])
    assert_schema_valid("schemas/contract.schema.json#/$defs/TerminationStatement", term_env)

    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES)
    return v, term_env, contract_obj, ob, _clean_ch(ch)


def test_regression_control() -> None:
    """Negative control: autonomous party id/alice rotating link.grant G_1 -> G_2 in-place on B_1
    terminates contract C cleanly (ADMIT)."""
    v, term_env, contract_obj, ob, ch = _build_scenario(perform_0x13_rebind=False)
    r = v.verify_termination(term_env, contract_obj, ch, origin_bundle=ob)
    assert r.verdict == "ADMIT", f"Expected ADMIT on in-place G_1 -> G_2 rotation, got {r}"


def test_demonstration_gap() -> None:
    """Positive control (H-X-05 Probe B Badge I): after autonomous origin-certified id/alice executes
    a lawful 0x13 VOLUNTARY_REBIND to id/alice2 (verified active by origin_bundle!), she MUST be able
    to terminate her own contract C using her live effective_binding's link.grant key G_2!"""
    v, term_env, contract_obj, ob, ch = _build_scenario(perform_0x13_rebind=True)
    # Sanity check: origin_bundle itself cleanly resolves to autonomous id/alice2!
    st_ok, err_ok = v.verify_origin_and_status(ob, ch)
    assert err_ok is None and st_ok is not None and st_ok["binding"]["name"] == "id/alice2", (st_ok, err_ok)

    r = v.verify_termination(term_env, contract_obj, ch, origin_bundle=ob)
    assert r.verdict == "ADMIT", (
        f"H-X-05 Badge I confirmed: autonomous origin-certified actor lawfully rebound via 0x13 "
        f"(id/alice -> id/alice2) is permanently locked out of terminating pre-rebind contract C "
        f"at tools/seallink_verifier.py:18141-18194 (verdict={r.verdict!r}, refusal_code={r.refusal_code!r})!"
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
