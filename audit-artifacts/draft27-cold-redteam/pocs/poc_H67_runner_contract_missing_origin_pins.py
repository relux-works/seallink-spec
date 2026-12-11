#!/usr/bin/env python3
"""
PoC for H-67 (Class I — Confirmed Spec/Schema + Runner-ABI Contradiction, MEDIUM):
`schemas/runner-contract.schema.json` and `GatekeeperPolicy` omit `trusted_origin_issuer_pins`
across five origin-aware verification runners (7 closed runner branches) despite accepting
`origin_bundle` / `origin_bundles_by_oid` and requiring `trusted_origin_issuer_pins` at runtime.

Demonstrates on unmodified commit bff37882 (strict Draft 2020-12 jsonschema enabled):
  1. All 7 closed runner branches (`SecurityCase`: `release`, `log_checkpoint`, `artifact_ticket`,
     `issuer_role`, `cert_entry_proof`; `MatrixCase`: `log_checkpoint`, `artifact_ticket`) plus
     `schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy` declare `additionalProperties: false`
     and OMIT `trusted_origin_issuer_pins` (while all 7 runner branches accept `origin_bundle`).
  2. Executing a genuine origin-certified `seallink-release/1` through `build_security_suite.execute_security_case`:
     - WITH `trusted_origin_issuer_pins` in `case["inputs"]`: `execute_security_case` returns
       `("ADMIT", None)` — YET `schemas/runner-contract.schema.json#/$defs/SecurityCase` REJECTS
       the case (`WIRE_MEMBER`)!
     - WITHOUT `trusted_origin_issuer_pins` in `case["inputs"]`: `schemas/runner-contract.schema.json`
       ACCEPTS the case — YET `execute_security_case` returns `("REFUSE", "ORIGIN_UNVERIFIED")`!
     Thus NO valid positive origin-certified conformance vector can pass both schema and runner!
  3. Negative control: `SecurityCase` `runner="statement"` (which DOES declare `trusted_origin_issuer_pins`)
     validates cleanly against `schemas/runner-contract.schema.json#/$defs/SecurityCase` WITH
     `trusted_origin_issuer_pins` present.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

import build_security_suite as bss
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema MUST be available"

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
ROOT = Path(__file__).resolve().parents[3]


def _validate_runner_schema(sref: str, inst: Any) -> str | None:
    """Validate against the exact combined schemas/ + conformance/schemas/ Draft 2020-12 registry used by speclint.py."""
    resources = []
    id_by_name: dict[str, str] = {}
    for folder in (ROOT / "schemas", ROOT / "conformance" / "schemas"):
        for p in sorted(folder.glob("*.schema.json")):
            doc = json.loads(p.read_text(encoding="utf-8"))
            uri = doc["$id"]
            id_by_name[p.name] = uri
            resources.append((uri, Resource.from_contents(doc, default_specification=DRAFT202012)))
    reg = Registry().with_resources(resources)
    sp, ptr = sref.split("#", 1)
    v = Draft202012Validator({"$ref": f"{id_by_name[Path(sp).name]}#{ptr}"}, registry=reg)
    err = next(v.iter_errors(inst), None)
    return None if err is None else "WIRE_MEMBER"


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h67:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h67:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "owner_pol": {"kind": "key", "pk": pk33},
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
    }


def _make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    return {
        "network": "main",
        "genesis": GENESIS_MAIN,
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


def _w_input(ch: dict[str, Any], prev_txid: str | None = None, prev_vout: int = 0, key_info: dict[str, Any] | None = None) -> dict[str, Any]:
    ptx = prev_txid or ch["_fund_txid"]
    ki = key_info or ch["_fund_k"]
    return sv.make_segwit_input(ptx, prev_vout, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])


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


def _add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int = 748000, upd_h: int = 749000) -> None:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h)
    for u in rec["updates"]:
        u["block_hash"] = _bh(u["confirmed_height"])
        u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
    ch["names"][name] = rec


def main() -> int:
    # Part 1: Structural audit across all 7 runner branches + GatekeeperPolicy
    rc_sch = json.loads((ROOT / "schemas" / "runner-contract.schema.json").read_text(encoding="utf-8"))
    art_sch = json.loads((ROOT / "schemas" / "profile-artifact.schema.json").read_text(encoding="utf-8"))

    missing_targets = [
        ("SecurityCase", "release"),
        ("SecurityCase", "log_checkpoint"),
        ("SecurityCase", "artifact_ticket"),
        ("SecurityCase", "issuer_role"),
        ("SecurityCase", "cert_entry_proof"),
        ("MatrixCase", "log_checkpoint"),
        ("MatrixCase", "artifact_ticket"),
    ]
    for case_kind, rname in missing_targets:
        branches = rc_sch["$defs"][case_kind]["allOf"]
        br = next(b for b in branches if b["if"]["properties"]["runner"]["const"] == rname)
        inp_sch = br["then"]["properties"]["inputs"]
        props = inp_sch["properties"]
        assert inp_sch.get("additionalProperties") is False, (case_kind, rname)
        assert "origin_bundle" in props, f"{case_kind}.{rname} should accept origin_bundle"
        assert "trusted_origin_issuer_pins" not in props, f"{case_kind}.{rname} unexpectedly has trusted_origin_issuer_pins"

    gp_sch = art_sch["$defs"]["GatekeeperPolicy"]
    assert gp_sch.get("additionalProperties") is False and "trusted_origin_issuer_pins" not in gp_sch["properties"]

    # Part 2: End-to-end execution of an origin-certified release through runner="release"
    ch = _make_chain()
    now = ch["now"]
    k_reg_o, k_reg_c = _kp("reg-o"), _kp("reg-cred")
    k_pub_o, k_pub_r = _kp("pub-o"), _kp("pub-rel")
    k_bs, k_ss = _kp("pub-bseal"), _kp("pub-sseal")

    reg_pin_reg = {"txid": _h32("reg-fu"), "vout": 0}
    pub_reg = {"txid": _h32("pub-fu"), "vout": 0}
    reg_role_pin = {"name": "id/registry", "owner_policy": k_reg_o["owner_pol"], "registration": reg_pin_reg, "role_policy": {"m": 1, "pks": [k_reg_c["xonly"]]}}
    pub_pin = {"name": "id/pub", "owner_policy": k_pub_o["owner_pol"], "registration": pub_reg}
    trusted_pin = {"name": "id/registry", "registration": reg_pin_reg}

    _add_name(ch, "id/registry", reg_pin_reg, k_reg_o["owner_pol"], {"link": {"cred": k_reg_c["xonly"]}}, first_h=747500, upd_h=747600)

    bseal_tx, sseal_tx = _h32("pub-bseal-tx"), _h32("pub-sseal-tx")
    _add_tx(ch, bseal_tx, 747900, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch, sseal_tx, 747900, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})

    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/pub", "intended_owner_policy": k_pub_o["owner_pol"]},
        "genesis": GENESIS_MAIN,
        "issuer": reg_role_pin,
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "person",
        "request_sha256": _h32("pub-orig-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": k_pub_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [k_reg_c["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = _h32("orig-anchor")
    _add_tx(ch, orig_atx, 748000, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    nb_obj = {
        "binding_mode": "initial",
        "genesis": GENESIS_MAIN,
        "name": "id/pub",
        "network": "main",
        "origin_id": oid,
        "owner_policy": k_pub_o["owner_pol"],
        "registration": pub_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    nb_atx = _h32("nb-anchor")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = nb_atx
    _add_tx(
        ch, nb_atx, 748100, {},
        inputs=[_w_input(ch, bseal_tx, 0, k_bs)],
        opreturn_hex=sl.encode_opreturn(0x0C, sl.object_id(nb_obj), reg_txid_hex=pub_reg["txid"], reg_vout=pub_reg["vout"]).hex(),
    )

    _add_name(ch, "id/pub", pub_reg, k_pub_o["owner_pol"], {"link": {"origin": oid, "release": k_pub_r["xonly"]}}, first_h=748050, upd_h=748200)

    # Eternal 0x09 seallink-release/1 signed by id/pub's link.release
    art_id = {"digest": _h32("artifact-bin"), "scheme": "sha256"}
    rel_p = {
        "artifact_identity": art_id,
        "genesis": GENESIS_MAIN,
        "issuer": {**pub_pin, "role_policy": {"m": 1, "pks": [k_pub_r["xonly"]]}},
        "lifecycle": "eternal",
        "network": "main",
        "product_id": "acme/widget",
        "release_seq": 1,
        "released_at": ch["block_times"]["749000"],
        "target_sha256": sl.artifact_target_id(art_id),
        "type": "seallink-release/1",
        "version_str": "1.0.0",
    }
    rel_env = sl.sign_envelope(rel_p, [k_pub_r["sk"]])
    rel_atx = _h32("rel-anchor")
    _add_tx(ch, rel_atx, 749000, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(rel_env)).hex())

    origin_bundle = {
        "name_binding": nb_obj,
        "name_binding_txid": nb_atx,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
    }
    ch_clean = {k: v for k, v in ch.items() if not k.startswith("_")}

    base_case = {
        "id": "poc-h67-origin-release",
        "module": "core",
        "runner": "release",
        "rules": ["SL-ORIG-002"],
        "expected_verdict": "ADMIT",
        "expected_refusal": None,
        "note": "Origin-certified release requires trusted_origin_issuer_pins.",
        "inputs": {
            "anchor_txid": rel_atx,
            "chain": ch_clean,
            "origin_bundle": origin_bundle,
            "release": rel_env,
        },
    }
    case_with_pins = copy.deepcopy(base_case)
    case_with_pins["inputs"]["trusted_origin_issuer_pins"] = [trusted_pin]

    # POSITIVE EXPLOIT ASSERTION:
    # (1) WITH trusted_origin_issuer_pins -> runner ADMITs, but closed SecurityCase schema REJECTS!
    verdict_with, rc_with = bss.execute_security_case(case_with_pins, require_jsonschema=True)
    sch_err_with = _validate_runner_schema("schemas/runner-contract.schema.json#/$defs/SecurityCase", case_with_pins)
    assert (verdict_with, rc_with) == ("ADMIT", None), (verdict_with, rc_with)
    assert sch_err_with == "WIRE_MEMBER", f"Expected runner-contract.schema.json to reject trusted_origin_issuer_pins, got {sch_err_with}"

    # (2) WITHOUT trusted_origin_issuer_pins -> closed SecurityCase schema ACCEPTS, but runner REFUSEs ORIGIN_UNVERIFIED!
    sch_err_without = _validate_runner_schema("schemas/runner-contract.schema.json#/$defs/SecurityCase", base_case)
    verdict_without, rc_without = bss.execute_security_case(base_case, require_jsonschema=True)
    assert sch_err_without is None, f"Expected base_case without pins to pass schema, got {sch_err_without}"
    assert (verdict_without, rc_without) == ("REFUSE", "ORIGIN_UNVERIFIED"), (verdict_without, rc_without)

    print(
        "[PASS] POSITIVE EXPLOIT (H-67): Confirmed all 7 origin-aware runner schemas + GatekeeperPolicy omit "
        "trusted_origin_issuer_pins under additionalProperties=false; origin-certified release case ADMITs runtime "
        "only WITH pins (rejected by schema -> WIRE_MEMBER) and passes schema only WITHOUT pins (refused -> ORIGIN_UNVERIFIED)!"
    )

    # NEGATIVE CONTROL: SecurityCase runner="statement" DOES declare trusted_origin_issuer_pins and validates cleanly!
    st_p = {
        "genesis": GENESIS_MAIN,
        "issuer": pub_pin,
        "network": "main",
        "not_after": now + 3600,
        "not_before": now - 60,
        "seq": 1,
        "statement_kind": "identity-link",
        "subject": {"peer": {"name": "id/registry", "owner_policy": k_reg_o["owner_pol"], "registration": reg_pin_reg}, "relation": "member"},
        "type": "seallink-statement/1",
    }
    st_case = {
        "id": "poc-h67-nc-statement",
        "module": "core",
        "runner": "statement",
        "rules": ["SL-ORIG-002"],
        "expected_verdict": "ADMIT",
        "expected_refusal": None,
        "note": "Control: statement runner schema accepts trusted_origin_issuer_pins.",
        "inputs": {
            "chain": ch_clean,
            "origin_bundle": origin_bundle,
            "statement": sl.sign_envelope(st_p, [k_pub_r["sk"]]),
            "trusted_origin_issuer_pins": [trusted_pin],
        },
    }
    nc_err = _validate_runner_schema("schemas/runner-contract.schema.json#/$defs/SecurityCase", st_case)
    assert nc_err is None, f"Negative control failed: SecurityCase(statement) with pins got {nc_err}"
    print("[PASS] NEGATIVE CONTROL (H-67): SecurityCase(runner='statement') WITH trusted_origin_issuer_pins passes runner-contract.schema.json.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
