#!/usr/bin/env python3
"""Round-2 Counterexample — H-S3-09 (Badge II — Rulebook-Only / Clean-Room Divergence, tier-2)

- Code defense (verified live in test_regression_control):
  tools/seallink_verifier.py:9617-9618 (`if not collect_historical_guardians: return auto_res, None`)
  returns immediately once sticky State-4 autonomy is established, COMPLETELY SKIPPING `roster_seal`
  and childhood slot UTXO walks! Thus a post-emancipation burn/sweep of obsolete `roster_seal` by
  former custodians (or omitting childhood `roster_records`/`guardian_records`) does NOT brick the
  emancipated adult!
- Rulebook gap (verified in test_demonstration_gap):
  SPEC-04 §5.1 L186 ("walks origin/1, status_seal, roster_seal, binding_seal, and active slot seals")
  and §3.5(4) L161 ("While roster_seal is spent and seallink-guardian-roster/1 is not presented ...
  verifiers fail closed with ORIGIN_STATUS_INCOMPLETE") NEVER state that State-4 autonomy skips
  `roster_seal` and childhood slot walks!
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
    sk = sl.deterministic_privkey(f"h-s3-09:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"h-s3-09:{label}".encode("utf-8")).hex()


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
    """Prove tools/seallink_verifier.py:9617-9618 skips roster_seal/slot walks once State-4 autonomy
    is reached (so sweeping obsolete roster_seal post-emancipation still ADMITs State 4, while sweeping
    roster_seal while still in State 1 refuses ORIGIN_STATUS_INCOMPLETE)."""
    def _run(*, emancipated: bool) -> tuple[dict[str, Any] | None, str | None]:
        ch = _make_chain(tip_h=750500, now=1770000000)
        ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
        kd, ka, kc = _kp("disp"), _kp("arb"), _kp("chal")
        k_bs, k_ss, k_ss2 = _kp("bseal"), _kp("sseal"), _kp("sseal2")
        kb1, k_adult, kg1_o = _kp("b1"), _kp("adult"), _kp("g1-o")

        iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
        iss_pin = {"name": "id/reg", "registration": iss_reg}
        iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
        _add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748050)
        vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
        vac_spk, vac_ws = sl.compile_script_policy(vac_pol)
        assert vac_ws is not None
        bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = _h32("bseal"), _h32("sseal"), _h32("ros"), _h32("vac"), _h32("rseal")
        _add_tx(ch, bseal_tx, 748100, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
        _add_tx(ch, sseal_tx, 748100, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
        _add_tx(ch, ros_tx, 748100, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
        _add_tx(ch, vac_tx, 748100, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
        _add_tx(ch, rseal_tx, 748100, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
        g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": {"txid": _h32("g1-fu"), "vout": 0}}
        q_one = {"den": 1, "min": 1, "num": 1}
        orig_p = {
            "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
            "claims": {"intended_name": "id/agent1", "intended_owner_policy": kb1["owner_pol"]},
            "genesis": GENESIS,
            "guardian_policy": {
                "appointment_delay_blocks": 144,
                "arbiter_pk": ka["pk33"],
                "challenger_pk": kc["pk33"],
                "disposer_pk": kd["pk33"],
                "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
                "revision": 1,
                "revision_size": 1,
                "roster_seal": {"script_policy": vac_pol, "txid": ros_tx, "vout": 0},
                "slots": [{"initial_guardian_commitment": sl.clause_commit(_h32("g1-salt"), g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
            },
            "issuer": iss_role_pin,
            "name_recovery": {"arbiter_pk": ka["pk33"], "delay_blocks": 144, "disposer_pk": kd["pk33"], "mode": "dual_party_delayed", "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0}},
            "network": "main",
            "origin_class": "agent",
            "request_sha256": _h32("orig-req"),
            "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
            "subject_initial_key": kb1["xonly"],
            "type": "seallink-origin/1",
        }
        orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
        oid = sl.object_id(orig_p)
        orig_atx = _h32("orig-atx")
        _add_tx(ch, orig_atx, 748200, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())
        b1_reg = {"txid": _h32("b1-fu"), "vout": 0}
        b1_obj = {"binding_mode": "initial", "genesis": GENESIS, "name": "id/agent1", "network": "main", "origin_id": oid, "owner_policy": kb1["owner_pol"], "registration": b1_reg, "seq": 1, "type": "seallink-name-binding/1"}
        bind_tx = _h32("bind-tx")
        ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
        _add_tx(ch, bind_tx, 748400, {}, inputs=[_w_input(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(b1_obj), reg_txid_hex=b1_reg["txid"], reg_vout=0).hex())

        # Former custodians sweep obsolete roster_seal to a plain wallet address (no 0x0f record!) at h = 749500
        sweep_tx = _h32("ros-sweep")
        ch["txs"][ros_tx]["outputs"]["0"]["spent_by_txid"] = sweep_tx
        _add_tx(ch, sweep_tx, 749500, {"0": {"script_pubkey_hex": kd["p2wpkh_spk"], "value_sat": 900}}, inputs=[{"prev_txid": ros_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}])

        ob: dict[str, Any] = {"origin": orig_env, "origin_anchor_txid": orig_atx, "name_binding": b1_obj, "name_binding_txid": bind_tx}
        if emancipated:
            cap_p = {"basis_sha256": _h32("cap-basis"), "genesis": GENESIS, "issued_at": ch["block_times"]["749000"], "issuer": iss_role_pin, "network": "main", "next_status_policy": k_ss2["owner_pol"], "next_status_vout": 1, "origin_id": oid, "status_prev_outpoint": {"txid": sseal_tx, "vout": 0}, "subject_new_owner_policy": k_adult["owner_pol"], "type": "seallink-capacity/1"}
            cap_env = sl.sign_envelope(cap_p, [ki_cred["sk"]])
            cap_tx = _h32("cap-tx")
            ch["txs"][sseal_tx]["outputs"]["0"]["spent_by_txid"] = cap_tx
            _add_tx(ch, cap_tx, 749000, {"1": {"script_pubkey_hex": k_ss2["p2wpkh_spk"], "value_sat": 1000}}, inputs=[_w_input(ch, sseal_tx, 0, key_info=k_ss)], opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(cap_env)).hex())
            _add_name(ch, "id/agent1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748300, upd_h=748450, extra_updates=[
                {"txid": _h32("ux"), "confirmed_height": 749010, "owner_policy": k_adult["owner_pol"], "value": {}},
                {"txid": _h32("us"), "confirmed_height": 749020, "owner_policy": k_adult["owner_pol"], "value": {}},
            ])
            ob["capacity_record"] = cap_env
        else:
            _add_name(ch, "id/agent1", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748300, upd_h=748450)

        v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES)
        return v.verify_origin_and_status(ob, _clean_ch(ch))

    st_em, err_em = _run(emancipated=True)
    assert err_em is None and st_em is not None and st_em["capacity"] == "autonomous", (st_em, err_em)
    st_wd, err_wd = _run(emancipated=False)
    assert (st_wd, err_wd) == (None, "ORIGIN_STATUS_INCOMPLETE"), (st_wd, err_wd)


def test_demonstration_gap() -> None:
    """Rulebook-only gap (H-S3-09 Badge II): SPEC-04 §3.5(4) L161 and §5.1 L186/L193 NEVER state
    that verifiers MUST skip walking `roster_seal` and childhood guardian slot UTXOs once sticky
    State-4 emancipation is reached (unlike tools/seallink_verifier.py:9617-9618)."""
    lines = (REPO_ROOT / "spec" / "SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8").splitlines()
    s35_4 = "\n".join(lines[159:163])
    s5_1 = "\n".join(lines[184:198])
    scoped = (s35_4 + "\n" + s5_1).lower()
    spec_defines_state4_roster_skip = (
        ("skip" in scoped or "not walk" in scoped or "do not walk" in scoped or "must not walk" in scoped)
        and "roster_seal" in s5_1.lower()
        and ("state 4" in s35_4.lower() or "emancipat" in s35_4.lower() or "skip" in s5_1.lower().split("state-4")[0] if "state-4" in s5_1.lower() else False)
    )
    # Specifically check whether §5.1 State 4 row (L193) mentions skipping roster_seal or slot walks:
    s4_row = next(line for line in lines if line.startswith("| **4. Autonomous**"))
    s4_mentions_roster_skip = "roster_seal" in s4_row.lower() or "vacant_utxo" in s4_row.lower()
    assert s4_mentions_roster_skip or spec_defines_state4_roster_skip, (
        "H-S3-09 Badge II confirmed: SPEC-04 §5.1 State 4 row (L193) and §3.5(4) (L161) never state "
        "that State-4 autonomy MUST skip walking obsolete `roster_seal` and childhood slot UTXOs "
        "(whereas §3.5(4) L161 unconditionally mandates ORIGIN_STATUS_INCOMPLETE on spent `roster_seal` "
        "without 0x0f, diverging from tools/seallink_verifier.py:9617-9618)."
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
