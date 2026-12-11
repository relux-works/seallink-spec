#!/usr/bin/env python3
"""Round-2 Counterexample — H-S3-06 (Badge II — Rulebook-Only / Clean-Room Divergence, tier-2)

- Code defense (verified live in test_regression_control):
  (1) tools/seallink_verifier.py:10318, 10356 (`copy.deepcopy(prev_s)`) PRESERVES `zero_authority`
      state across `0x0f retain_active` into Revision R+1 (blocking zero_authority -> active laundering!).
  (2) tools/seallink_verifier.py:9754, 10107 (`has_cutoff`) ignores live-tip mempool halt spends
      during Revision R's carry-over trace at `max_h = eff_h(R+1) < tip_height`, carrying the slot
      cleanly into Revision R+1 and marking it `halted` (NOT `contested_burned`) at tip!
- Rulebook gap (verified in test_demonstration_gap):
  SPEC-04 §3.5(2) L157 never states that `retain_active` MUST preserve `zero_authority` state (rather
  than initializing to `active`) nor that predecessor carry-over snapshots at `eff_h(R+1)` MUST defer
  unconfirmed live-tip mempool spends to Revision R+1.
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
    sk = sl.deterministic_privkey(f"h-s3-06:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"h-s3-06:{label}".encode("utf-8")).hex()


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


def test_regression_control() -> None:
    """Prove tools/seallink_verifier.py:10356 & 9754/10107 ALREADY defend BOTH H-S3-06 scenarios:
    (1) retain_active on a zero_authority slot preserves state == 'zero_authority' in Rev 2;
    (2) retain_active on an active slot with a live-tip mempool halt at tip > eff_h(2) yields 'halted' (not 'contested_burned')."""
    def _run(*, omit_assent_anchor: bool, add_mempool_halt: bool) -> dict[str, Any]:
        ch = _make_chain(tip_h=750500, now=1770000000)
        ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
        kd, ka, kc = _kp("disp"), _kp("arb"), _kp("chal")
        k_bs, k_ss = _kp("bseal"), _kp("sseal")
        kw, kg1_o, kg1_gr, kg1_s = _kp("ward"), _kp("g1-o"), _kp("g1-gr"), _kp("g1-s")

        iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
        iss_pin = {"name": "id/reg", "registration": iss_reg}
        iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
        _add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748050)
        g1_reg = {"txid": _h32("g1-fu"), "vout": 0}
        g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
        _add_name(ch, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}}, first_h=748000, upd_h=748050)

        vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
        vac_spk, vac_ws = sl.compile_script_policy(vac_pol)
        assert vac_ws is not None
        bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = _h32("bseal"), _h32("sseal"), _h32("ros"), _h32("vac"), _h32("rseal")
        _add_tx(ch, bseal_tx, 748100, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
        _add_tx(ch, sseal_tx, 748100, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
        _add_tx(ch, ros_tx, 748100, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
        _add_tx(ch, vac_tx, 748100, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
        _add_tx(ch, rseal_tx, 748100, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})

        disc_salt = _h32("disc-salt")
        q_one = {"den": 1, "min": 1, "num": 1}
        orig_p = {
            "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
            "claims": {"intended_name": "id/ward1", "intended_owner_policy": kw["owner_pol"]},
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
                "slots": [{"initial_guardian_commitment": sl.clause_commit(disc_salt, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
            },
            "issuer": iss_role_pin,
            "name_recovery": {"arbiter_pk": ka["pk33"], "delay_blocks": 144, "disposer_pk": kd["pk33"], "mode": "dual_party_delayed", "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0}},
            "network": "main",
            "origin_class": "agent",
            "request_sha256": _h32("orig-req"),
            "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
            "subject_initial_key": kw["xonly"],
            "type": "seallink-origin/1",
        }
        orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
        oid = sl.object_id(orig_p)
        orig_atx = _h32("orig-atx")
        _add_tx(ch, orig_atx, 748200, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())
        w_reg = {"txid": _h32("w-fu"), "vout": 0}
        w_bnd = {"binding_mode": "initial", "genesis": GENESIS, "name": "id/ward1", "network": "main", "origin_id": oid, "owner_policy": kw["owner_pol"], "registration": w_reg, "seq": 1, "type": "seallink-name-binding/1"}
        bind_tx = _h32("bind-tx")
        ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
        _add_tx(ch, bind_tx, 748400, {}, inputs=[_w_input(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
        _add_name(ch, "id/ward1", w_reg, kw["owner_pol"], {"link": {"origin": oid}}, first_h=748300, upd_h=748450)

        act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
        act_spk, act_ws = sl.compile_script_policy(act_pol)
        assert act_ws is not None
        g1_rec_p = {"activation_mode": "initial", "active_policy": act_pol, "active_vout": 1, "genesis": GENESIS, "guardian": g1_pin, "issuer": iss_role_pin, "network": "main", "origin_id": oid, "prev_outpoint": {"txid": vac_tx, "vout": 0}, "revision": 1, "slot": 1, "term": {"mode": "indefinite"}, "type": "seallink-guardian/1"}
        g1_rec_env = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
        g1_id = sl.object_id(g1_rec_p)
        g1_assent_p = {"expires_at": ch["block_times"]["748500"] + 3600, "genesis": GENESIS, "issued_at": ch["block_times"]["748500"] - 60, "network": "main", "nonce": _h32("ga-n"), "party_id": "g1", "party_name": "id/g1", "party_role": "guardian", "target_id": g1_id, "target_type": "seallink-guardian/1", "type": "seallink-assent/1"}
        g1_assent_env = sl.sign_envelope(g1_assent_p, [kg1_gr["sk"]])
        act_tx = _h32("g1-act-tx")
        ch["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = act_tx
        _add_tx(ch, act_tx, 748500, {"1": {"script_pubkey_hex": act_spk.hex(), "value_sat": 1000}}, inputs=[{"prev_txid": vac_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}], opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex())

        ga_anchors: dict[str, Any] = {}
        if not omit_assent_anchor:
            ga_anc_tx = _h32("ga-anc")
            _add_tx(ch, ga_anc_tx, 748500, {}, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(g1_assent_env)).hex())
            ga_anchors[g1_id] = {"txid": ga_anc_tx}

        # 0x0f Rev 2 at h = 748600, effective_delay_blocks = 144 -> eff_h(2) = 748744 < tip = 750500, retain_active Slot 1
        ros2_p = {
            "arbiter_pk": ka["pk33"],
            "challenger_pk": kc["pk33"],
            "disposer_pk": kd["pk33"],
            "effective_delay_blocks": 144,
            "genesis": GENESIS,
            "issuer": iss_role_pin,
            "network": "main",
            "next_roster_policy": vac_pol,
            "next_roster_vout": 1,
            "origin_id": oid,
            "prev_revision": 1,
            "prev_roster_outpoint": {"txid": ros_tx, "vout": 0},
            "quorums": orig_p["guardian_policy"]["quorums"],
            "revision": 2,
            "revision_size": 1,
            "slots": [{"action": "retain_active", "active_outpoint": {"txid": act_tx, "vout": 1}, "guardian_id": g1_id, "slot": 1}],
            "type": "seallink-guardian-roster/1",
        }
        ros2_env = sl.sign_envelope(ros2_p, [ki_cred["sk"]])
        assert_schema_valid("schemas/guardian.schema.json#/$defs/GuardianRoster", ros2_env)
        ros2_tx = _h32("ros2-tx")
        ch["txs"][ros_tx]["outputs"]["0"]["spent_by_txid"] = ros2_tx
        _add_tx(ch, ros2_tx, 748600, {"1": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}}, inputs=[{"prev_txid": ros_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}], opreturn_hex=sl.encode_opreturn(0x0f, sl.content_addr(ros2_env)).hex())

        if add_mempool_halt:
            halt_tx = _h32("halt-mempool")
            ch["txs"][act_tx]["outputs"]["1"]["spent_by_txid"] = halt_tx
            ch["txs"][halt_tx] = {
                "in_mempool": True,
                "inputs": [{"prev_txid": act_tx, "prev_vout": 1, "script_sig_hex": "", "witness": ["", SIG_HEX, act_ws.hex()]}],
                "outputs": {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}},
            }

        ob = {
            "origin": orig_env,
            "origin_anchor_txid": orig_atx,
            "name_binding": w_bnd,
            "name_binding_txid": bind_tx,
            "roster_records": [ros2_env],
            "guardian_records": [g1_rec_env],
            "guardian_assents": [g1_assent_env],
            "guardian_assent_anchors": ga_anchors,
            "initial_guardian_disclosures": {"1": {"salt_hex": disc_salt}},
        }
        v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES)
        st, err = v.verify_origin_and_status(ob, _clean_ch(ch))
        assert err is None and st is not None, (st, err)
        return st

    st_za = _run(omit_assent_anchor=True, add_mempool_halt=False)
    assert st_za["roster"]["revision"] == 2 and st_za["slots"][1]["state"] == "zero_authority", st_za["slots"]
    st_mh = _run(omit_assent_anchor=False, add_mempool_halt=True)
    assert st_mh["roster"]["revision"] == 2 and st_mh["slots"][1]["state"] == "halted", st_mh["slots"]


def test_demonstration_gap() -> None:
    """Rulebook-only gap (H-S3-06 Badge II): SPEC-04 §3.5(2) L157 never states that `retain_active`
    MUST preserve `zero_authority` state (rather than resetting to `active`) nor that predecessor
    carry-over snapshots at `eff_h(R+1)` MUST ignore live-tip mempool spends until Revision R+1."""
    spec_text = (REPO_ROOT / "spec" / "SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
    retain_line = next(line for line in spec_text.splitlines() if "**`retain_active`:**" in line)
    preserves_za = ("preserve" in retain_line.lower() or "inherit" in retain_line.lower()) and "zero_authority" in retain_line
    mentions_mempool_defer = "mempool" in retain_line.lower() and ("defer" in retain_line.lower() or "ignore" in retain_line.lower())
    assert preserves_za and mentions_mempool_defer, (
        "H-S3-06 Badge II confirmed: SPEC-04 §3.5(2) L157 fails to normatively mandate preserving "
        "`zero_authority` state across `retain_active` (risking assent-bypass laundering in clean-room "
        "implementations!) and fails to state live-tip mempool deferral past `eff_h(R+1)` "
        "(both defended in tools/seallink_verifier.py:10356, 9754, 10107)."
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
