#!/usr/bin/env python3
"""Round-2 Counterexample — H-S3-15 (Badge I, tier-2)

Two-pass authenticated write-through gap on ended ward origins (SL-ORIG-006):
- Positive side defended (negative control): submitting a FORGED ward statement (random attacker
  guardian key) referencing a confirmed seallink-end/1 writes ZERO closures (journal.pos == 0),
  because verify_statement/verify_assent/verify_termination/admit_and_reserve call
  verify_origin_and_status(..., journal=None) first.
- Live Badge I gap (second horn of H-S3-15): submitting a 100% AUTHENTIC ward statement (signed by
  valid Slot 1 guardian quorum!) referencing a confirmed seallink-end/1 ALSO exits early on Pass-1
  `journal=None` (tools/seallink_verifier.py:18536, 10894, 18052, 20794) with journal.pos == 0 —
  NEVER persisting a durable `origin` SUBJECT_ENDED closure (violating registry/refusal-codes.json
  SUBJECT_ENDED `creates_closure: true` and asymmetric with autonomous grants at line 20866)!
  If a reorg subsequently drops seallink-end/1, the ended ward resurrects!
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
    sk = sl.deterministic_privkey(f"h-s3-15:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"h-s3-15:{label}".encode("utf-8")).hex()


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


def _sign_ward_statement(stmt_p: dict[str, Any], slot: int, g_name: str, g_sk: bytes) -> dict[str, Any]:
    digest = sl.guardian_approval_digest(stmt_p, slot, g_name)
    pk_x = sl.xonly_pubkey(g_sk)
    sig = sl.schnorr_sign(digest, g_sk)
    env = {
        "guardian_approvals": [
            {
                "guardian_name": g_name,
                "revision": 1,
                "signatures": {"policy": {"m": 1, "pks": [pk_x]}, "sigs": [{"pk": pk_x, "sig": sig}]},
                "slot": slot,
            }
        ],
        "payload": stmt_p,
    }
    assert_schema_valid("schemas/manifest.schema.json#/$defs/Statement", env)
    return env


def _build_scenario(*, authentic_guardian_sig: bool, include_end_record: bool) -> tuple[Tier1Verifier, dict[str, Any], dict[str, Any], ChainView, FencedJournal]:
    ch = _make_chain(tip_h=750500, now=1770000000)
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kd, ka, kc = _kp("disp"), _kp("arb"), _kp("chal")
    k_bs, k_ss = _kp("bseal"), _kp("sseal")
    kw, kg1_o, kg1_gr, kg1_s, k_evil, k_peer = (
        _kp("ward"), _kp("g1-o"), _kp("g1-gr"), _kp("g1-s"), _kp("evil"), _kp("peer")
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

    g1_reg = {"txid": _h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    _add_name(ch, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}}, first_h=748000, upd_h=748050)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = (
        _h32("bseal"), _h32("sseal"), _h32("ros"), _h32("vac"), _h32("rseal")
    )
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
        "name_recovery": {
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 144,
            "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0},
        },
        "network": "main",
        "origin_class": "agent",
        "request_sha256": _h32("orig-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kw["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    assert_schema_valid("schemas/origin.schema.json", orig_env)
    oid = sl.object_id(orig_p)
    orig_atx = _h32("orig-atx")
    _add_tx(ch, orig_atx, 748200, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    w_reg = {"txid": _h32("w-fu"), "vout": 0}
    w_bnd = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/ward1",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kw["owner_pol"],
        "registration": w_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    bind_tx = _h32("bind-tx")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    _add_tx(
        ch, bind_tx, 748400, {},
        inputs=[_w_input(ch, bseal_tx, 0, key_info=k_bs)],
        opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex(),
    )
    _add_name(ch, "id/ward1", w_reg, kw["owner_pol"], {"link": {"origin": oid}}, first_h=748300, upd_h=748450)

    # Activate Slot 1 guardian id/g1 via 0x12 + 0x01 incoming guardian assent anchor
    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act_spk = sl.compile_script_policy(act_pol)[0].hex()
    g1_rec_p = {
        "activation_mode": "initial",
        "active_policy": act_pol,
        "active_vout": 1,
        "genesis": GENESIS,
        "guardian": g1_pin,
        "issuer": iss_role_pin,
        "network": "main",
        "origin_id": oid,
        "prev_outpoint": {"txid": vac_tx, "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g1_rec_env = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
    assert_schema_valid("schemas/guardian.schema.json#/$defs/GuardianRecord", g1_rec_env)
    g1_assent_p = {
        "expires_at": ch["block_times"]["748500"] + 3600,
        "genesis": GENESIS,
        "issued_at": ch["block_times"]["748500"] - 60,
        "network": "main",
        "nonce": _h32("g1-assent-n"),
        "party_id": "g1",
        "party_name": "id/g1",
        "party_role": "guardian",
        "target_id": sl.object_id(g1_rec_p),
        "target_type": "seallink-guardian/1",
        "type": "seallink-assent/1",
    }
    g1_assent_env = sl.sign_envelope(g1_assent_p, [kg1_gr["sk"]])
    assert_schema_valid("schemas/contract.schema.json#/$defs/Assent", g1_assent_env)
    act_tx = _h32("g1-act-tx")
    ch["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = act_tx
    _add_tx(
        ch, act_tx, 748500,
        {"1": {"script_pubkey_hex": act_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": vac_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex(),
    )
    ga_anc_tx = _h32("ga-anc-tx")
    _add_tx(ch, ga_anc_tx, 748500, {}, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(g1_assent_env)).hex())

    ob: dict[str, Any] = {
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "name_binding": w_bnd,
        "name_binding_txid": bind_tx,
        "guardian_records": [g1_rec_env],
        "guardian_assents": [g1_assent_env],
        "guardian_assent_anchors": {sl.object_id(g1_rec_p): {"txid": ga_anc_tx}},
        "initial_guardian_disclosures": {"1": {"salt_hex": disc_salt}},
    }

    if include_end_record:
        end_p = {
            "basis_sha256": _h32("end-basis"),
            "genesis": GENESIS,
            "issued_at": ch["block_times"]["749000"],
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
            ch, end_tx, 749000, {},
            inputs=[_w_input(ch, sseal_tx, 0, key_info=k_ss)],
            opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex(),
        )
        ob["end_record"] = end_env

    now = ch["now"]
    stmt_p = {
        "genesis": GENESIS,
        "guardian_context": {"event_class": "contract_assent", "origin_id": oid, "revision": 1, "ward_name": "id/ward1"},
        "issuer": {"name": "id/ward1", "owner_policy": kw["owner_pol"], "registration": w_reg},
        "network": "main",
        "not_after": now + 3600,
        "not_before": now - 60,
        "seq": 1,
        "statement_kind": "identity-link",
        "subject": {"peer": {"name": "id/peer", "owner_policy": k_peer["owner_pol"], "registration": {"txid": _h32("peer-fu"), "vout": 0}}, "relation": "contact"},
        "type": "seallink-statement/1",
    }
    signer_sk = kg1_gr["sk"] if authentic_guardian_sig else k_evil["sk"]
    stmt_env = _sign_ward_statement(stmt_p, 1, "id/g1", signer_sk)

    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES)
    j = FencedJournal(_h32(f"j-{authentic_guardian_sig}-{include_end_record}"), chain_scope=("main", GENESIS))
    return v, stmt_env, ob, _clean_ch(ch), j


def test_regression_control() -> None:
    """Negative control:
    (1) Authentic ward statement on LIVE (non-ended) origin ADMITs cleanly;
    (2) FORGED ward statement (attacker key k_evil) on ENDED origin refuses SUBJECT_ENDED with ZERO journal writes."""
    v1, stmt_ok, ob_live, ch_live, j_live = _build_scenario(authentic_guardian_sig=True, include_end_record=False)
    r_live = v1.verify_statement(stmt_ok, ch_live, journal=j_live, origin_bundle=ob_live)
    assert r_live.verdict == "ADMIT", f"Expected live ward statement ADMIT, got {r_live}"

    v2, stmt_forged, ob_end, ch_end, j_forged = _build_scenario(authentic_guardian_sig=False, include_end_record=True)
    r_forged = v2.verify_statement(stmt_forged, ch_end, journal=j_forged, origin_bundle=ob_end)
    assert (r_forged.verdict, r_forged.refusal_code) == ("REFUSE", "SUBJECT_ENDED"), r_forged
    assert j_forged.pos == 0, f"Forged ward request MUST NOT write closures, got j.pos={j_forged.pos}"


def test_demonstration_gap() -> None:
    """Positive control (H-S3-15 Badge I): an AUTHENTIC ward statement (signed by valid Slot 1 guardian
    quorum id/g1!) evaluated against a confirmed seallink-end/1 MUST durably persist the `origin`
    SUBJECT_ENDED closure to FencedJournal (registry/refusal-codes.json creates_closure=true, symmetric
    with autonomous grants at tools/seallink_verifier.py:20866) so a subsequent reorg cannot resurrect
    the ended ward!"""
    v, stmt_auth, ob_end, ch_end, j = _build_scenario(authentic_guardian_sig=True, include_end_record=True)
    r = v.verify_statement(stmt_auth, ch_end, journal=j, origin_bundle=ob_end)
    assert (r.verdict, r.refusal_code) == ("REFUSE", "SUBJECT_ENDED"), r
    oid = stmt_auth["payload"]["guardian_context"]["origin_id"]
    cl = j.lookup_closure({"subject_id": oid, "subject_kind": "origin"}, legacy_key=oid)
    assert cl is not None and cl.get("cause") == "SUBJECT_ENDED" and j.pos >= 1, (
        f"H-S3-15 Badge I confirmed: authentic guardian-signed ward statement against confirmed seallink-end/1 "
        f"exited Pass-1 (tools/seallink_verifier.py:18536 journal=None) with ZERO durable origin SUBJECT_ENDED "
        f"closure written (j.pos={j.pos}, closure={cl!r}), leaving the ended ward vulnerable to reorg resurrection!"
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
