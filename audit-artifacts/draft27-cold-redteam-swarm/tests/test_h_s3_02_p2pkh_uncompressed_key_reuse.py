#!/usr/bin/env python3
"""Round-2 Counterexample — H-S3-02 (Badge I, tier-2)

D26-FORK-1 Rule (1) legacy P2PKH disjointness check omits uncompressed 65-byte SEC1 keys:
Both SPEC-04 §5.1 L193 Rule (1) and tools/seallink_verifier.py:6647-6674 (_pks_disjoint_from_h20s)
check ONLY HASH160(02||x) and HASH160(03||x) against unspent legacy P2PKH (76a914<h20>88ac),
omitting HASH160(04||x||y_even) and HASH160(04||x||y_odd). Thus a malicious guardian can lock
pre-trigger B_1 to legacy P2PKH(HASH160(04||x||y)) and emancipate into State 4 under P2WPKH(02||x)
— reusing the exact same secp256k1 private key d!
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
_P_SECP = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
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


def _uncompressed_pubkey_from_compressed(pk33_hex: str) -> bytes:
    raw = bytes.fromhex(pk33_hex)
    assert len(raw) == 33 and raw[0] in (0x02, 0x03)
    x = int.from_bytes(raw[1:], "big")
    y2 = (pow(x, 3, _P_SECP) + 7) % _P_SECP
    y = pow(y2, (_P_SECP + 1) // 4, _P_SECP)
    if (y & 1) != (raw[0] & 1):
        y = _P_SECP - y
    assert (y * y) % _P_SECP == y2
    return b"\x04" + raw[1:] + y.to_bytes(32, "big")


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s3-02:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"h-s3-02:{label}".encode("utf-8")).hex()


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


def _encode_name_update_script(name: str, val_bytes: bytes, trailing_spk: bytes) -> str:
    nb = name.encode("utf-8")
    def _push(b: bytes) -> bytes:
        n = len(b)
        if n == 0:
            return b"\x00"
        if n <= 75:
            return bytes([n]) + b
        if n <= 255:
            return b"\x4c" + bytes([n]) + b
        return b"\x4d" + n.to_bytes(2, "little") + b
    # OP_NAME_UPDATE (0x53) <name> <value> OP_2DROP OP_DROP <trailing_spk>
    return (b"\x53" + _push(nb) + _push(val_bytes) + b"\x6d\x75" + trailing_spk).hex()


def _build_scenario(*, use_uncompressed_p2pkh: bool) -> tuple[Tier1Verifier, dict[str, Any], ChainView]:
    ch = _make_chain(tip_h=750500, now=1770000000)
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kd, ka, kc = _kp("disp"), _kp("arb"), _kp("chal")
    k_bs, k_ss, k_ss2 = _kp("bseal"), _kp("sseal"), _kp("sseal2")
    kb1, k_reused = _kp("b1-init"), _kp("reused-guardian-key")
    kg1_o = _kp("g1-o")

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
    bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = (
        _h32("bseal"), _h32("sseal"), _h32("ros"), _h32("vac"), _h32("rseal")
    )
    _add_tx(ch, bseal_tx, 748100, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch, sseal_tx, 748100, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch, ros_tx, 748100, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
    _add_tx(ch, vac_tx, 748100, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
    _add_tx(ch, rseal_tx, 748100, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})

    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": {"txid": _h32("g1-fu"), "vout": 0}}
    q_one = {"den": 1, "min": 1, "num": 1}
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/ward-p2pkh", "intended_owner_policy": kb1["owner_pol"]},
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
        "subject_initial_key": kb1["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    assert_schema_valid("schemas/origin.schema.json", orig_env)
    oid = sl.object_id(orig_p)
    orig_atx = _h32("orig-atx")
    _add_tx(ch, orig_atx, 748200, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    # Initial B_1 bound at h_bind = 748400
    b1_reg = {"txid": _h32("b1-fu"), "vout": 0}
    b1_obj = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/ward-p2pkh",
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

    # Pre-trigger update on B_1 at h = 748500 transferring to unspent legacy P2PKH of k_reused:
    # - Positive control: HASH160(04||x||y) (uncompressed 65B pubkey of exact same private key d!)
    # - Negative control: HASH160(02/03||x) (compressed 33B pubkey of same private key d)
    if use_uncompressed_p2pkh:
        h20 = sl.hash160(_uncompressed_pubkey_from_compressed(k_reused["pk33"]))
    else:
        h20 = sl.hash160(bytes.fromhex(k_reused["pk33"]))
    p2pkh_spk = b"\x76\xa9\x14" + h20 + b"\x88\xac"
    b1_rec = _add_name(ch, "id/ward-p2pkh", b1_reg, kb1["owner_pol"], {"link": {"origin": oid}}, first_h=748300, upd_h=748450)
    b1_rec["updates"].append({
        "block_hash": _bh(748500),
        "block_time": ch["block_times"]["748500"],
        "confirmed_height": 748500,
        "op": "NAME_UPDATE",
        "output_script_hex": _encode_name_update_script("id/ward-p2pkh", b"{}", p2pkh_spk),
        "owner_policy": {"kind": "unsupported_script", "spk_hex": p2pkh_spk.hex()},
        "prev_input": {
            "sighash_bytes": [0x01],
            "txid": b1_rec["updates"][-1]["txid"],
            "vout": 0,
            "witness_policy": kb1["owner_pol"],
        },
        "txid": _h32("b1-to-p2pkh"),
        "vout": 0,
    })

    # Post-trigger capacity/1 at h_cap = 749000 + Path-2 0x0c recovery onto B_2 owned by P2WPKH(k_reused["pk33"])!
    cap_p = {
        "basis_sha256": _h32("cap-basis"),
        "genesis": GENESIS,
        "issued_at": ch["block_times"]["749000"],
        "issuer": iss_role_pin,
        "network": "main",
        "next_status_policy": k_ss2["owner_pol"],
        "next_status_vout": 1,
        "origin_id": oid,
        "status_prev_outpoint": {"txid": sseal_tx, "vout": 0},
        "subject_new_owner_policy": k_reused["owner_pol"],
        "type": "seallink-capacity/1",
    }
    cap_env = sl.sign_envelope(cap_p, [ki_cred["sk"]])
    assert_schema_valid("schemas/guardian.schema.json#/$defs/CapacityRecord", cap_env)
    cap_tx = _h32("cap-tx")
    ch["txs"][sseal_tx]["outputs"]["0"]["spent_by_txid"] = cap_tx
    _add_tx(
        ch, cap_tx, 749000,
        {"1": {"script_pubkey_hex": k_ss2["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[_w_input(ch, sseal_tx, 0, key_info=k_ss)],
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(cap_env)).hex(),
    )

    b2_reg = {"txid": _h32("b2-fu"), "vout": 0}
    b2_obj = {
        "binding_mode": "recovery",
        "genesis": GENESIS,
        "name": "id/ward-b2",
        "network": "main",
        "next_recovery_policy": vac_pol,
        "next_recovery_vout": 1,
        "origin_id": oid,
        "owner_policy": k_reused["owner_pol"],
        "registration": b2_reg,
        "seq": 2,
        "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    assert_schema_valid("schemas/guardian.schema.json#/$defs/NameBinding", b2_obj)
    b2_id = sl.object_id(b2_obj)
    _add_name(
        ch, "id/ward-b2", b2_reg, k_reused["owner_pol"], {"link": {"origin": oid}},
        first_h=749010, upd_h=749020,
    )
    rec_tx = _h32("rec-tx")
    ch["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rec_tx
    _add_tx(
        ch, rec_tx, 749050,
        {"1": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}},
        inputs=[{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0c, b2_id, reg_txid_hex=b2_reg["txid"], reg_vout=0).hex(),
    )

    ob = {
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "name_binding_txid": bind_tx,
        "recovery_bindings": [b2_obj],
        "capacity_record": cap_env,
    }
    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES)
    return v, ob, _clean_ch(ch)


def test_regression_control() -> None:
    """Negative control: compressed P2PKH HASH160(02/03||x) IS caught and refused GUARDIAN_TRANSFER_PENDING."""
    v, ob, ch = _build_scenario(use_uncompressed_p2pkh=False)
    st, err = v.verify_origin_and_status(ob, ch)
    assert (st, err) == (None, "GUARDIAN_TRANSFER_PENDING"), f"Expected GUARDIAN_TRANSFER_PENDING on compressed P2PKH match, got {(st, err)!r}"


def test_demonstration_gap() -> None:
    """Positive control (H-S3-02 Badge I): uncompressed 65-byte P2PKH HASH160(04||x||y) for the EXACT
    SAME secp256k1 private key d MUST ALSO be rejected as GUARDIAN_TRANSFER_PENDING, not admitted into State 4."""
    v, ob, ch = _build_scenario(use_uncompressed_p2pkh=True)
    st, err = v.verify_origin_and_status(ob, ch)
    assert (st, err) == (None, "GUARDIAN_TRANSFER_PENDING"), (
        f"H-S3-02 Badge I confirmed: tools/seallink_verifier.py:6661-6674 checked only HASH160(02||x)/HASH160(03||x) "
        f"and missed uncompressed HASH160(04||x||y), admitting State-4 autonomy under reused guardian key! "
        f"got capacity={st.get('capacity') if isinstance(st, dict) else None!r}, err={err!r}"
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
