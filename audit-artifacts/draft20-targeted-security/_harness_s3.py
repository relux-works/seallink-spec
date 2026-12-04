"""Shared read-only test helpers for Surface 3 security PoCs against unmodified e28f381."""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

WORKTREE = Path(__file__).resolve().parents[2]
if str(WORKTREE / "tools") not in sys.path:
    sys.path.insert(0, str(WORKTREE / "tools"))

import seallink_ref as sl  # noqa: E402
from seallink_verifier import (  # noqa: E402
    ChainView,
    FencedJournal,
    Tier1Verifier,
    jsonschema_available,
    make_name_history,
    make_segwit_input,
    validate_against_schema,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
CHAIN_SCOPE = ("main", GENESIS)

assert jsonschema_available(), "jsonschema MUST be installed for strict Draft 2020-12 validation"


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"s3-audit:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
        "role_pol": {"m": 1, "pks": [sl.xonly_pubkey(sk)]},
    }


def h32(label: str) -> str:
    return sl.sha256(f"s3-audit-h:{label}".encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = kp("default-funder")
    fund_txid = h32("default-fund-tx")
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": bh(tip_h),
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
            "start": {"height": tip_h, "hash": bh(tip_h)},
            "end": {"height": tip_h, "hash": bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_txid: {
                "block_hash": bh(tip_h - 2500),
                "block_time": btimes[str(tip_h - 2500)],
                "confirmed_height": tip_h - 2500,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_txid": fund_txid,
        "_fund_k": fund_k,
    }


def w_input(
    ch: dict[str, Any],
    prev_txid: str | None = None,
    prev_vout: int = 0,
    *,
    key_info: dict[str, Any] | None = None,
    sighash: int = 0x01,
) -> dict[str, Any]:
    ptx = prev_txid or ch["_fund_txid"]
    ki = key_info or ch["_fund_k"]
    return make_segwit_input(
        ptx, prev_vout, sighash=sighash, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"]
    )


def add_tx(
    ch: dict[str, Any],
    txid: str,
    h: int,
    outputs: dict[str, Any],
    *,
    inputs: list[dict[str, Any]] | None = None,
    opreturn_hex: str | None = None,
    version: int | None = None,
) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    tx: dict[str, Any] = {
        "block_hash": bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [w_input(ch)],
        "outputs": outs,
    }
    if version is not None:
        tx["version"] = version
    ch["txs"][txid] = tx


def add_name(
    ch: dict[str, Any],
    name: str,
    reg: dict[str, Any],
    owner_pol: dict[str, Any],
    val_obj: dict[str, Any],
    *,
    first_h: int = 748000,
    upd_h: int = 749000,
    extra_updates: list[dict[str, Any]] | None = None,
    first_only: bool = False,
    firstupdate_self_funded: bool | None = True,
) -> dict[str, Any]:
    rec = make_name_history(
        name,
        reg,
        owner_pol,
        val_obj,
        first_height=first_h,
        update_height=upd_h,
        extra_updates=extra_updates,
        first_only=first_only,
        firstupdate_self_funded=firstupdate_self_funded,
    )
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def clean_ch(ch: dict[str, Any]) -> ChainView:
    return ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def make_verifier(**kwargs: Any) -> Tier1Verifier:
    defaults: dict[str, Any] = {
        "pinned_network": "main",
        "pinned_genesis": GENESIS,
        "enforce_schemas": True,
        "require_jsonschema": True,
        "enabled_modules": {
            "core",
            "bearer-sessions",
            "federated-screening",
            "service-migration",
            "webauthn-fido2",
            "artifact-notarization",
        },
    }
    defaults.update(kwargs)
    return Tier1Verifier(**defaults)


def make_ended_origin_bundle(
    ch: dict[str, Any],
    *,
    prefix: str,
    iss_name: str,
    iss_reg: dict[str, Any],
    iss_owner_pol: dict[str, Any],
    iss_cred_k: dict[str, Any],
    subj_name: str,
    subj_reg: dict[str, Any],
    subj_owner_k: dict[str, Any],
    h_origin: int = 748200,
    h_fu: int = 748300,
    h_bind: int = 748350,
    h_end: int = 749100,
) -> tuple[str, dict[str, Any]]:
    """Build a fully valid on-chain origin_bundle whose status_seal is spent with seallink-end/1."""
    k_bs = kp(f"{prefix}-bs")
    k_ss = kp(f"{prefix}-ss")
    bs_tx = h32(f"{prefix}-bs-tx")
    ss_tx = h32(f"{prefix}-ss-tx")
    add_tx(ch, bs_tx, h_origin - 10, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, ss_tx, h_origin - 10, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})

    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bs_tx, "vout": 0},
        "claims": {"intended_name": subj_name, "intended_owner_policy": subj_owner_k["owner_pol"]},
        "genesis": GENESIS,
        "issuer": {
            "name": iss_name,
            "owner_policy": iss_owner_pol,
            "registration": iss_reg,
            "role_policy": iss_cred_k["role_pol"],
        },
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "organization",
        "request_sha256": h32(f"{prefix}-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": ss_tx, "vout": 0},
        "subject_initial_key": subj_owner_k["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [iss_cred_k["sk"]])
    oid = sl.object_id(orig_p)
    oatx = h32(f"{prefix}-orig-anchor")
    add_tx(ch, oatx, h_origin, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    add_name(
        ch,
        subj_name,
        subj_reg,
        subj_owner_k["owner_pol"],
        {"link": {"origin": oid}},
        first_h=h_fu,
        upd_h=h_fu + 10,
        first_only=True,
        firstupdate_self_funded=True,
    )
    b1_obj = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": subj_name,
        "network": "main",
        "origin_id": oid,
        "owner_policy": subj_owner_k["owner_pol"],
        "registration": subj_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_id = sl.object_id(b1_obj)
    btx = h32(f"{prefix}-bind-tx")
    add_tx(
        ch,
        btx,
        h_bind,
        {},
        inputs=[w_input(ch, bs_tx, 0, key_info=k_bs)],
        opreturn_hex=sl.encode_opreturn(0x0C, b1_id, reg_txid_hex=subj_reg["txid"], reg_vout=subj_reg["vout"]).hex(),
    )
    ch["txs"][bs_tx]["outputs"]["0"]["spent_by_txid"] = btx

    end_p = {
        "basis_sha256": h32(f"{prefix}-end-basis"),
        "genesis": GENESIS,
        "issued_at": ch["block_times"][str(h_end)],
        "issuer": {
            "name": iss_name,
            "owner_policy": iss_owner_pol,
            "registration": iss_reg,
            "role_policy": iss_cred_k["role_pol"],
        },
        "network": "main",
        "origin_id": oid,
        "reason": "dissolution",
        "status_prev_outpoint": {"txid": ss_tx, "vout": 0},
        "type": "seallink-end/1",
    }
    end_env = sl.sign_envelope(end_p, [iss_cred_k["sk"]])
    end_tx = h32(f"{prefix}-end-tx")
    add_tx(
        ch,
        end_tx,
        h_end,
        {},
        inputs=[w_input(ch, ss_tx, 0, key_info=k_ss)],
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex(),
    )
    ch["txs"][ss_tx]["outputs"]["0"]["spent_by_txid"] = end_tx

    bundle = {
        "end_record": end_env,
        "name_binding": b1_obj,
        "name_binding_txid": btx,
        "origin": orig_env,
        "origin_anchor_txid": oatx,
    }
    return oid, bundle


def make_grant_with_anchor(
    ch: dict[str, Any],
    *,
    prefix: str,
    issuer_pin: dict[str, Any],
    issuer_grant_k: dict[str, Any],
    recipient: dict[str, Any],
    executor: dict[str, Any],
    capabilities: list[dict[str, Any]],
    recent_h: int = 749900,
    anchor_h: int = 749910,
    seal_h: int = 749905,
    nb_h: int = 749900,
    na_h: int = 755000,
    contract_id: str | None = None,
    terms_text: str | None = None,
    delegate: dict[str, Any] | None = None,
    seal_k: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    sk_s = seal_k or kp(f"{prefix}-seal")
    lk_s = kp(f"{prefix}-link")
    stx = h32(f"{prefix}-seal-tx")
    add_tx(
        ch,
        stx,
        seal_h,
        {
            "0": {"script_pubkey_hex": sk_s["p2wpkh_spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": lk_s["p2wpkh_spk"], "value_sat": 1000},
        },
    )
    seal_obj = {"script_policy": sk_s["owner_pol"], "txid": stx, "vout": 0}
    gp: dict[str, Any] = {
        "capabilities": capabilities,
        "executor": executor,
        "genesis": GENESIS,
        "issuer": issuer_pin,
        "network": "main",
        "not_after_height": na_h,
        "not_before_height": nb_h,
        "recent_block": bh(recent_h),
        "recipient": recipient,
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": seal_obj},
        "type": "seallink-grant/1",
    }
    if contract_id is not None:
        gp["contract_id"] = contract_id
    if terms_text is not None:
        gp["terms_text"] = terms_text
    if delegate is not None:
        gp["delegate"] = delegate
    genv = sl.sign_envelope(gp, [issuer_grant_k["sk"]])
    gid = sl.object_id(gp)
    iss_prep: dict[str, Any] = {
        "genesis": GENESIS,
        "grant_content_addr": sl.content_addr(genv),
        "grant_id": gid,
        "type": "seallink-issuance/1",
    }
    if contract_id is not None:
        iss_prep["contract_id"] = contract_id
    itx = h32(f"{prefix}-iss-tx")
    add_tx(
        ch,
        itx,
        anchor_h,
        {},
        inputs=[w_input(ch, stx, 1, key_info=lk_s)],
        opreturn_hex=sl.encode_opreturn(0x01, sl.signing_digest(iss_prep).hex()).hex(),
    )
    ch["txs"][stx]["outputs"]["1"]["spent_by_txid"] = itx
    return genv, itx, seal_obj
