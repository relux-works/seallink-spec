#!/usr/bin/env python3
"""Shared public-API-only test harness helpers for Surface S5 Phase-2 verification."""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

WT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(WT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv
from seallink_verifier import (
    ALL_OPTIONAL_MODULES,
    ChainView,
    FencedJournal,
    Tier1Verifier,
    jsonschema_available,
    make_name_history,
    make_segwit_input,
    make_single_use_spend_input,
)

assert jsonschema_available(), "Strict Draft 2020-12 jsonschema MUST be active!"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
CHAIN_SCOPE = ("main", GENESIS)


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def bhash(h: int) -> str:
    return sl.sha256(f"s5-blk:{h}".encode("utf-8")).hex()


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(seed)
    return {
        "sk": sk,
        "pk": sl.xonly_pubkey(sk),
        "pk33": sl.compressed_pubkey(sk),
    }


def make_chain(tip_h: int = 750000, now: int = 1770000000, tip_age: int = 60) -> dict[str, Any]:
    tip_hash = bhash(tip_h)
    tip_time = now - tip_age
    mtp = tip_time
    blocks: dict[str, int] = {tip_hash: tip_h}
    block_times: dict[str, int] = {str(tip_h): mtp}
    for h in range(max(0, tip_h - 3000), tip_h + 1):
        bh = bhash(h)
        blocks[bh] = h
        block_times[str(h)] = max(1, mtp - (tip_h - h) * 600)
    for h in (0, 10, 100, 200, 500, 512, 540, 550, 560, 600, 700, 712):
        if h <= tip_h:
            bh = bhash(h)
            blocks[bh] = h
            block_times[str(h)] = max(1, mtp - (tip_h - h) * 600)
    block_times[str(tip_h)] = mtp
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": tip_time,
        "tip_first_sight": tip_time,
        "tip_median_time_past": mtp,
        "now": now,
        "clock_watermark": now - 10,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": tip_hash},
            "end": {"height": tip_h, "hash": tip_hash},
        },
        "comparison_peers": [
            {"id": "p1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash},
            {"id": "p2", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash},
        ],
        "blocks": blocks,
        "block_times": block_times,
        "names": {},
        "txs": {},
        "manifests": {},
    }


def add_block(ch: dict[str, Any], h: int, bt: int) -> str:
    bh = bhash(h)
    ch["blocks"][bh] = h
    ch["block_times"][str(h)] = bt
    return bh


def set_tip(ch: dict[str, Any], tip_h: int, now: int, tip_age: int = 60) -> None:
    tip_hash = bhash(tip_h)
    tip_time = now - tip_age
    ch["tip_height"] = tip_h
    ch["tip_hash"] = tip_hash
    ch["tip_header_time"] = tip_time
    ch["tip_first_sight"] = tip_time
    ch["tip_median_time_past"] = tip_time
    ch["now"] = now
    ch["clock_watermark"] = max(ch.get("clock_watermark", 0), now - 10)
    ch["credible_utc_interval"] = [now - 10, now + 10]
    ch["best_header_height"] = tip_h
    ch["observation_bracket"] = {
        "consistent": True,
        "start": {"height": tip_h, "hash": tip_hash},
        "end": {"height": tip_h, "hash": tip_hash},
    }
    ch["comparison_peers"] = [
        {"id": "p1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash},
        {"id": "p2", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash},
    ]
    ch["blocks"][tip_hash] = tip_h
    ch["block_times"][str(tip_h)] = tip_time


def add_funding_tx(ch: dict[str, Any], label: str, h: int, pk33: str) -> tuple[str, str]:
    txid = h32(f"fund:{label}")
    spk, _ = sl.compile_script_policy({"kind": "key", "pk": pk33})
    ch["txs"][txid] = {
        "confirmed_height": h,
        "block_hash": add_block(ch, h, ch["block_times"].get(str(h), ch["tip_header_time"] - max(0, ch["tip_height"] - h) * 600)),
        "block_time": ch["block_times"][str(h)],
        "inputs": [make_segwit_input(h32(f"prev:{label}"), 0, witness_extra=[pk33], prevout_script_pubkey_hex=spk.hex())],
        "outputs": {"0": {"script_pubkey_hex": spk.hex(), "value_sat": 100000}},
    }
    return txid, spk.hex()


def add_confirmed_tx(
    ch: dict[str, Any],
    txid: str,
    h: int,
    outputs: dict[str, Any],
    *,
    inputs: list[dict[str, Any]],
    opreturn_hex: str | None = None,
) -> None:
    bt = ch["block_times"].get(str(h), ch["tip_header_time"] - max(0, ch["tip_height"] - h) * 600)
    bh = add_block(ch, h, bt)
    tx: dict[str, Any] = {
        "confirmed_height": h,
        "block_hash": bh,
        "block_time": bt,
        "inputs": inputs,
        "outputs": outputs,
    }
    if opreturn_hex is not None:
        tx["opreturn_hex"] = opreturn_hex
    ch["txs"][txid] = tx


def add_seal_and_grant(
    ch: dict[str, Any],
    label: str,
    *,
    issuer_pin: dict[str, Any],
    issuer_sk: bytes,
    seal_kp: dict[str, Any],
    recipient: dict[str, Any],
    capabilities: list[dict[str, Any]],
    executor: dict[str, Any] | None = None,
    executor_ref: dict[str, Any] | None = None,
    recent_h: int = 749800,
    anchor_h: int = 749900,
    not_before_h: int = 749900,
    not_after_h: int = 755000,
    not_after_unix: int | None = None,
    contract_id: str | None = None,
    single_use: bool = False,
    grantee_seal_kp: dict[str, Any] | None = None,
    delegate: dict[str, Any] | None = None,
    parent: dict[str, Any] | None = None,
    row_input: dict[str, Any] | None = None,
) -> dict[str, Any]:
    fund_txid, fund_spk = add_funding_tx(ch, f"f:{label}", recent_h - 10, seal_kp["pk33"])
    if single_use:
        assert grantee_seal_kp is not None
        seal_pol: dict[str, Any] = {
            "kind": "branch",
            "template": "single_use_1_of_2",
            "keys": {"grantee": grantee_seal_kp["pk33"], "issuer": seal_kp["pk33"]},
        }
    else:
        seal_pol = {"kind": "key", "pk": seal_kp["pk33"]}
    seal_spk, _ = sl.compile_script_policy(seal_pol)
    link_spk, _ = sl.compile_script_policy({"kind": "key", "pk": seal_kp["pk33"]})
    seal_txid = h32(f"seal:{label}")
    add_confirmed_tx(
        ch,
        seal_txid,
        anchor_h - 2,
        {
            "0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 1000},
            "1": {"script_pubkey_hex": link_spk.hex(), "value_sat": 1000},
        },
        inputs=[make_segwit_input(fund_txid, 0, witness_extra=[seal_kp["pk33"]], prevout_script_pubkey_hex=fund_spk)],
    )
    seal_obj = {"txid": seal_txid, "vout": 0, "script_policy": seal_pol}
    gp: dict[str, Any] = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": GENESIS,
        "capabilities": capabilities,
        "not_before_height": not_before_h,
        "not_after_height": not_after_h,
        "recent_block": bhash(recent_h),
        "recipient": recipient,
        "revocation": {
            "mode": "seal",
            "kind": "single_use" if single_use else "revocable",
            "construction": "W",
            "seal": seal_obj,
        },
    }
    if parent is not None:
        gp["parent"] = parent
    else:
        iss_full = copy.deepcopy(issuer_pin)
        if "role_policy" not in iss_full:
            iss_full["role_policy"] = {"m": 1, "pks": [sl.xonly_pubkey(issuer_sk)]}
        gp["issuer"] = iss_full
    if executor is not None:
        gp["executor"] = executor
    if executor_ref is not None:
        gp["executor_ref"] = executor_ref
    if not_after_unix is not None:
        gp["not_after_unix"] = not_after_unix
    if contract_id is not None:
        gp["contract_id"] = contract_id
    if delegate is not None:
        gp["delegate"] = delegate

    grant_env = sl.sign_envelope(gp, [issuer_sk])
    gid = sl.object_id(gp)
    iss_prep: dict[str, Any] = {
        "genesis": GENESIS,
        "grant_content_addr": sl.content_addr(grant_env),
        "grant_id": gid,
        "type": "seallink-issuance/1",
    }
    if contract_id is not None:
        iss_prep["contract_id"] = contract_id
    iss_commit = sl.signing_digest(iss_prep).hex()
    anc_txid = h32(f"anc:{label}")
    anc_inputs = [make_segwit_input(seal_txid, 1, witness_extra=[seal_kp["pk33"]], prevout_script_pubkey_hex=link_spk.hex())]
    if row_input is not None:
        anc_inputs.append(row_input)
    add_confirmed_tx(
        ch,
        anc_txid,
        anchor_h,
        {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, iss_commit).hex(), "value_sat": 0}},
        inputs=anc_inputs,
        opreturn_hex=sl.encode_opreturn(0x01, iss_commit).hex(),
    )
    ch["txs"][seal_txid]["outputs"]["1"]["spent_by_txid"] = anc_txid
    return {
        "grant": grant_env,
        "payload": gp,
        "grant_id": gid,
        "seal": seal_obj,
        "seal_txid": seal_txid,
        "issuance_txid": anc_txid,
        "proof_entry": {"grant_id": gid, "issuance_txid": anc_txid},
    }


def register_actor(
    ch: dict[str, Any],
    name: str,
    owner_kp: dict[str, Any],
    grant_kp: dict[str, Any],
    *,
    first_h: int = 748000,
    upd_h: int = 749000,
    manifest: dict[str, Any] | None = None,
    origin_id: str | None = None,
    extra_link: dict[str, Any] | None = None,
) -> dict[str, Any]:
    owner_pol = {"kind": "key", "pk": owner_kp["pk33"]}
    reg = {"txid": h32(f"reg:{name}:{first_h}"), "vout": 0}
    val: dict[str, Any] = {"v": 1, "link": {"grant": grant_kp["pk"]}}
    if extra_link:
        val["link"].update(extra_link)
    if origin_id is not None:
        val["link"]["origin"] = origin_id
    if manifest is not None:
        m_sha = sl.content_addr(manifest)
        val["m"] = {"h": m_sha, "s": manifest["seq"]}
        ch["manifests"][m_sha] = copy.deepcopy(manifest)
    nrec = make_name_history(name, reg, owner_pol, val, first_height=first_h, update_height=upd_h)
    ch["names"][name] = nrec
    # Ensure update txids exist in ch["txs"] with confirmed_height
    for u in nrec["updates"]:
        h_u = u["confirmed_height"]
        bt_u = ch["block_times"].get(str(h_u), ch["tip_header_time"] - max(0, ch["tip_height"] - h_u) * 600)
        bh_u = add_block(ch, h_u, bt_u)
        u["block_hash"] = bh_u
        u["block_time"] = bt_u
        ch["txs"][u["txid"]] = {
            "confirmed_height": h_u,
            "block_hash": bh_u,
            "block_time": bt_u,
            "inputs": [],
            "outputs": {str(u["vout"]): {"script_pubkey_hex": u["output_script_hex"], "value_sat": 1000}},
        }
    pin = {"name": name, "registration": copy.deepcopy(reg), "owner_policy": copy.deepcopy(owner_pol)}
    return {"name": name, "reg": reg, "owner_pol": owner_pol, "pin": pin, "nrec": nrec}


def make_set_proof(
    ch: dict[str, Any],
    owner_name: str,
    set_kind: str,
    entry_obj: dict[str, Any],
    *,
    seq: int = 1,
    salt_label: str = "salt",
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    depth_by_kind = {"auth": 16, "devices": 16, "certs": 20, "members": 34}
    depth = depth_by_kind[set_kind]
    salt = h32(f"salt:{salt_label}")
    root_hex, proofs = sl.build_salted_set_merkle([entry_obj], depth=depth, mask_seed=bytes.fromhex(salt))
    head = {
        "type": "seallink-set-head/1",
        "network": "main",
        "owner": owner_name,
        "set_kind": set_kind,
        "seq": seq,
        "merkle_root": root_hex,
    }
    entry_digest = sl.signing_digest(entry_obj).hex()
    proof_obj = {
        "head": head,
        "entry": entry_obj,
        "proof": proofs[entry_digest],
    }
    set_pin = {"seq": seq, "sha256": sl.content_addr(head)}
    return head, proof_obj, set_pin


def make_autonomous_origin(
    ch: dict[str, Any],
    label: str,
    *,
    origin_issuer: dict[str, Any],
    origin_issuer_cred_sk: bytes,
    subject_name: str,
    subject_owner_kp: dict[str, Any],
    subject_grant_kp: dict[str, Any],
    subject_manifest: dict[str, Any] | None = None,
    ended: bool = False,
    end_in_mempool: bool = False,
    first_h: int = 748000,
    upd_h: int = 749000,
) -> dict[str, Any]:
    """Create a schema-valid autonomous origin + initial name binding + optional seallink-end/1 spend."""
    k_bseal = kp(f"orig-bseal:{label}")
    k_sseal = kp(f"orig-sseal:{label}")
    k_init = kp(f"orig-init:{label}")
    bind_seal = make_seal_utxo(ch, f"ob:{label}", k_bseal, h=first_h - 50)
    status_seal = make_seal_utxo(ch, f"os:{label}", k_sseal, h=first_h - 50)
    subj_owner_pol = {"kind": "key", "pk": subject_owner_kp["pk33"]}
    iss_pin_role = {
        **origin_issuer["pin"],
        "role_policy": {"m": 1, "pks": [sl.xonly_pubkey(origin_issuer_cred_sk)]},
    }
    orig_p = {
        "type": "seallink-origin/1",
        "network": "main",
        "genesis": GENESIS,
        "origin_class": "organization",
        "issuer": iss_pin_role,
        "request_sha256": h32(f"orig-req:{label}"),
        "subject_initial_key": k_init["pk"],
        "binding_seal": bind_seal,
        "status_seal": status_seal,
        "claims": {
            "intended_name": subject_name,
            "intended_owner_policy": subj_owner_pol,
        },
        "name_recovery": {"mode": "none"},
    }
    orig_env = sl.sign_envelope(orig_p, [origin_issuer_cred_sk])
    oid = sl.object_id(orig_p)
    # Anchor 0x09 origin at first_h - 20
    fund_o, fund_ospk = add_funding_tx(ch, f"orig-anc:{label}", first_h - 30, k_bseal["pk33"])
    orig_anc_txid = h32(f"orig-09:{label}")
    opr09 = sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex()
    add_confirmed_tx(
        ch, orig_anc_txid, first_h - 20,
        {"0": {"script_pubkey_hex": opr09, "value_sat": 0}},
        inputs=[make_segwit_input(fund_o, 0, witness_extra=[k_bseal["pk33"]], prevout_script_pubkey_hex=fund_ospk)],
        opreturn_hex=opr09,
    )
    # Register subject actor carrying link.origin = oid
    subj_actor = register_actor(
        ch, subject_name, subject_owner_kp, subject_grant_kp,
        first_h=first_h, upd_h=upd_h, manifest=subject_manifest, origin_id=oid,
    )
    # Initial NameBinding anchored via 0x0c spending binding_seal
    nb_obj = {
        "type": "seallink-name-binding/1",
        "network": "main",
        "genesis": GENESIS,
        "origin_id": oid,
        "seq": 1,
        "binding_mode": "initial",
        "name": subject_name,
        "registration": subj_actor["reg"],
        "owner_policy": subj_owner_pol,
    }
    opr0c = sl.encode_opreturn(
        0x0C, sl.content_addr(nb_obj),
        reg_txid_hex=subj_actor["reg"]["txid"], reg_vout=subj_actor["reg"]["vout"],
    ).hex()
    nb_txid = spend_seal_utxo(ch, bind_seal, k_bseal, label=f"nb0c:{label}", confirmed_h=first_h + 10, opreturn_hex=opr0c)

    bundle: dict[str, Any] = {
        "origin": orig_env,
        "origin_anchor_txid": orig_anc_txid,
        "name_binding": nb_obj,
        "name_binding_txid": nb_txid,
    }
    end_txid = None
    if ended:
        end_p = {
            "type": "seallink-end/1",
            "network": "main",
            "genesis": GENESIS,
            "origin_id": oid,
            "issuer": iss_pin_role,
            "status_prev_outpoint": {"txid": status_seal["txid"], "vout": status_seal["vout"]},
            "reason": "dissolution",
            "basis_sha256": h32(f"end-basis:{label}"),
            "issued_at": ch["now"] - 100,
        }
        end_env = sl.sign_envelope(end_p, [origin_issuer_cred_sk])
        opr09_end = sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex()
        end_txid = spend_seal_utxo(
            ch, status_seal, k_sseal, label=f"end:{label}",
            confirmed_h=None if end_in_mempool else (upd_h + 10),
            in_mempool=end_in_mempool,
            opreturn_hex=opr09_end,
        )
        bundle["end_record"] = end_env
    return {
        "origin_id": oid,
        "origin_bundle": bundle,
        "subject_actor": subj_actor,
        "end_txid": end_txid,
        "status_seal": status_seal,
    }


def make_seal_utxo(ch: dict[str, Any], label: str, seal_kp: dict[str, Any], h: int = 749000) -> dict[str, Any]:
    fund_txid, fund_spk = add_funding_tx(ch, f"useal:{label}", h - 10, seal_kp["pk33"])
    pol = {"kind": "key", "pk": seal_kp["pk33"]}
    spk, _ = sl.compile_script_policy(pol)
    txid = h32(f"useal-tx:{label}")
    add_confirmed_tx(
        ch,
        txid,
        h,
        {"0": {"script_pubkey_hex": spk.hex(), "value_sat": 1000}},
        inputs=[make_segwit_input(fund_txid, 0, witness_extra=[seal_kp["pk33"]], prevout_script_pubkey_hex=fund_spk)],
    )
    return {"txid": txid, "vout": 0, "script_policy": pol}


def spend_seal_utxo(
    ch: dict[str, Any],
    seal: dict[str, Any],
    seal_kp: dict[str, Any],
    *,
    label: str,
    confirmed_h: int | None = None,
    in_mempool: bool = False,
    opreturn_hex: str | None = None,
) -> str:
    spk, _ = sl.compile_script_policy(seal["script_policy"])
    sp_txid = h32(f"spend:{label}")
    tx: dict[str, Any] = {
        "inputs": [make_segwit_input(seal["txid"], seal["vout"], witness_extra=[seal_kp["pk33"]], prevout_script_pubkey_hex=spk.hex())],
        "outputs": {"0": {"script_pubkey_hex": spk.hex(), "value_sat": 500}},
    }
    if opreturn_hex is not None:
        tx["opreturn_hex"] = opreturn_hex
        tx["outputs"]["1"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    if confirmed_h is not None:
        bt = ch["block_times"].get(str(confirmed_h), ch["tip_header_time"] - max(0, ch["tip_height"] - confirmed_h) * 600)
        tx["confirmed_height"] = confirmed_h
        tx["block_hash"] = add_block(ch, confirmed_h, bt)
        tx["block_time"] = bt
    elif in_mempool:
        tx["in_mempool"] = True
    ch["txs"][sp_txid] = tx
    ch["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"] = sp_txid
    return sp_txid


def make_verifier(
    operator_min_depth: int = 1,
    enabled_modules: Any = ALL_OPTIONAL_MODULES,
    trusted_origin_issuer_pins: list[dict[str, Any]] | None = None,
) -> Tier1Verifier:
    return Tier1Verifier(
        pinned_network="main",
        pinned_genesis=GENESIS,
        operator_min_depth=operator_min_depth,
        enabled_modules=enabled_modules,
        trusted_origin_issuer_pins=trusted_origin_issuer_pins,
        enforce_schemas=True,
        require_jsonschema=True,
    )
