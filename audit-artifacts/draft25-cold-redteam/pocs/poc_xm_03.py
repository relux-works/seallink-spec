#!/usr/bin/env python3
"""PoC for H-XM-03 (Class I, HIGH):
Bearer Session Liveness Split — `verify_bearer_session` omits:
  Seam A: Depth-2 `notary_mode == "required_act"` re-check (revoking the notary act
          via 0x05 halts `admit_and_reserve` immediately with CRED_REVOKED_FOR_CAUSE,
          while `verify_bearer_session` keeps returning ADMIT for up to 3600s).
  Seam B: Recipient `mode == "name"` re-resolution (`SUBJECT_ENDED` and
          `NAME_OWNER_MISMATCH` without spending `opener_auth_seal` halt
          `admit_and_reserve` immediately, while `verify_bearer_session` keeps
          returning ADMIT).

Runs strictly against unmodified `tools/seallink_verifier.py` with Draft 2020-12
JSON Schema validation enabled (`require_jsonschema=True`).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
CHAIN_SCOPE = ("main", GENESIS)
TIP_H = 750000
NOW = 1770000000


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-xm-03:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-xm-03:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _make_chain() -> dict[str, Any]:
    blks = {_bh(h): h for h in range(TIP_H - 3000, TIP_H + 1)}
    btimes = {str(h): NOW - (TIP_H - h) * 600 for h in range(TIP_H - 3000, TIP_H + 1)}
    fund_k = _kp("funder")
    fund_tx = _h32("fund-tx")
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": TIP_H,
        "tip_hash": _bh(TIP_H),
        "tip_header_time": NOW - 60,
        "tip_first_sight": NOW - 30,
        "now": NOW,
        "clock_watermark": NOW - 100,
        "tip_median_time_past": NOW - 300,
        "credible_utc_interval": [NOW - 10, NOW + 10],
        "best_header_height": TIP_H,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": TIP_H, "hash": _bh(TIP_H)},
            "end": {"height": TIP_H, "hash": _bh(TIP_H)},
        },
        "comparison_peers": [
            {"id": "p1", "height": TIP_H, "hash_at_tip": _bh(TIP_H), "healthy": True},
            {"id": "p2", "height": TIP_H, "hash_at_tip": _bh(TIP_H), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_tx: {
                "block_hash": _bh(TIP_H - 2500),
                "block_time": btimes[str(TIP_H - 2500)],
                "confirmed_height": TIP_H - 2500,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_tx": fund_tx,
        "_fund_k": fund_k,
    }


def _w_in(ch: dict[str, Any], prev_tx: str | None = None, prev_vout: int = 0, key_info: dict[str, Any] | None = None) -> dict[str, Any]:
    ki = key_info or ch["_fund_k"]
    return sv.make_segwit_input(
        prev_tx or ch["_fund_tx"],
        prev_vout,
        sighash=0x01,
        witness_extra=[ki["pk33"]],
        prevout_script_pubkey_hex=ki["p2wpkh_spk"],
    )


def _add_tx(ch: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": _bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [_w_in(ch)],
        "outputs": outs,
    }


def _add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int = 748000, upd_h: int = 749000) -> dict[str, Any]:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = _bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def _clean_ch(ch: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def _make_auth_set_proof(owner_name: str, auth_key_xonly: str, seal: dict[str, Any], salt_label: str) -> tuple[dict[str, Any], dict[str, Any]]:
    entry = {
        "key": auth_key_xonly,
        "label": "auth1",
        "network": "main",
        "owner": owner_name,
        "salt": _h32(salt_label),
        "seal": seal,
        "type": "seallink-auth-entry/1",
    }
    root, proofs = sl.build_salted_set_merkle([entry], depth=16, mask_seed=b"\x31" * 32)
    set_head = {
        "merkle_root": root,
        "network": "main",
        "owner": owner_name,
        "seq": 1,
        "set_kind": "auth",
        "type": "seallink-set-head/1",
    }
    proof = {
        "entry": entry,
        "head": set_head,
        "proof": proofs[sl.signing_digest(entry).hex()],
    }
    return set_head, proof


def _issue_grant(
    ch: dict[str, Any],
    grant_payload: dict[str, Any],
    signer_sk: bytes,
    seal_k: dict[str, Any],
    seal_tx: str,
    iss_tx: str,
    h_seal: int,
    h_iss: int,
    *,
    extra_inputs: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], str]:
    _add_tx(
        ch,
        seal_tx,
        h_seal,
        {
            "0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 10000},
            "1": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 10000},
        },
    )
    g_env = sl.sign_envelope(grant_payload, [signer_sk])
    gid = sl.object_id(grant_payload)
    ch["txs"][seal_tx]["outputs"]["1"]["spent_by_txid"] = iss_tx
    opret = sl.encode_opreturn(
        0x01,
        sl.signing_digest(
            {
                "genesis": GENESIS,
                "grant_content_addr": sl.content_addr(g_env),
                "grant_id": gid,
                "type": "seallink-issuance/1",
            }
        ).hex(),
    ).hex()
    inps = list(extra_inputs or []) + [_w_in(ch, seal_tx, 1, seal_k)]
    _add_tx(ch, iss_tx, h_iss, {"0": {"script_pubkey_hex": opret, "value_sat": 0}}, inputs=inps)
    return g_env, gid


def main() -> None:
    assert sv.jsonschema_available() is True, "Draft 2020-12 jsonschema MUST be enabled"

    # =========================================================================
    # SEAM A: Depth-2 `notary_mode == "required_act"` revoked AFTER session open
    # =========================================================================
    ch_a = _make_chain()

    k_root_o, k_root_g = _kp("root-o"), _kp("root-g")
    k_del_key, k_row_k, k_c_seal = _kp("del-key"), _kp("row-k"), _kp("c-seal")
    k_not_o, k_not_r, k_n_seal = _kp("not-o"), _kp("not-r"), _kp("n-seal")
    k_rcpt = _kp("rcpt-a")
    k_exec = _kp("exec-a")
    k_p_seal = _kp("p-seal")

    root_reg = {"txid": _h32("root-reg"), "vout": 0}
    not_reg = {"txid": _h32("not-reg"), "vout": 0}
    exec_reg = {"txid": _h32("exec-reg"), "vout": 0}

    exec_pin = {"name": "id/mail-host", "owner_policy": k_exec["owner_pol"], "registration": exec_reg}
    root_man = {
        "network": "main",
        "owner": "id/root",
        "providers": [{"label": "work", "provider": exec_pin, "service_type": "mail"}],
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    _add_name(ch_a, "id/root", root_reg, k_root_o["owner_pol"], {"link": {"grant": k_root_g["xonly"]}, "m": {"h": sl.content_addr(root_man), "s": 1}})
    _add_name(ch_a, "id/notary", not_reg, k_not_o["owner_pol"], {"link": {"notary": k_not_r["xonly"]}})
    _add_name(ch_a, "id/mail-host", exec_reg, k_exec["owner_pol"], {})

    root_g_pin = {"name": "id/root", "owner_policy": k_root_o["owner_pol"], "registration": root_reg, "role_policy": {"m": 1, "pks": [k_root_g["xonly"]]}}
    not_pin = {"name": "id/notary", "owner_policy": k_not_o["owner_pol"], "registration": not_reg}
    not_rpin = {**not_pin, "role_policy": {"m": 1, "pks": [k_not_r["xonly"]]}}

    target = "mailbox:id/root:work"
    exec_cfg = {
        "actions": ["mail/read"],
        "key": k_exec["xonly"],
        "mailbox_bindings": {target: {"name": "id/root", "registration": root_reg}},
        "name": "id/mail-host",
        "pin": exec_pin,
    }
    quotas = [{"kind": "seallink/count", "max": "10", "resource": target, "unit": "calls", "window": "term"}]
    cap = {"action": "mail/read", "quotas": quotas, "target": target}

    p_seal_tx, p_iss_tx = _h32("p-seal-tx"), _h32("p-iss-tx")
    row_tx = _h32("row-tx")
    c_seal_tx, c_iss_tx = _h32("c-seal-tx"), _h32("c-iss-tx")
    n_seal_tx, n_anc_tx = _h32("n-seal-tx"), _h32("n-anc-tx")

    # Row UTXO transaction for ordinal 1 (vout 0), confirmed <= parent.recent_block (TIP_H - 120) — NO stop coins
    _add_tx(ch_a, row_tx, TIP_H - 150, {"0": {"script_pubkey_hex": k_row_k["p2wpkh_spk"], "value_sat": 10000}})

    parent_payload = {
        "capabilities": [cap],
        "delegate": {
            "child_seal_key": k_c_seal["pk33"],
            "groups": [
                {
                    "ranges": [
                        {
                            "count": 1,
                            "first": 0,
                            "script_policy": k_row_k["owner_pol"],
                            "txid": row_tx,
                        }
                    ],
                    "template": {
                        "capabilities": [cap],
                        "executor": {"key": k_exec["xonly"], "name": "id/mail-host"},
                        "notary_mode": "required_act",
                        "notary_name": "id/notary",
                        "recipient_rule": {"key": k_rcpt["xonly"], "mode": "exact_key"},
                    },
                }
            ],
            "key": k_del_key["xonly"],
            "notaries": [not_pin],
            "pools": quotas,
        },
        "executor": {"key": k_exec["xonly"], "name": "id/mail-host"},
        "genesis": GENESIS,
        "issuer": root_g_pin,
        "min_depth": 1,
        "network": "main",
        "not_after_height": TIP_H + 5000,
        "not_before_height": TIP_H - 100,
        "recent_block": _bh(TIP_H - 120),
        "recipient": {"key": k_del_key["xonly"], "mode": "key"},
        "revocation": {
            "construction": "W",
            "kind": "revocable",
            "mode": "seal",
            "seal": {"script_policy": k_p_seal["owner_pol"], "txid": p_seal_tx, "vout": 0},
        },
        "type": "seallink-grant/1",
    }
    parent_g, parent_gid = _issue_grant(ch_a, parent_payload, k_root_g["sk"], k_p_seal, p_seal_tx, p_iss_tx, TIP_H - 50, TIP_H - 40)

    # Child grant (depth 2, NO issuer field; signed by delegate.key)
    child_payload = {
        "capabilities": [cap],
        "executor": {"key": k_exec["xonly"], "name": "id/mail-host"},
        "genesis": GENESIS,
        "min_depth": 1,
        "network": "main",
        "not_after_height": TIP_H + 4000,
        "not_before_height": TIP_H - 50,
        "parent": {"grant_id": parent_gid, "ordinal": 1},
        "recent_block": _bh(TIP_H - 120),
        "recipient": {"key": k_rcpt["xonly"], "mode": "key"},
        "revocation": {
            "construction": "W",
            "kind": "revocable",
            "mode": "seal",
            "seal": {"script_policy": k_c_seal["owner_pol"], "txid": c_seal_tx, "vout": 0},
        },
        "type": "seallink-grant/1",
    }
    ch_a["txs"][row_tx]["outputs"]["0"]["spent_by_txid"] = c_iss_tx
    child_g, child_gid = _issue_grant(
        ch_a,
        child_payload,
        k_del_key["sk"],
        k_c_seal,
        c_seal_tx,
        c_iss_tx,
        TIP_H - 35,
        TIP_H - 30,
        extra_inputs=[_w_in(ch_a, row_tx, 0, k_row_k)],
    )

    # Confirmed unspent notary act (0x04 anchor + live notary_seal)
    _add_tx(ch_a, n_seal_tx, TIP_H - 25, {"0": {"script_pubkey_hex": k_n_seal["p2wpkh_spk"], "value_sat": 10000}})
    notary_payload = {
        "act_kind": "child-within-parent",
        "attested_at": NOW - 300,
        "details": {"child_grant_id": child_gid, "kind": "child-within-parent", "ordinal": 1, "parent_grant_id": parent_gid},
        "genesis": GENESIS,
        "lifecycle": "revocable",
        "network": "main",
        "notary": not_rpin,
        "notary_seal": {"script_policy": k_n_seal["owner_pol"], "txid": n_seal_tx, "vout": 0},
        "target_sha256": child_gid,
        "tip_hash": _bh(TIP_H - 25),
        "tip_height": TIP_H - 25,
        "type": "seallink-notary/1",
    }
    notary_env = sl.sign_envelope(notary_payload, [k_not_r["sk"]])
    _add_tx(ch_a, n_anc_tx, TIP_H - 25, {}, opreturn_hex=sl.encode_opreturn(0x04, sl.content_addr(notary_env)).hex())

    verifier_a = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=GENESIS,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )

    ppath_a = [
        {"grant_id": parent_gid, "issuance_txid": p_iss_tx},
        {"grant_id": child_gid, "issuance_txid": c_iss_tx},
    ]
    bundle_a = {
        "grants": [parent_g, child_g],
        "manifests": {sl.content_addr(root_man): root_man},
        "notary_act": notary_env,
        "notary_anchor_txid": n_anc_tx,
    }
    j_a = sv.FencedJournal(_h32("j-a"), chain_scope=CHAIN_SCOPE)

    # 1. Open bearer session while notary act is LIVE -> ADMIT
    slot_a = _h32("slot-a")
    sopen_a = sl.sign_envelope(
        {
            "executor": {"key": k_exec["xonly"], "name": "id/mail-host"},
            "exp": NOW + 3600,
            "genesis": GENESIS,
            "iat": NOW - 5,
            "network": "main",
            "nonce": _h32("sopen-a-nonce"),
            "op": "open",
            "proof_path": ppath_a,
            "quotas": quotas,
            "slot_binding": slot_a,
            "type": "seallink-session-open/1",
        },
        [k_rcpt["sk"]],
    )
    res_open_a = verifier_a.verify_session_open(sopen_a, bundle_a, _clean_ch(ch_a), j_a, exec_cfg)
    assert res_open_a.verdict == "ADMIT", f"Expected Seam A session open ADMIT, got {res_open_a}"
    tok_a = res_open_a.details["bearer_token"]

    # 2. Revoke the mandatory notary act on chain via 0x05 spend of `notary_seal`!
    ch_a_rev = copy.deepcopy(ch_a)
    n_spend_tx = _h32("notary-05-rev-tx")
    ch_a_rev["txs"][n_seal_tx]["outputs"]["0"]["spent_by_txid"] = n_spend_tx
    _add_tx(
        ch_a_rev,
        n_spend_tx,
        TIP_H - 5,
        {},
        inputs=[_w_in(ch_a_rev, n_seal_tx, 0, k_n_seal)],
        opreturn_hex=sl.encode_opreturn(0x05, sl.object_id(notary_payload)).hex(),
    )

    # 3. NEGATIVE CONTROL (Seam A): `admit_and_reserve` immediately REFUSES with CRED_REVOKED_FOR_CAUSE!
    inv_a = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "Inbox", "message_id": "m1"},
            "executor": {"key": k_exec["xonly"], "name": "id/mail-host"},
            "exp": NOW + 300,
            "genesis": GENESIS,
            "iat": NOW - 5,
            "network": "main",
            "nonce": _h32("inv-a-nonce"),
            "proof_path": ppath_a,
            "target": target,
            "type": "seallink-invocation/1",
        },
        [k_rcpt["sk"]],
    )
    res_inv_a = verifier_a.admit_and_reserve(
        inv_a,
        bundle_a,
        _clean_ch(ch_a_rev),
        sv.FencedJournal(_h32("j-a-inv"), chain_scope=CHAIN_SCOPE),
        exec_cfg,
        actual_message_meta={"folder": "Inbox"},
    )
    assert res_inv_a.verdict == "REFUSE" and res_inv_a.refusal_code == "CRED_REVOKED_FOR_CAUSE", (
        f"Negative control A failed: expected REFUSE/CRED_REVOKED_FOR_CAUSE, got {res_inv_a}"
    )

    # 4. EXPLOIT (Seam A): `verify_bearer_session` STILL RETURNS `ADMIT` despite revoked notary act!
    res_bs_a = verifier_a.verify_bearer_session(
        tok_a,
        slot_a,
        _clean_ch(ch_a_rev),
        j_a,
        action="mail/read",
        target=target,
        arguments={"folder": "Inbox", "message_id": "m1"},
        grant_env=child_g,
        parent_grant_env=parent_g,
        executor_cfg=exec_cfg,
        presented_manifests={sl.content_addr(root_man): root_man},
        actual_message_meta={"folder": "Inbox"},
    )
    assert res_bs_a.verdict == "ADMIT", f"Seam A did not reproduce: got {res_bs_a}"

    # =========================================================================
    # SEAM B: Recipient `mode == "name"` ended (`SUBJECT_ENDED`) or transferred
    # (`NAME_OWNER_MISMATCH`) AFTER session open without spending `opener_auth_seal`
    # =========================================================================
    ch_b = _make_chain()
    k_iss_o, k_iss_g = _kp("b-iss-o"), _kp("b-iss-g")
    k_rec_o, k_rec_o2, k_rec_auth = _kp("b-rec-o"), _kp("b-rec-o2"), _kp("b-rec-auth")
    k_rec_aseal = _kp("b-rec-aseal")
    k_orgi_o, k_orgi_cred = _kp("b-orgi-o"), _kp("b-orgi-cred")
    k_org_bs, k_org_ss = _kp("b-org-bs"), _kp("b-org-ss")
    k_b_seal = _kp("b-gseal")

    iss_reg_b = {"txid": _h32("b-iss-reg"), "vout": 0}
    rec_reg_b = {"txid": _h32("b-rec-reg"), "vout": 0}
    orgi_reg_b = {"txid": _h32("b-orgi-reg"), "vout": 0}

    iss_man_b = {
        "network": "main",
        "owner": "id/b-issuer",
        "providers": [{"label": "work", "provider": exec_pin, "service_type": "mail"}],
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    _add_name(ch_b, "id/mail-host", exec_reg, k_exec["owner_pol"], {})
    _add_name(ch_b, "id/b-issuer", iss_reg_b, k_iss_o["owner_pol"], {"link": {"grant": k_iss_g["xonly"]}, "m": {"h": sl.content_addr(iss_man_b), "s": 1}})
    _add_name(ch_b, "id/b-org-issuer", orgi_reg_b, k_orgi_o["owner_pol"], {"link": {"cred": k_orgi_cred["xonly"]}})

    orgi_pin = {"name": "id/b-org-issuer", "owner_policy": k_orgi_o["owner_pol"], "registration": orgi_reg_b}
    orgi_rpin = {**orgi_pin, "role_policy": {"m": 1, "pks": [k_orgi_cred["xonly"]]}}

    # Build schema-valid origin + name_binding for recipient `id/b-recip`
    org_bs_tx, org_ss_tx, org_anc_tx, org_bind_tx = _h32("b-obs"), _h32("b-oss"), _h32("b-oanc"), _h32("b-obnd")
    _add_tx(ch_b, org_bs_tx, TIP_H - 1200, {"0": {"script_pubkey_hex": k_org_bs["p2wpkh_spk"], "value_sat": 10000}})
    _add_tx(ch_b, org_ss_tx, TIP_H - 1200, {"0": {"script_pubkey_hex": k_org_ss["p2wpkh_spk"], "value_sat": 10000}})
    orig_payload = {
        "binding_seal": {"script_policy": k_org_bs["owner_pol"], "txid": org_bs_tx, "vout": 0},
        "claims": {"intended_name": "id/b-recip", "intended_owner_policy": k_rec_o["owner_pol"]},
        "genesis": GENESIS,
        "issuer": orgi_rpin,
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "person",
        "request_sha256": _h32("b-orig-req"),
        "status_seal": {"script_policy": k_org_ss["owner_pol"], "txid": org_ss_tx, "vout": 0},
        "subject_initial_key": k_rec_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_payload, [k_orgi_cred["sk"]])
    oid = sl.object_id(orig_payload)
    _add_tx(ch_b, org_anc_tx, TIP_H - 1100, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    binding_obj = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/b-recip",
        "network": "main",
        "origin_id": oid,
        "owner_policy": k_rec_o["owner_pol"],
        "registration": rec_reg_b,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    ch_b["txs"][org_bs_tx]["outputs"]["0"]["spent_by_txid"] = org_bind_tx
    _add_tx(
        ch_b,
        org_bind_tx,
        TIP_H - 1050,
        {},
        inputs=[_w_in(ch_b, org_bs_tx, 0, k_org_bs)],
        opreturn_hex=sl.encode_opreturn(0x0C, sl.object_id(binding_obj), reg_txid_hex=rec_reg_b["txid"], reg_vout=0).hex(),
    )

    # Recipient auth set entry + manifest (auth seal stays UNSPENT!)
    rec_aseal_tx = _h32("b-rec-aseal-tx")
    _add_tx(ch_b, rec_aseal_tx, TIP_H - 900, {"0": {"script_pubkey_hex": k_rec_aseal["p2wpkh_spk"], "value_sat": 10000}})
    rec_auth_seal = {"script_policy": k_rec_aseal["owner_pol"], "txid": rec_aseal_tx, "vout": 0}
    rec_set_head, rec_auth_proof = _make_auth_set_proof("id/b-recip", k_rec_auth["xonly"], rec_auth_seal, "b-rec-salt")
    rec_manifest = {
        "network": "main",
        "owner": "id/b-recip",
        "seq": 1,
        "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(rec_set_head)}},
        "type": "seallink-manifest/1",
    }
    _add_name(
        ch_b,
        "id/b-recip",
        rec_reg_b,
        k_rec_o["owner_pol"],
        {"link": {"origin": oid}, "m": {"h": sl.content_addr(rec_manifest), "s": 1}},
        first_h=TIP_H - 1060,
        upd_h=TIP_H - 800,
    )

    iss_gpin_b = {"name": "id/b-issuer", "owner_policy": k_iss_o["owner_pol"], "registration": iss_reg_b, "role_policy": {"m": 1, "pks": [k_iss_g["xonly"]]}}
    target_b = "mailbox:id/b-issuer:work"
    exec_cfg_b = {
        "actions": ["mail/read"],
        "key": k_exec["xonly"],
        "mailbox_bindings": {target_b: {"name": "id/b-issuer", "registration": iss_reg_b}},
        "name": "id/mail-host",
        "pin": exec_pin,
    }
    quotas_b = [{"kind": "seallink/count", "max": "10", "resource": target_b, "unit": "calls", "window": "term"}]
    b_seal_tx, b_iss_tx = _h32("b-gseal-tx"), _h32("b-giss-tx")
    b_grant_payload = {
        "capabilities": [{"action": "mail/read", "quotas": quotas_b, "target": target_b}],
        "executor": {"key": k_exec["xonly"], "name": "id/mail-host"},
        "genesis": GENESIS,
        "issuer": iss_gpin_b,
        "min_depth": 1,
        "network": "main",
        "not_after_height": TIP_H + 5000,
        "not_before_height": TIP_H - 100,
        "recent_block": _bh(TIP_H - 120),
        "recipient": {
            "mode": "name",
            "name": "id/b-recip",
            "owner_policy": k_rec_o["owner_pol"],
            "registration": rec_reg_b,
        },
        "revocation": {
            "construction": "W",
            "kind": "revocable",
            "mode": "seal",
            "seal": {"script_policy": k_b_seal["owner_pol"], "txid": b_seal_tx, "vout": 0},
        },
        "type": "seallink-grant/1",
    }
    b_grant, b_gid = _issue_grant(ch_b, b_grant_payload, k_iss_g["sk"], k_b_seal, b_seal_tx, b_iss_tx, TIP_H - 50, TIP_H - 40)

    verifier_b = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=GENESIS,
        trusted_origin_issuer_pins=[{"name": "id/b-org-issuer", "registration": orgi_reg_b}],
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )

    ob_live = {
        "name_binding": binding_obj,
        "name_binding_txid": org_bind_tx,
        "origin": orig_env,
        "origin_anchor_txid": org_anc_tx,
    }
    ppath_b = [{"grant_id": b_gid, "issuance_txid": b_iss_tx}]
    bundle_b = {
        "grants": [b_grant],
        "manifests": {sl.content_addr(iss_man_b): iss_man_b, sl.content_addr(rec_manifest): rec_manifest},
        "origin_bundles_by_oid": {oid: ob_live},
        "recipient_auth_proof": rec_auth_proof,
        "recipient_manifest": rec_manifest,
    }
    j_b = sv.FencedJournal(_h32("j-b"), chain_scope=CHAIN_SCOPE)
    slot_b = _h32("slot-b")
    sopen_b = sl.sign_envelope(
        {
            "executor": {"key": k_exec["xonly"], "name": "id/mail-host"},
            "exp": NOW + 3600,
            "genesis": GENESIS,
            "iat": NOW - 5,
            "network": "main",
            "nonce": _h32("sopen-b-nonce"),
            "op": "open",
            "proof_path": ppath_b,
            "quotas": quotas_b,
            "slot_binding": slot_b,
            "type": "seallink-session-open/1",
        },
        [k_rec_auth["sk"]],
    )
    res_open_b = verifier_b.verify_session_open(sopen_b, bundle_b, _clean_ch(ch_b), j_b, exec_cfg_b)
    assert res_open_b.verdict == "ADMIT", f"Expected Seam B session open ADMIT, got {res_open_b}"
    tok_b = res_open_b.details["bearer_token"]

    # 2B-1. Confirm `seallink-end/1` for recipient's origin WITHOUT spending `opener_auth_seal`
    ch_b_ended = copy.deepcopy(ch_b)
    end_tx = _h32("b-end-tx")
    end_env = sl.sign_envelope(
        {
            "basis_sha256": _h32("b-end-basis"),
            "genesis": GENESIS,
            "issued_at": NOW - 120,
            "issuer": orgi_rpin,
            "network": "main",
            "origin_id": oid,
            "reason": "death",
            "status_prev_outpoint": {"txid": org_ss_tx, "vout": 0},
            "type": "seallink-end/1",
        },
        [k_orgi_cred["sk"]],
    )
    ch_b_ended["txs"][org_ss_tx]["outputs"]["0"]["spent_by_txid"] = end_tx
    _add_tx(
        ch_b_ended,
        end_tx,
        TIP_H - 5,
        {},
        inputs=[_w_in(ch_b_ended, org_ss_tx, 0, k_org_ss)],
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex(),
    )
    ob_ended = {**ob_live, "end_record": end_env}

    # NEGATIVE CONTROL (Seam B1): `admit_and_reserve` refuses immediately with SUBJECT_ENDED!
    inv_b1 = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "Inbox", "message_id": "m2"},
            "executor": {"key": k_exec["xonly"], "name": "id/mail-host"},
            "exp": NOW + 300,
            "genesis": GENESIS,
            "iat": NOW - 5,
            "network": "main",
            "nonce": _h32("inv-b1-nonce"),
            "proof_path": ppath_b,
            "target": target_b,
            "type": "seallink-invocation/1",
        },
        [k_rec_auth["sk"]],
    )
    res_inv_b1 = verifier_b.admit_and_reserve(
        inv_b1,
        {**bundle_b, "origin_bundles_by_oid": {oid: ob_ended}},
        _clean_ch(ch_b_ended),
        sv.FencedJournal(_h32("j-b-inv1"), chain_scope=CHAIN_SCOPE),
        exec_cfg_b,
        actual_message_meta={"folder": "Inbox"},
    )
    assert res_inv_b1.verdict == "REFUSE" and res_inv_b1.refusal_code == "SUBJECT_ENDED", (
        f"Negative control B1 failed: expected SUBJECT_ENDED, got {res_inv_b1}"
    )

    # EXPLOIT (Seam B1): `verify_bearer_session` STILL RETURNS `ADMIT` even when passed `origin_bundles_by_oid={oid: ob_ended}`!
    res_bs_b1 = verifier_b.verify_bearer_session(
        tok_b,
        slot_b,
        _clean_ch(ch_b_ended),
        j_b,
        action="mail/read",
        target=target_b,
        arguments={"folder": "Inbox", "message_id": "m2"},
        grant_env=b_grant,
        executor_cfg=exec_cfg_b,
        presented_manifests={sl.content_addr(iss_man_b): iss_man_b},
        origin_bundles_by_oid={oid: ob_ended},
        actual_message_meta={"folder": "Inbox"},
    )
    assert res_bs_b1.verdict == "ADMIT", f"Seam B1 did not reproduce: got {res_bs_b1}"

    # 2B-2. Transfer `id/b-recip` `owner_policy` to `k_rec_o2` (+ self-update so writer_verified=True) WITHOUT spending `opener_auth_seal`
    ch_b_xfer = copy.deepcopy(ch_b)
    prev_u = ch_b_xfer["names"]["id/b-recip"]["updates"][-1]
    xfer_tx = _h32("b-rec-xfer-tx")
    xfer_spk = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(k_rec_o2["p2wpkh_spk"]), name=b"id/b-recip", value=b"{}").hex()
    ch_b_xfer["names"]["id/b-recip"]["updates"].extend(
        [
            {
                "block_hash": _bh(TIP_H - 4),
                "block_time": ch_b_xfer["block_times"][str(TIP_H - 4)],
                "confirmed_height": TIP_H - 4,
                "op": "NAME_UPDATE",
                "output_script_hex": xfer_spk,
                "owner_policy": k_rec_o2["owner_pol"],
                "prev_input": {"sighash_bytes": [1], "txid": prev_u["txid"], "vout": 0, "witness_policy": k_rec_o["owner_pol"]},
                "txid": xfer_tx,
                "vout": 0,
            },
            {
                "block_hash": _bh(TIP_H - 3),
                "block_time": ch_b_xfer["block_times"][str(TIP_H - 3)],
                "confirmed_height": TIP_H - 3,
                "op": "NAME_UPDATE",
                "output_script_hex": xfer_spk,
                "owner_policy": k_rec_o2["owner_pol"],
                "prev_input": {"sighash_bytes": [1], "txid": xfer_tx, "vout": 0, "witness_policy": k_rec_o2["owner_pol"]},
                "txid": _h32("b-rec-xfer-su-tx"),
                "vout": 0,
            },
        ]
    )

    # NEGATIVE CONTROL (Seam B2): `admit_and_reserve` refuses immediately with NAME_OWNER_MISMATCH!
    inv_b2 = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "Inbox", "message_id": "m3"},
            "executor": {"key": k_exec["xonly"], "name": "id/mail-host"},
            "exp": NOW + 300,
            "genesis": GENESIS,
            "iat": NOW - 5,
            "network": "main",
            "nonce": _h32("inv-b2-nonce"),
            "proof_path": ppath_b,
            "target": target_b,
            "type": "seallink-invocation/1",
        },
        [k_rec_auth["sk"]],
    )
    res_inv_b2 = verifier_b.admit_and_reserve(
        inv_b2,
        bundle_b,
        _clean_ch(ch_b_xfer),
        sv.FencedJournal(_h32("j-b-inv2"), chain_scope=CHAIN_SCOPE),
        exec_cfg_b,
        actual_message_meta={"folder": "Inbox"},
    )
    assert res_inv_b2.verdict == "REFUSE" and res_inv_b2.refusal_code == "NAME_OWNER_MISMATCH", (
        f"Negative control B2 failed: expected NAME_OWNER_MISMATCH, got {res_inv_b2}"
    )

    # EXPLOIT (Seam B2): `verify_bearer_session` STILL RETURNS `ADMIT` despite recipient name transfer!
    res_bs_b2 = verifier_b.verify_bearer_session(
        tok_b,
        slot_b,
        _clean_ch(ch_b_xfer),
        j_b,
        action="mail/read",
        target=target_b,
        arguments={"folder": "Inbox", "message_id": "m3"},
        grant_env=b_grant,
        executor_cfg=exec_cfg_b,
        presented_manifests={sl.content_addr(iss_man_b): iss_man_b},
        origin_bundles_by_oid={oid: ob_live},
        actual_message_meta={"folder": "Inbox"},
    )
    assert res_bs_b2.verdict == "ADMIT", f"Seam B2 did not reproduce: got {res_bs_b2}"

    print("[PASS] H-XM-03 (Class I, HIGH) verified with Draft 2020-12 schemas ON:")
    print(f"  Seam A (required_act notary revoked): admit_and_reserve={res_inv_a.verdict}/{res_inv_a.refusal_code} vs verify_bearer_session={res_bs_a.verdict}")
    print(f"  Seam B1 (recipient SUBJECT_ENDED):    admit_and_reserve={res_inv_b1.verdict}/{res_inv_b1.refusal_code} vs verify_bearer_session={res_bs_b1.verdict}")
    print(f"  Seam B2 (recipient owner transfer):   admit_and_reserve={res_inv_b2.verdict}/{res_inv_b2.refusal_code} vs verify_bearer_session={res_bs_b2.verdict}")


if __name__ == "__main__":
    main()
