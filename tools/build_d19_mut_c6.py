#!/usr/bin/env python3
"""Draft.19 exhaustive verifier mutation-kill suite: Cluster C6 (Sections 12-14).

Self-contained deterministic conformance vectors targeting surviving --vectors-only
mutation sites in tools/seallink_verifier.py:
  - verify_termination & _verify_0x08_spend
  - verify_cert_entry_proof & verify_statement
  - _party_matches_actor & _check_target_authority & _verify_named_recipient_auth
  - admit_and_reserve & _match_capability_where
  - _verify_contract_and_framework & _verify_contract_disclosed_clauses
  - _verify_backing_grant_chain & commit_result
  - verify_session_open, _validate_session_contract_env, _verify_issuance_anchor_live,
    _validate_session_backing_grant, verify_bearer_session, _bucket_for
  - verify_migration & verify_federation_disclosure
"""
from __future__ import annotations

import copy
from typing import Any, Callable

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN


def _h32(label: str) -> str:
    return sl.sha256(f"d19-mc6:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"d19-mc6:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _iss_digest(g_env: dict[str, Any]) -> str:
    gp = g_env["payload"]
    obj: dict[str, Any] = {
        "genesis": gp["genesis"],
        "grant_content_addr": sl.content_addr(g_env),
        "grant_id": sl.object_id(gp),
        "type": "seallink-issuance/1",
    }
    if "contract_id" in gp:
        obj["contract_id"] = gp["contract_id"]
    return sl.signing_digest(obj).hex()


def _pol_sha(pol: dict[str, Any]) -> str:
    norm = {"m": int(pol["m"]), "pks": sorted(pol["pks"])}
    return sl.sha256(sl.jcs_encode(norm)).hex()


def _make_role_closure_journal(
    jid_label: str,
    name: str,
    reg: dict[str, Any],
    pol: dict[str, Any],
    cutoff_h: int,
    now_ts: int,
) -> dict[str, Any]:
    return {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [
            {
                "body": {
                    "cause": "CRED_ISSUER_CLOSED",
                    "observed_at": now_ts,
                    "observed_height": cutoff_h,
                    "subject": {
                        "cutoff_height": cutoff_h,
                        "name": name,
                        "policy_sha256": _pol_sha(pol),
                        "registration": copy.deepcopy(reg),
                        "role": "grant",
                        "subject_kind": "role",
                    },
                },
                "kind": "closure",
            }
        ],
        "journal_id": _h32(jid_label),
    }


def _reanchor_mail_grant(fx: dict[str, Any], gp: dict[str, Any]) -> tuple[dict[str, Any], str, str]:
    g_env = sl.sign_envelope(gp, [fx["_keys"]["alice_gr"]["sk"]])
    gid = sl.object_id(gp)
    itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx["chain"]["txs"][itx]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(g_env)).hex()
    fx["bundle"]["grants"] = [g_env]
    inv_p = copy.deepcopy(fx["invocation"]["payload"])
    inv_p["proof_path"] = [{"grant_id": gid, "issuance_txid": itx}]
    fx["invocation"] = sl.sign_envelope(inv_p, [fx["_keys"]["agent_req"]["sk"]])
    return g_env, gid, itx


def _mk_contract_with_fw_fx(
    tag: str,
    *,
    fw_cfg_sha: str | None = None,
    c_cfg_sha: str | None = None,
    fw_clause: dict[str, Any] | None = None,
    with_fw_anchor: bool = False,
    with_c_anchor: bool = False,
    fw_anchor_bad_wit: bool = False,
    c_anchor_bad_wit: bool = False,
) -> dict[str, Any]:
    """Build a valid contract + framework_contract invocation fixture."""
    fx = rm._contract_fx()
    now0 = int(fx["chain"]["now"])
    fw_seal_a = _kp(f"fws-a-{tag}")
    fw_seal_b = _kp(f"fws-b-{tag}")
    fw_seal_pol = {
        "keys": sl.canonical_branch_pair(fw_seal_a["comp"], fw_seal_b["comp"]),
        "kind": "branch",
        "template": "either_of_2",
    }
    fw_seal_tx = _h32(f"fw-seal-tx-{tag}")
    # D22-FIX-17: Confirm fw_seal_tx at height 749000 (MTP 1795218980 <= assent issued_at 1795219000)!
    fx["chain"]["txs"][fw_seal_tx] = {
        "block_time": 1795218980,
        "confirmed_height": 749000,
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(fw_seal_pol)}},
    }
    fw_obj: dict[str, Any] = {
        "clause_commitments": [_h32(f"fw-cc0-{tag}")],
        "contract_salt": _h32(f"fw-salt-{tag}"),
        "genesis": GENESIS_MAIN,
        "machine_clause_indices": [],
        "network": "main",
        "parties": copy.deepcopy(fx["bundle"]["contract"]["parties"]),
        "profile": "org.seallink/agent-session-v1",
        "seal": {"script_policy": fw_seal_pol, "txid": fw_seal_tx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": 775000, "not_before_height": 748500},
    }
    if fw_cfg_sha is not None:
        fw_obj["config_sha256"] = fw_cfg_sha
    fw_disclosed: dict[str, Any] = {}
    if fw_clause is not None:
        fw_csalt = _h32(f"fw-csalt-{tag}")
        fw_obj["clause_commitments"] = [sl.clause_commit(fw_csalt, fw_clause)]
        fw_obj["machine_clause_indices"] = [0]
        fw_disclosed["0"] = {"clause": fw_clause, "salt_hex": fw_csalt}
    fw_id = sl.object_id(fw_obj)
    fw_a1 = sl.sign_envelope(
        {
            "expires_at": now0 + 180000,
            "genesis": GENESIS_MAIN,
            "issued_at": 1795219000,
            "network": "main",
            "nonce": _h32(f"fwa1-{tag}"),
            "party_id": "client-1",
            "party_role": "client",
            "target_id": fw_id,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        },
        [fx["_keys"]["alice_gr"]["sk"]],
    )
    fw_a2 = sl.sign_envelope(
        {
            "expires_at": now0 + 180000,
            "genesis": GENESIS_MAIN,
            "issued_at": 1795219000,
            "network": "main",
            "nonce": _h32(f"fwa2-{tag}"),
            "party_id": "worker-1",
            "party_role": "worker",
            "target_id": fw_id,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        },
        [fx["_keys"]["agent_req"]["sk"]],
    )

    c_obj = copy.deepcopy(fx["bundle"]["contract"])
    c_obj["framework_id"] = fw_id
    if c_cfg_sha is not None:
        c_obj["config_sha256"] = c_cfg_sha
    cid = sl.object_id(c_obj)
    c_a1 = sl.sign_envelope(
        {**fx["bundle"]["contract_assents"][0]["payload"], "nonce": _h32(f"ca1-{tag}"), "target_id": cid},
        [fx["_keys"]["alice_gr"]["sk"]],
    )
    c_a2 = sl.sign_envelope(
        {**fx["bundle"]["contract_assents"][1]["payload"], "nonce": _h32(f"ca2-{tag}"), "target_id": cid},
        [fx["_keys"]["agent_req"]["sk"]],
    )

    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["contract_id"] = cid
    g_env, gid, itx = _reanchor_mail_grant(fx, gp)
    inv_p = copy.deepcopy(fx["invocation"]["payload"])
    if c_cfg_sha is not None:
        inv_p["arguments"]["config_sha256"] = c_cfg_sha
        fx["executor_cfg"]["runtime_config_sha256"] = c_cfg_sha
    inv_p["proof_path"] = [{"grant_id": gid, "issuance_txid": itx}]
    fx["invocation"] = sl.sign_envelope(inv_p, [fx["_keys"]["agent_req"]["sk"]])

    fx["bundle"]["contract"] = c_obj
    fx["bundle"]["contract_assents"] = [c_a1, c_a2]
    fx["bundle"]["framework_contract"] = fw_obj
    fx["bundle"]["framework_assents"] = [fw_a1, fw_a2]
    # D22-FIX-17: Attach fresh confirmed 0x01 assent anchors for BOTH contract and framework assents!
    rm.attach_assent_anchors(fx["chain"], fx["bundle"], [c_a1, c_a2], anchor_height=749450, tag=f"mc6-ca-{tag}")
    rm.attach_assent_anchors(fx["chain"], fx["bundle"], [fw_a1, fw_a2], anchor_height=749440, anchor_key="framework_assent_anchors", tag=f"mc6-fa-{tag}")
    if fw_disclosed:
        fx["bundle"]["framework_disclosed_clauses"] = fw_disclosed

    bad_wit_txids: list[str] = []
    if with_fw_anchor:
        fw_atx = _h32(f"fw-atx-{tag}")
        f_pol = {"kind": "key", "pk": _kp(f"fwa-fund-{tag}")["comp"]}
        f_ftx = _h32(f"fw-aftx-{tag}")
        fx["chain"]["txs"][f_ftx] = {"confirmed_height": 749300, "outputs": {"0": {"script_pubkey_hex": _spk_hex(f_pol)}}}
        inp_fw = rm.make_policy_input(f_ftx, 0, f_pol)
        if fw_anchor_bad_wit:
            inp_fw["script_sig_hex"] = "0101"
            bad_wit_txids.append(fw_atx)
        fx["chain"]["txs"][fw_atx] = {
            "block_time": 1795219440,
            "confirmed_height": 749450,
            "inputs": [inp_fw],
            "opreturn_hex": sl.encode_opreturn(0x07, fw_id).hex(),
            "outputs": {},
        }
        fx["bundle"]["framework_anchor_txid"] = fw_atx
    if with_c_anchor:
        c_atx = _h32(f"c-atx-{tag}")
        c_pol = {"kind": "key", "pk": _kp(f"ca-fund-{tag}")["comp"]}
        c_ftx = _h32(f"c-aftx-{tag}")
        fx["chain"]["txs"][c_ftx] = {"confirmed_height": 749310, "outputs": {"0": {"script_pubkey_hex": _spk_hex(c_pol)}}}
        inp_c = rm.make_policy_input(c_ftx, 0, c_pol)
        if c_anchor_bad_wit:
            inp_c["script_sig_hex"] = "0101"
            bad_wit_txids.append(c_atx)
        fx["chain"]["txs"][c_atx] = {
            "block_time": 1795219450,
            "confirmed_height": 749460,
            "inputs": [inp_c],
            "opreturn_hex": sl.encode_opreturn(0x07, cid).hex(),
            "outputs": {},
        }
        fx["bundle"]["contract_anchor_txid"] = c_atx
    if bad_wit_txids:
        fx["_preserve_bad_witness_txids"] = bad_wit_txids
    return fx


def _mk_mig_fx(tag: str, *, now_base: int) -> dict[str, Any]:
    """Build a valid activate-mode migration fixture (returns dict with helper keys prefixed by _)."""
    fx_m = rm._base_invocation_fixture()
    src_own, dst_own = _kp(f"mig-so-{tag}"), _kp(f"mig-do-{tag}")
    src_pol, dst_pol = {"kind": "key", "pk": src_own["comp"]}, {"kind": "key", "pk": dst_own["comp"]}
    src_reg, dst_reg = {"txid": _h32(f"mig-sr-{tag}"), "vout": 0}, {"txid": _h32(f"mig-dr-{tag}"), "vout": 0}
    src_rk, dst_rk = _kp(f"mig-srk-{tag}"), _kp(f"mig-drk-{tag}")
    src_pin = {"name": f"id/msrc-{tag}", "owner_policy": src_pol, "registration": src_reg}
    dst_pin = {"name": f"id/mdst-{tag}", "owner_policy": dst_pol, "registration": dst_reg}
    h_pin = {"name": "id/alice", "owner_policy": fx_m["_alice_owner_pol"], "registration": fx_m["_alice_reg"]}
    src_man = {
        "network": "main",
        "owner": src_pin["name"],
        "seq": 1,
        "service": {"actions": ["mail/read"], "endpoint": "https://src.example.org", "receipt_key": src_rk["xonly"], "service_type": "mail"},
        "type": "seallink-manifest/1",
    }
    dst_man = {
        "network": "main",
        "owner": dst_pin["name"],
        "seq": 1,
        "service": {"actions": ["mail/read"], "endpoint": "https://dst.example.org", "receipt_key": dst_rk["xonly"], "service_type": "mail"},
        "type": "seallink-manifest/1",
    }
    al_man = {
        "network": "main",
        "owner": "id/alice",
        "providers": [{"label": "work", "provider": dst_pin, "service_type": "mail"}],
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    ch_m = copy.deepcopy(fx_m["chain"])
    ch_m["names"][src_pin["name"]] = sv.make_name_history(
        src_pin["name"], src_reg, src_pol, {"m": {"h": sl.content_addr(src_man), "s": 1}}, first_height=748000, update_height=749000
    )
    ch_m["names"][dst_pin["name"]] = sv.make_name_history(
        dst_pin["name"], dst_reg, dst_pol, {"m": {"h": sl.content_addr(dst_man), "s": 1}}, first_height=748000, update_height=749000
    )
    ch_m["names"]["id/alice"] = sv.make_name_history(
        "id/alice",
        fx_m["_alice_reg"],
        fx_m["_alice_owner_pol"],
        {"link": {"grant": fx_m["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(al_man), "s": 1}},
        first_height=748000,
        update_height=749000,
    )
    mid = _h32(f"mig-id-{tag}")
    inv_obj = {
        "holder_name": "id/alice",
        "items": [{"media_type": "message/rfc822", "path": "mail/m1.eml", "sha256": _h32(f"mig-i1-{tag}"), "size_bytes": "12"}],
        "label": "work",
        "migration_id": mid,
        "service_type": "mail",
    }
    inv_sha = sl.sha256(sl.jcs_encode(inv_obj)).hex()
    jc_m = _h32(f"mig-jc-{tag}")
    mp = {
        "dest_executor": dst_pin,
        "genesis": GENESIS_MAIN,
        "holder": h_pin,
        "inventory_sha256": inv_sha,
        "issued_at": now_base - 10,
        "journal_commitment": jc_m,
        "journal_pos": 10,
        "label": "work",
        "migration_id": mid,
        "network": "main",
        "outstanding_exposure": [],
        "service_type": "mail",
        "source_executor": src_pin,
        "type": "seallink-migration/1",
    }
    menv = sl.sign_envelope(mp, [src_rk["sk"]])
    f_stmt_p = {
        "genesis": GENESIS_MAIN,
        "issuer": src_pin,
        "network": "main",
        "not_after": now_base + 600,
        "not_before": now_base - 10,
        "seq": 1,
        "statement_kind": "migration-fence",
        "subject": {
            "dest_executor": dst_pin,
            "holder": h_pin,
            "inventory_sha256": inv_sha,
            "migration_id": mid,
            "predecessor_grant_seals": [],
            "source_journal_commitment": jc_m,
            "source_journal_pos": 10,
        },
        "type": "seallink-statement/1",
    }
    f_stmt = sl.sign_envelope(f_stmt_p, [src_rk["sk"]])
    h_assent_p = {
        "expires_at": now_base + 600,
        "genesis": GENESIS_MAIN,
        "issued_at": now_base - 10,
        "network": "main",
        "nonce": _h32(f"mig-ha-{tag}"),
        "party_id": "holder-1",
        "party_name": "id/alice",
        "party_role": "holder",
        "target_id": sl.object_id(mp),
        "target_type": "seallink-migration/1",
        "type": "seallink-assent/1",
    }
    h_assent = sl.sign_envelope(h_assent_p, [fx_m["_keys"]["alice_gr"]["sk"]])
    acc_stmt_p = {
        "genesis": GENESIS_MAIN,
        "issuer": dst_pin,
        "network": "main",
        "not_after": now_base + 600,
        "not_before": now_base - 10,
        "seq": 1,
        "statement_kind": "migration-accept",
        "subject": {"fencing_statement_id": sl.object_id(f_stmt_p), "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "source_executor": src_pin},
        "type": "seallink-statement/1",
    }
    acc_stmt = sl.sign_envelope(acc_stmt_p, [dst_rk["sk"]])
    return {
        "_al_man": al_man,
        "_alice_gr": fx_m["_keys"]["alice_gr"],
        "_alice_pol": fx_m["_alice_owner_pol"],
        "_alice_reg": fx_m["_alice_reg"],
        "_dst_man": dst_man,
        "_dst_pin": dst_pin,
        "_dst_rk": dst_rk,
        "_f_stmt_p": f_stmt_p,
        "_h_assent_p": h_assent_p,
        "_h_pin": h_pin,
        "_mp": mp,
        "_src_man": src_man,
        "_src_pin": src_pin,
        "_src_rk": src_rk,
        "chain": ch_m,
        "dest_accept_stmt": acc_stmt,
        "export_bundle": {"fencing_statement": f_stmt, "inventory": inv_obj, "source_journal_commitment": jc_m, "source_journal_pos": 10},
        "holder_assent": h_assent,
        "journal": {"journal_id": _h32(f"mig-j-{tag}")},
        "local_executor_pin": dst_pin,
        "manifests": {sl.content_addr(src_man): src_man, sl.content_addr(dst_man): dst_man, sl.content_addr(al_man): al_man},
        "migration": menv,
        "mode": "activate",
    }


def _mk_fed_fx(tag: str) -> dict[str, Any]:
    """Build a valid federated screening fixture."""
    fx_f = rm._base_invocation_fixture()
    pb_own = _kp(f"fed-pb-own-{tag}")
    pb_pol = {"kind": "key", "pk": pb_own["comp"]}
    pb_reg = {"txid": _h32(f"fed-pb-reg-{tag}"), "vout": 0}
    pb_gr = _kp(f"fed-pb-gr-{tag}")
    fx_f["chain"]["names"]["id/peer-b"] = sv.make_name_history(
        "id/peer-b", pb_reg, pb_pol, {"link": {"grant": pb_gr["xonly"]}}, first_height=748000, update_height=749000
    )
    gp_f = copy.deepcopy(fx_f["bundle"]["grants"][0]["payload"])
    gp_f["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mail/read", "unit": "count", "window": "term"}]
    gp_f["recipient"] = {"mode": "name", "name": "id/peer-b", "owner_policy": pb_pol, "registration": pb_reg}
    g_f = sl.sign_envelope(gp_f, [fx_f["_keys"]["alice_gr"]["sk"]])
    itx_f = fx_f["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_f["chain"]["txs"][itx_f]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(g_f)).hex()
    return {
        "_alice_gr": fx_f["_keys"]["alice_gr"],
        "_alice_pol": fx_f["_alice_owner_pol"],
        "_alice_reg": fx_f["_alice_reg"],
        "_gp": gp_f,
        "_itx": itx_f,
        "_pb_gr": pb_gr,
        "_pb_pol": pb_pol,
        "_pb_reg": pb_reg,
        "chain": fx_f["chain"],
        "grant": g_f,
        "journal": {"journal_id": _h32(f"fed-j-{tag}")},
        "peer_ctx": {"issuance_txid": itx_f, "peer_id": "id/peer-b", "phase": "screening"},
        "policy": {
            "local_executor_key": gp_f["executor"]["key"],
            "local_executor_name": gp_f["executor"]["name"],
            "trust_root_pin": {"name": "id/alice", "owner_policy": fx_f["_alice_owner_pol"], "registration": fx_f["_alice_reg"]},
            "trusted_peers": ["id/peer-b"],
        },
    }


def _mk_emancipated_leo_origin(
    tag: str,
    *,
    extra_link: dict[str, Any] | None = None,
    manifest_obj: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an emancipated autonomous origin fixture (`id/child-leo`) with custom link/manifest."""
    of = rm._base_origin_fixture()
    subj_new_own = _kp(f"leo-adult-own-{tag}")
    subj_new_pol = {"kind": "key", "pk": subj_new_own["comp"]}
    stat_pol = of["origin_bundle"]["origin"]["payload"]["status_seal"]["script_policy"]
    cap_ok_p = {
        "basis_sha256": _h32(f"cap-basis-{tag}"),
        "genesis": GENESIS_MAIN,
        "issued_at": 1795220000,
        "issuer": of["origin_bundle"]["origin"]["payload"]["issuer"],
        "network": "main",
        "next_status_policy": stat_pol,
        "next_status_vout": 0,
        "origin_id": of["_origin_id"],
        "status_prev_outpoint": {"txid": rm._h32("ostat-tx"), "vout": 0},
        "subject_new_owner_policy": subj_new_pol,
        "type": "seallink-capacity/1",
    }
    cap_ok = sl.sign_envelope(cap_ok_p, [of["_keys"]["reg_cred"]["sk"]])
    cap_ok_tx = _h32(f"cap-ok-tx-{tag}")
    of["chain"]["txs"][rm._h32("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = cap_ok_tx
    of["chain"]["txs"][cap_ok_tx] = {
        "confirmed_height": 750050,
        "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_ok)).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(stat_pol)}},
    }
    of["origin_bundle"]["capacity_record"] = cap_ok
    leo_upds = of["chain"]["names"]["id/child-leo"]["updates"]
    prev_u = leo_upds[-1]
    new_spk, _ = sl.compile_script_policy(subj_new_pol)
    val_obj: dict[str, Any] = {"link": {"origin": of["_origin_id"], **(extra_link or {})}}
    if manifest_obj is not None:
        val_obj["m"] = {"h": sl.content_addr(manifest_obj), "s": manifest_obj["seq"]}
    val_b = sl.jcs_encode(val_obj)
    xfer_tx = _h32(f"leo-xfer-{tag}")
    leo_upds.append(
        {
            "confirmed_height": 750060,
            "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", new_spk, name=b"id/child-leo", value=val_b).hex(),
            "owner_policy": subj_new_pol,
            "prev_input": {"sighash_bytes": [0x01], "txid": prev_u["txid"], "vout": prev_u["vout"], "witness_policy": prev_u["owner_policy"]},
            "txid": xfer_tx,
            "vout": 0,
        }
    )
    leo_upds.append(
        {
            "confirmed_height": 750070,
            "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", new_spk, name=b"id/child-leo", value=val_b).hex(),
            "owner_policy": subj_new_pol,
            "prev_input": {"sighash_bytes": [0x01], "txid": xfer_tx, "vout": 0, "witness_policy": subj_new_pol},
            "txid": _h32(f"leo-adult-upd-{tag}"),
            "vout": 0,
        }
    )
    leo_reg = of["origin_bundle"]["name_binding"]["registration"]
    leo_pin = {"name": "id/child-leo", "owner_policy": subj_new_pol, "registration": leo_reg}
    return {"chain": of["chain"], "leo_pin": leo_pin, "origin_bundle": of["origin_bundle"], "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"]}


def add_cases(add: Callable[..., None]) -> None:
    """Register all Cluster C6 conformance vectors (prefixed with `d19-mc6-`)."""
    fx0 = rm._base_invocation_fixture()
    now0 = int(fx0["chain"]["now"])
    tip0 = int(fx0["chain"]["tip_height"])

    # =========================================================================
    # SECTION 1: verify_termination & _verify_0x08_spend (13 sites)
    # =========================================================================
    cfx_t = rm._contract_fx()
    c_t0 = copy.deepcopy(cfx_t["bundle"]["contract"])
    t_base_p = {
        "contract_id": sl.object_id(c_t0),
        "genesis": GENESIS_MAIN,
        "issued_at": now0,
        "network": "main",
        "reason": "mutual",
        "termination_branch": "either_party",
        "type": "seallink-termination/1",
    }

    # 1.1 verify_termination L11540 (or->and: tp["network"] != pinned_network while cb_err is None & tp.genesis == pinned_genesis)
    t_badnet = sl.sign_envelope({**t_base_p, "network": "regtest"}, [cfx_t["_keys"]["alice_gr"]["sk"]])
    add(
        "d19-mc6-term-tp-network-mismatch-refuse",
        ["SL-CONT-005"],
        "termination",
        {"chain": cfx_t["chain"], "contract": c_t0, "termination": t_badnet},
        "REFUSE",
        "CHAIN_MISMATCH",
        "Cluster C6 (verify_termination L11540): Termination payload network mismatch refuses CHAIN_MISMATCH even when chain & contract match mainnet.",
    )

    # 1.2 verify_termination L11543 (or->and: c_res["genesis"] != pinned_genesis while c_res.network == main)
    c_badgen = {**c_t0, "genesis": _h32("term-wrong-cgen")}
    t_cbadgen = sl.sign_envelope({**t_base_p, "contract_id": sl.object_id(c_badgen)}, [cfx_t["_keys"]["alice_gr"]["sk"]])
    add(
        "d19-mc6-term-contract-genesis-mismatch-refuse",
        ["SL-CONT-005"],
        "termination",
        {"chain": cfx_t["chain"], "contract": c_badgen, "termination": t_cbadgen},
        "REFUSE",
        "CHAIN_MISMATCH",
        "Cluster C6 (verify_termination L11543): Contract genesis mismatch on mainnet refuses CHAIN_MISMATCH.",
    )

    # 1.3 _verify_0x08_spend: L11576 (CONTRACT_SEAL_MISSING), L11578 (CHAIN_TX_CONSTRUCTION),
    #     L11580 (spent_by_txid mismatch -> CHAIN_FRAME_INVALID), L11583 (bad 0x08 opreturn -> CHAIN_FRAME_INVALID),
    #     L11585 (stx does not spend c_seal -> CHAIN_FRAME_INVALID)
    t_good08 = sl.sign_envelope(t_base_p, [cfx_t["_keys"]["alice_gr"]["sk"]])
    t_good08_dig = sl.signing_digest(t_base_p).hex()
    c_seal08 = c_t0["seal"]

    # Helper creating a valid 0x08 spend chain
    def _mk_0x08_chain(tag: str) -> tuple[dict[str, Any], str]:
        ch = copy.deepcopy(cfx_t["chain"])
        stx_id = _h32(f"t08-sp-{tag}")
        ch["txs"][c_seal08["txid"]]["outputs"][str(c_seal08["vout"])]["spent_by_txid"] = stx_id
        ch["txs"][stx_id] = {
            "block_hash": _h32(f"t08-bh-{tag}"),
            "confirmed_height": tip0 - 1,
            "inputs": [rm.make_policy_input(c_seal08["txid"], c_seal08["vout"], c_seal08["script_policy"])],
            "opreturn_hex": sl.encode_opreturn(0x08, t_good08_dig).hex(),
            "outputs": {},
        }
        return ch, stx_id

    # L11576: CONTRACT_SEAL_MISSING (seal tx unconfirmed -> c_h is None! Keep stx_miss in mempool too so no confirmed tx spends a mempool parent!)
    ch_08_miss, stx_miss = _mk_0x08_chain("miss")
    ch_08_miss["txs"][c_seal08["txid"]].pop("confirmed_height", None)
    ch_08_miss["txs"][c_seal08["txid"]].pop("block_hash", None)
    ch_08_miss["txs"][c_seal08["txid"]]["in_mempool"] = True
    ch_08_miss["txs"][stx_miss].pop("confirmed_height", None)
    ch_08_miss["txs"][stx_miss].pop("block_hash", None)
    ch_08_miss["txs"][stx_miss]["in_mempool"] = True
    add(
        "d19-mc6-term-0x08-seal-missing-refuse",
        ["SL-CONT-005"],
        "termination",
        {"chain": ch_08_miss, "contract": c_t0, "spend_txid": stx_miss, "termination": t_good08},
        "REFUSE",
        "CONTRACT_SEAL_MISSING",
        "Cluster C6 (_verify_0x08_spend L11576): Unconfirmed contract seal tx refuses CONTRACT_SEAL_MISSING.",
    )

    # L11578: CHAIN_TX_CONSTRUCTION (c_tx fails Witness Profile W)
    ch_08_badw, stx_badw = _mk_0x08_chain("badw")
    ftx_08w = _h32("t08-ftx-badw")
    fpol_08w = {"kind": "key", "pk": _kp("t08-fw")["comp"]}
    ch_08_badw["txs"][ftx_08w] = {"confirmed_height": 748900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(fpol_08w)}}}
    bad_inp_08w = rm.make_policy_input(ftx_08w, 0, fpol_08w)
    bad_inp_08w["script_sig_hex"] = "0101"
    ch_08_badw["txs"][c_seal08["txid"]]["inputs"] = [bad_inp_08w]
    add(
        "d19-mc6-term-0x08-seal-tx-bad-witness-w-refuse",
        ["SL-CONT-005", "SL-LDGR-005"],
        "termination",
        {
            "_preserve_bad_witness_txids": [c_seal08["txid"]],
            "chain": ch_08_badw,
            "contract": c_t0,
            "spend_txid": stx_badw,
            "termination": t_good08,
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Cluster C6 (_verify_0x08_spend L11578): Contract seal creation tx violating Witness Profile W refuses CHAIN_TX_CONSTRUCTION.",
    )

    # L11580: CHAIN_FRAME_INVALID (c_out.spent_by_txid != spend_txid, physically coherent with real other-spender-08!)
    ch_08_spby, stx_spby = _mk_0x08_chain("spby")
    _other_sp08 = _h32("other-spender-08")
    _unrel_08_pol = {"kind": "key", "pk": _kp("t08-unrel-sp")["comp"]}
    _unrel_08_ftx = _h32("t08-unrel-ftx")
    ch_08_spby["txs"][_unrel_08_ftx] = {"confirmed_height": 749400, "outputs": {"0": {"script_pubkey_hex": _spk_hex(_unrel_08_pol), "spent_by_txid": stx_spby}}}
    ch_08_spby["txs"][stx_spby]["inputs"] = [rm.make_policy_input(_unrel_08_ftx, 0, _unrel_08_pol)]
    ch_08_spby["txs"][c_seal08["txid"]]["outputs"][str(c_seal08["vout"])]["spent_by_txid"] = _other_sp08
    ch_08_spby["txs"][_other_sp08] = {
        "confirmed_height": tip0 - 1,
        "inputs": [rm.make_policy_input(c_seal08["txid"], c_seal08["vout"], c_seal08["script_policy"])],
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(_unrel_08_pol), "value_sat": 990000}},
    }
    add(
        "d19-mc6-term-0x08-spent-by-mismatch-refuse",
        ["SL-CONT-005"],
        "termination",
        {"chain": ch_08_spby, "contract": c_t0, "spend_txid": stx_spby, "termination": t_good08},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "Cluster C6 (_verify_0x08_spend L11580): Contract seal output spent_by_txid != spend_txid refuses CHAIN_FRAME_INVALID.",
    )

    # L11583: CHAIN_FRAME_INVALID (0x08 OP_RETURN commitment mismatch while spent_by_txid matches)
    ch_08_op, stx_op = _mk_0x08_chain("badop")
    ch_08_op["txs"][stx_op]["opreturn_hex"] = sl.encode_opreturn(0x08, _h32("wrong-08-commit")).hex()
    add(
        "d19-mc6-term-0x08-opreturn-mismatch-refuse",
        ["SL-CONT-005"],
        "termination",
        {"chain": ch_08_op, "contract": c_t0, "spend_txid": stx_op, "termination": t_good08},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "Cluster C6 (_verify_0x08_spend L11583): 0x08 spend tx with wrong commitment while spent_by_txid matches refuses CHAIN_FRAME_INVALID.",
    )

    # L11585: CHAIN_FRAME_INVALID (stx has valid 0x08 OP_RETURN & spent_by_txid, but inputs[] does not spend c_seal)
    ch_08_nosp, stx_nosp = _mk_0x08_chain("nosp")
    unrel_tx = _h32("t08-unrel-tx")
    unrel_pol = {"kind": "key", "pk": _kp("t08-unrel")["comp"]}
    ch_08_nosp["txs"][unrel_tx] = {"confirmed_height": 749400, "outputs": {"0": {"script_pubkey_hex": _spk_hex(unrel_pol)}}}
    ch_08_nosp["txs"][stx_nosp]["inputs"] = [rm.make_policy_input(unrel_tx, 0, unrel_pol)]
    add(
        "d19-mc6-term-0x08-input-not-spending-seal-refuse",
        ["SL-CONT-005"],
        "termination",
        {"_preserve_blocks_integrity": True, "chain": ch_08_nosp, "contract": c_t0, "spend_txid": stx_nosp, "termination": t_good08},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "SPEC-05 §3.2: 0x08 spend tx not spending contract seal outpoint refuses CHAIN_FRAME_INVALID.",
        allow_malformed_chain=True,
    )

    # 1.4 verify_termination L11691 (>=->>) & L11692 (CRED_ISSUER_CLOSED RR + WC): exact cutoff_height == tip_height
    c_tcl = copy.deepcopy(c_t0)
    c_tcl["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": cfx_t["_alice_owner_pol"], "registration": cfx_t["_alice_reg"]}
    t_tcl = sl.sign_envelope({**t_base_p, "contract_id": sl.object_id(c_tcl)}, [cfx_t["_keys"]["alice_gr"]["sk"]])
    j_tcl = _make_role_closure_journal(
        "term-cl-j",
        "id/alice",
        cfx_t["_alice_reg"],
        {"m": 1, "pks": [cfx_t["_keys"]["alice_gr"]["xonly"]]},
        tip0,
        now0,
    )
    add(
        "d19-mc6-term-role-closure-exact-cutoff-refuse",
        ["SL-CONT-005", "SL-CONT-009"],
        "termination",
        {"chain": cfx_t["chain"], "contract": c_tcl, "journal": j_tcl, "termination": t_tcl},
        "REFUSE",
        "CRED_ISSUER_CLOSED",
        "Cluster C6 (verify_termination L11691/L11692): Durable CRED_ISSUER_CLOSED role closure at exact tip_height == cutoff_height refuses CRED_ISSUER_CLOSED.",
    )

    # =========================================================================
    # SECTION 2: verify_cert_entry_proof (3 sites: L11743, L11744, L11745)
    # =========================================================================
    al_np = {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]}
    cert_stmt_p = {
        "genesis": GENESIS_MAIN,
        "issuer": al_np,
        "network": "main",
        "not_after": now0 + 3600,
        "not_before": now0 - 60,
        "seq": 1,
        "statement_kind": "identity-link",
        "subject": {"peer": al_np, "relation": "contact"},
        "type": "seallink-statement/1",
    }
    cert_stmt = sl.sign_envelope(cert_stmt_p, [fx0["_keys"]["alice_gr"]["sk"]])
    cert_stmt_id = sl.object_id(cert_stmt_p)
    cert_stmt_ca = sl.content_addr(cert_stmt)
    for lbl_cp, entry_ovr in [
        ("bad-stmt-id", {"statement_id": _h32("cp-wrong-sid")}),
        ("bad-stmt-ca", {"statement_content_addr": _h32("cp-wrong-ca")}),
        ("bad-seq", {"seq": 2}),
    ]:
        ch_cp = copy.deepcopy(fx0["chain"])
        ce_item = {
            "network": "main",
            "owner": "id/alice",
            "salt": _h32(f"cp-salt-{lbl_cp}"),
            "seq": 1,
            "statement_content_addr": cert_stmt_ca,
            "statement_id": cert_stmt_id,
            "statement_kind": "identity-link",
            "type": "seallink-cert-entry/1",
            **entry_ovr,
        }
        c_root, c_pfs_map = sl.build_salted_set_merkle(
            [ce_item], depth=sl.FIXED_CERT_SET_PROOF_STEPS, mask_seed=sl.sha256(f"mc6-cp-mask-{lbl_cp}".encode("utf-8"))
        )
        ch_head = {"merkle_root": c_root, "network": "main", "owner": "id/alice", "seq": 1, "set_kind": "certs", "type": "seallink-set-head/1"}
        c_pf_obj = {"entry": ce_item, "head": ch_head, "proof": c_pfs_map[sl.signing_digest(ce_item).hex()]}
        man_cp = rm.bind_sets_manifest(
            ch_cp,
            "id/alice",
            fx0["_alice_owner_pol"],
            fx0["_alice_reg"],
            extra_link={"grant": fx0["_keys"]["alice_gr"]["xonly"]},
            extra_sets={"certs": {"seq": 1, "sha256": sl.content_addr(ch_head)}},
        )
        add(
            f"d19-mc6-cert-proof-{lbl_cp}-refuse",
            ["SL-IDEN-005"],
            "cert_entry_proof",
            {
                "cert_proof": c_pf_obj,
                "chain": ch_cp,
                "owner_manifest": man_cp,
                "statement": cert_stmt,
            },
            "REFUSE",
            "MANIFEST_MISMATCH",
            f"Cluster C6 (verify_cert_entry_proof L11743-L11745): CertEntryProof entry mismatch ({lbl_cp}) refuses MANIFEST_MISMATCH.",
        )

    # =========================================================================
    # SECTION 3: verify_statement (killable sites: L11860, L11893, L11946 c0=67,
    #            L11972, L12074/12075, L12104 x2, L12119, L12130 x2)
    # =========================================================================
    # 3.1 L11860 (or->and: sp.network != main while cb_err is None & sp.genesis == GENESIS_MAIN)
    st_badnet = sl.sign_envelope({**cert_stmt_p, "network": "regtest"}, [fx0["_keys"]["alice_gr"]["sk"]])
    add(
        "d19-mc6-stmt-network-mismatch-refuse",
        ["SL-IDEN-005"],
        "statement",
        {"chain": fx0["chain"], "statement": st_badnet},
        "REFUSE",
        "CHAIN_MISMATCH",
        "Cluster C6 (verify_statement L11860): Statement network != pinned_network refuses CHAIN_MISMATCH.",
    )

    # 3.2 L11893 (NAME_OWNER_MISMATCH RR + WC: trust_root_pin mismatch)
    other_pin = {"name": "id/other-tr", "owner_policy": {"kind": "key", "pk": _kp("st-other-tr")["comp"]}, "registration": {"txid": _h32("st-other-reg"), "vout": 0}}
    add(
        "d19-mc6-stmt-trust-root-pin-mismatch-refuse",
        ["SL-IDEN-005"],
        "statement",
        {"chain": fx0["chain"], "statement": cert_stmt, "trust_root_pin": other_pin},
        "REFUSE",
        "NAME_OWNER_MISMATCH",
        "Cluster C6 (verify_statement L11893): Statement issuer != trust_root_pin refuses NAME_OWNER_MISMATCH.",
    )

    # 3.3 L11946 c0=67 (or->and: expected_policy.rp_id != eff_rp while eff_rp is valid & expected_hosts matches signature origin)
    f2_sk_st = sl.deterministic_p256_privkey("mc6-st-f2")
    f2_pk_st = sl.p256_compressed_pubkey(f2_sk_st)
    st_f2 = sl.sign_envelope(
        cert_stmt_p,
        [f2_sk_st],
        alg="fido2-es256",
        rp_id="example.org",
        origin="https://example.org",
        fido2_flags=0x05,
    )
    add(
        "d19-mc6-stmt-expected-pol-fido2-rpid-mismatch-refuse",
        ["SL-WIRE-013"],
        "statement",
        {
            "chain": fx0["chain"],
            "expected_hosts": ["example.org"],
            "expected_policy": {"alg": "fido2-es256", "m": 1, "pks": [f2_pk_st], "rp_id": "example.org"},
            "expected_rp_id": "other.example.org",
            "statement": st_f2,
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "Cluster C6 (verify_statement L11946 c0=67): expected_policy.rp_id != valid expected_rp_id refuses WIRE_SIGNATURE even when expected_hosts matches.",
        module="webauthn-fido2",
    )

    # 3.4 L11972 (or->and: len(sig_pol.pks) != 1 while sig_pol.m == 1 on device_proof branch; pks[0] is enrolled device!)
    dk_a, dk_b = _kp("st-dev-a"), _kp("st-dev-b")
    dev_pair = sorted([(dk_a["xonly"], dk_a["sk"]), (dk_b["xonly"], dk_b["sk"])], key=lambda t: t[0])
    ch_d12 = copy.deepcopy(fx0["chain"])
    d_seal_tx = _h32("st-dev-seal")
    d_seal_pol = {"kind": "key", "pk": _kp("st-dev-sp")["comp"]}
    ch_d12["txs"][d_seal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(d_seal_pol)}}}
    dh_12, dpfs_12 = rm.make_salted_device_set(
        "id/alice",
        [{"ceiling": 1, "key": dev_pair[0][0], "label": "dev0", "seal": {"script_policy": d_seal_pol, "txid": d_seal_tx, "vout": 0}}],
        salt_prefix="mc6-dev12",
    )
    man_d12 = rm.bind_sets_manifest(
        ch_d12,
        "id/alice",
        fx0["_alice_owner_pol"],
        fx0["_alice_reg"],
        device_head=dh_12,
        extra_link={"grant": fx0["_keys"]["alice_gr"]["xonly"]},
    )
    st_dev_1of2 = sl.sign_envelope(cert_stmt_p, [dev_pair[0][1]], policy_pks=[dev_pair[0][0], dev_pair[1][0]], m=1)
    add(
        "d19-mc6-stmt-device-1of2-multisig-refuse",
        ["SL-IDEN-008"],
        "statement",
        {"chain": ch_d12, "device_proof": dpfs_12[0], "owner_manifest": man_d12, "statement": st_dev_1of2, "trust_root_pin": {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]}},
        "REFUSE",
        "DEVICE_UNAUTHORIZED",
        "Cluster C6 (verify_statement L11972): Device-signed statement using 1-of-2 policy (m==1, len(pks)==2) refuses DEVICE_UNAUTHORIZED.",
    )

    # 3.5 L12074 (>=->>) + L12075 (CRED_ISSUER_CLOSED RR + WC): exact tip_height == cutoff_height
    j_st_cl = _make_role_closure_journal(
        "stmt-cl-j",
        "id/alice",
        fx0["_alice_reg"],
        {"m": 1, "pks": [fx0["_keys"]["alice_gr"]["xonly"]]},
        tip0,
        now0,
    )
    add(
        "d19-mc6-stmt-role-closure-exact-cutoff-refuse",
        ["SL-IDEN-005", "SL-CONT-009"],
        "statement",
        {"chain": fx0["chain"], "journal": j_st_cl, "statement": cert_stmt},
        "REFUSE",
        "CRED_ISSUER_CLOSED",
        "Cluster C6 (verify_statement L12074/L12075): Durable CRED_ISSUER_CLOSED role closure at exact tip_height == cutoff_height refuses CRED_ISSUER_CLOSED.",
    )

    # 3.6 L12104 (<-><= & and->or) + L12119 (>->>=): idempotent re-verify of exact same statement (seq == prev_sh.seq, same stmt_id, 0 journal writes!)
    add(
        "d19-mc6-stmt-idempotent-reverify-zero-writes-admit",
        ["SL-IDEN-005"],
        "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("stmt-idem-j")},
            "steps": [
                {"chain": fx0["chain"], "expect_entries_delta": 1, "kind": "statement", "label": "first-seq1", "statement": cert_stmt, "want_verdict": "ADMIT"},
                {"chain": fx0["chain"], "expect_entries_delta": 0, "kind": "statement", "label": "same-seq1-idem", "statement": cert_stmt, "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT",
        None,
        "Cluster C6 (verify_statement L12104/L12119): Idempotent re-verification of identical statement (seq == prev.seq, same stmt_id) admits with 0 journal writes.",
    )

    # 3.7 L12130 (>->>= & and->or): verify_statement(..., record_statement_head=False) via migration when f_stmt head already persisted -> 0 extra statement-head write!
    mig_sh = _mk_mig_fx("sh-idem", now_base=now0)
    f_stmt_pre = mig_sh["export_bundle"]["fencing_statement"]
    add(
        "d19-mc6-stmt-deferred-sh-idempotent-via-migration-admit",
        ["SL-IDEN-005", "SL-SERV-003"],
        "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("mig-sh-idem-j")},
            "steps": [
                # Step 1: verify f_stmt directly via statement (uses src receipt_key from manifests) -> persists manifest-head (src) + statement-head (seq=1) = 2 entries
                {
                    "chain": mig_sh["chain"],
                    "expect_entries_delta": 2,
                    "kind": "statement",
                    "label": "seed-fence-sh",
                    "manifests": mig_sh["manifests"],
                    "statement": f_stmt_pre,
                    "want_verdict": "ADMIT",
                },
                # Step 2: run migration; src manifest-head & f_stmt statement-head already at seq=1 -> must NOT write duplicate statement-head!
                # writes: 2 remaining manifest-heads (holder, dst) + 1 statement-head (dst accept) + 1 migration-applied = 4 entries!
                {
                    "chain": mig_sh["chain"],
                    "dest_accept_stmt": mig_sh["dest_accept_stmt"],
                    "expect_entries_delta": 4,
                    "export_bundle": mig_sh["export_bundle"],
                    "holder_assent": mig_sh["holder_assent"],
                    "kind": "migration",
                    "label": "mig-activate-no-dup-sh",
                    "local_executor_pin": mig_sh["local_executor_pin"],
                    "manifests": mig_sh["manifests"],
                    "migration": mig_sh["migration"],
                    "mode": "activate",
                    "want_verdict": "ADMIT",
                },
            ],
        },
        "ADMIT",
        None,
        "Cluster C6 (verify_statement L12130 >->>= & and->or): Deferred statement-head during migration skips duplicate write when fencing statement head is already at seq==prev.seq.",
        module="service-migration",
    )

    # =========================================================================
    # SECTION 4: _party_matches_actor (L12171, L12182) & _check_target_authority (L12246)
    # =========================================================================
    # 4.1 L12171 (and->or): contract party has signing_policy (no name_pin), grant issuer is alice with NO role_policy (wait: grant.schema requires role_policy on non-ward issuer? No! Wait: let's check -> if issuer has role_policy matching NEITHER party, wait: we need "role_policy" NOT in actor_pin! Does ward grant omit role_policy? YES! Look at grant.schema.json L34: ward issuer MUST NOT have role_policy!)
    # Wait: for ward grant, actor_origin_id is non-None; if party has NO ward_origin_id and NO name_pin and HAS signing_policy, L12171 is reached with "role_policy" NOT in actor_pin!
    of_pma = rm._base_origin_fixture()
    # Add revision-2 1-slot roster with 1-of-1 quorum for contract_assent so single active guardian satisfies ward grant!
    gp_pma_o = of_pma["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    dly_pma = gp_pma_o["appointment_delay_blocks"]
    vac_pma = gp_pma_o["roster_seal"]["script_policy"]
    gk_pma = _kp("pma1-gslot")
    pend_pma = {"delay_blocks": dly_pma, "keys": {"challenger": gp_pma_o["challenger_pk"], "disposer": gp_pma_o["disposer_pk"], "guardian": gk_pma["comp"]}, "kind": "branch", "template": "guardian_slot_pending"}
    act_pma = {"keys": sl.canonical_branch_pair(gp_pma_o["disposer_pk"], gk_pma["comp"]), "kind": "branch", "template": "either_of_2"}
    rost_pma_p = {
        "arbiter_pk": gp_pma_o["arbiter_pk"], "challenger_pk": gp_pma_o["challenger_pk"], "disposer_pk": gp_pma_o["disposer_pk"],
        "effective_delay_blocks": dly_pma, "genesis": GENESIS_MAIN, "issuer": of_pma["origin_bundle"]["origin"]["payload"]["issuer"],
        "network": "main", "next_roster_policy": vac_pma, "next_roster_vout": 0, "origin_id": of_pma["_origin_id"],
        "prev_revision": 1, "prev_roster_outpoint": {"txid": gp_pma_o["roster_seal"]["txid"], "vout": 0},
        "quorums": {k: {"den": 1, "min": 1, "num": 1} for k in gp_pma_o["quorums"]}, "revision": 2, "revision_size": 1,
        "slots": [{"action": "new_vacant", "new_vacant_policy": vac_pma, "new_vacant_vout": 1, "slot": 1}], "type": "seallink-guardian-roster/1",
    }
    rost_pma = sl.sign_envelope(rost_pma_p, [of_pma["_keys"]["reg_cred"]["sk"]])
    rtx_pma, dtx_pma, etx_pma = _h32("pma1-rtx"), _h32("pma1-dtx"), _h32("pma1-etx")
    g2_pma_p = {
        "activation_mode": "appointed", "active_policy": act_pma, "effective_delay_blocks": dly_pma,
        "genesis": GENESIS_MAIN, "guardian": of_pma["origin_bundle"]["guardian_records"][0]["payload"]["guardian"],
        "issuer": of_pma["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main", "origin_id": of_pma["_origin_id"],
        "pending_policy": pend_pma, "pending_vout": 0, "prev_outpoint": {"txid": rtx_pma, "vout": 1}, "revision": 2, "slot": 1,
        "term": {"mode": "indefinite"}, "type": "seallink-guardian/1",
    }
    g2_pma = sl.sign_envelope(g2_pma_p, [of_pma["_keys"]["reg_cred"]["sk"]])
    g2_pma_ass = sl.sign_envelope(
        {
            "expires_at": now0 + 180000, "genesis": GENESIS_MAIN, "issued_at": now0 - 100, "network": "main",
            "nonce": _h32("pma1-ga"), "party_id": "g-pma1", "party_name": "id/parent-a",
            "party_role": "guardian", "target_id": sl.object_id(g2_pma_p), "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        },
        [of_pma["_keys"]["g1_gr"]["sk"]],
    )
    tip_pma = of_pma["chain"]["tip_height"]
    ch_pma1 = copy.deepcopy(of_pma["chain"])
    ch_pma1["txs"][gp_pma_o["roster_seal"]["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx_pma
    ch_pma1["txs"][rtx_pma] = {"confirmed_height": tip_pma - 2 * dly_pma - 20, "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(rost_pma)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_pma)}, "1": {"script_pubkey_hex": _spk_hex(vac_pma), "spent_by_txid": dtx_pma}}}
    ch_pma1["txs"][dtx_pma] = {"block_time": now0 - 200, "confirmed_height": tip_pma - dly_pma - 5, "opreturn_hex": sl.encode_opreturn(0x0D, sl.content_addr(g2_pma)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(pend_pma), "spent_by_txid": etx_pma}}}
    ch_pma1["txs"][etx_pma] = {"block_time": now0 - 100, "confirmed_height": tip_pma - 5, "inputs": [sv.make_guardian_csv_input(dtx_pma, 0, pend_pma, sequence=dly_pma)], "opreturn_hex": sl.encode_opreturn(0x0E, sl.object_id(g2_pma_p)).hex(), "outputs": {"0": {"script_pubkey_hex": _spk_hex(act_pma)}}}
    ob_pma1 = copy.deepcopy(of_pma["origin_bundle"])
    ob_pma1["roster_records"] = [rost_pma]
    ob_pma1["guardian_records"].append(g2_pma)
    ob_pma1["guardian_assents"].append(g2_pma_ass)

    c_pma1 = copy.deepcopy(of_pma["contract"])
    third_p1 = _kp("pma1-third")
    pma1_rcpt = _kp("pma1-rcpt")
    pma1_cfg = _h32("pma1-cfg")
    c_pma1["clause_commitments"] = [_h32("pma1-cc0")]
    c_pma1["machine_clause_indices"] = []
    c_pma1["config_sha256"] = pma1_cfg
    c_pma1["parties"] = [
        {"party_id": "other-client", "role": "client", "signing_policy": {"m": 1, "pks": [third_p1["xonly"]]}},
        {"party_id": "worker-1", "role": "worker", "signing_policy": {"m": 1, "pks": [pma1_rcpt["xonly"]]}},
    ]
    cid_pma1 = sl.object_id(c_pma1)
    ca_pma1_0 = sl.sign_envelope(
        {
            "expires_at": now0 + 180000,
            "genesis": GENESIS_MAIN,
            "issued_at": now0 - 100,
            "network": "main",
            "nonce": _h32("pma1-a0"),
            "party_id": "other-client",
            "party_role": "client",
            "target_id": cid_pma1,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        },
        [third_p1["sk"]],
    )
    ca_pma1_1 = sl.sign_envelope(
        {
            "expires_at": now0 + 180000,
            "genesis": GENESIS_MAIN,
            "issued_at": now0 - 100,
            "network": "main",
            "nonce": _h32("pma1-a1"),
            "party_id": "worker-1",
            "party_role": "worker",
            "target_id": cid_pma1,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        },
        [pma1_rcpt["sk"]],
    )
    leo_np_p = {"name": "id/child-leo", "owner_policy": ob_pma1["name_binding"]["owner_policy"], "registration": ob_pma1["name_binding"]["registration"]}
    pma1_prov_pin = fx0["executor_cfg"]["pin"]
    pma1_leo_man = {"network": "main", "owner": "id/child-leo", "providers": [{"label": "work", "provider": pma1_prov_pin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
    pma1_cap = {"action": "mail/read", "target": "mailbox:id/child-leo:work"}
    pma1_seal_pol = {"kind": "key", "pk": _kp("pma1-gseal")["comp"]}
    pma1_seal_tx = _h32("pma1-gseal-tx")
    pma1_itx = _h32("pma1-itx")
    pma1_rb = _h32("pma1-rb")
    ch_pma1["blocks"][pma1_rb] = 750050
    pma1_gp = {
        "capabilities": [pma1_cap],
        "contract_id": cid_pma1,
        "executor": {"key": fx0["executor_cfg"]["key"], "name": fx0["executor_cfg"]["name"]},
        "genesis": GENESIS_MAIN,
        "guardian_context": {"event_class": "contract_assent", "origin_id": of_pma["_origin_id"], "revision": 2, "ward_name": "id/child-leo"},
        "issuer": leo_np_p,
        "network": "main",
        "not_after_height": 760000,
        "not_before_height": 750050,
        "recent_block": pma1_rb,
        "recipient": {"key": pma1_rcpt["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": pma1_seal_pol, "txid": pma1_seal_tx, "vout": 0}},
        "type": "seallink-grant/1",
    }
    pma1_g = sl.sign_guardian_envelope(pma1_gp, [{"guardian_name": "id/parent-a", "revision": 2, "signers": [of_pma["_keys"]["g1_gr"]["sk"]], "slot": 1}])
    pma1_gid = sl.object_id(pma1_gp)
    ch_pma1["names"]["id/child-leo"]["updates"][-1]["output_script_hex"] = sl.encode_name_output(
        "NAME_UPDATE",
        sl.compile_script_policy(leo_np_p["owner_policy"])[0],
        name=b"id/child-leo",
        value=sl.jcs_encode({"link": {"origin": of_pma["_origin_id"]}, "m": {"h": sl.content_addr(pma1_leo_man), "s": 1}}),
    ).hex()
    ch_pma1["txs"][pma1_seal_tx] = {
        "confirmed_height": 750055,
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(pma1_seal_pol)}, "1": {"script_pubkey_hex": _spk_hex(pma1_seal_pol)}},
    }
    ch_pma1["txs"][pma1_itx] = {
        "block_time": now0 - 50,
        "confirmed_height": 750060,
        "inputs": [rm.make_policy_input(pma1_seal_tx, 1, pma1_seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x01, _iss_digest(pma1_g)).hex(),
        "outputs": {},
    }
    pma1_cs = c_pma1["seal"]
    if pma1_cs["txid"] not in ch_pma1["txs"]:
        ch_pma1["txs"][pma1_cs["txid"]] = {"confirmed_height": 749500, "outputs": {str(pma1_cs["vout"]): {"script_pubkey_hex": _spk_hex(pma1_cs["script_policy"])}}}
    pma1_inv = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "Invoices", "message_id": "m1"},
            "exp": now0 + 300,
            "executor": {"key": fx0["executor_cfg"]["key"], "name": fx0["executor_cfg"]["name"]},
            "genesis": GENESIS_MAIN,
            "iat": now0 - 10,
            "network": "main",
            "nonce": _h32("pma1-inv-n"),
            "proof_path": [{"grant_id": pma1_gid, "issuance_txid": pma1_itx}],
            "target": "mailbox:id/child-leo:work",
            "type": "seallink-invocation/1",
        },
        [pma1_rcpt["sk"]],
    )
    ecfg_pma1 = {
        **fx0["executor_cfg"],
        "mailbox_bindings": {"mailbox:id/child-leo:work": {"origin_id": of_pma["_origin_id"]}},
        "runtime_config_sha256": pma1_cfg,
    }
    pma1_bundle: dict[str, Any] = {
        "contract": c_pma1,
        "contract_assents": [ca_pma1_0, ca_pma1_1],
        "disclosed_clauses": {},
        "grants": [pma1_g],
        "manifests": {sl.content_addr(pma1_leo_man): pma1_leo_man},
        "origin_bundle": ob_pma1,
    }
    rm.attach_assent_anchors(ch_pma1, pma1_bundle, [ca_pma1_0, ca_pma1_1], anchor_height=750060, tag="c6-pma1-aa")
    add(
        "d19-mc6-party-matches-actor-no-role-pol-refuse",
        ["SL-CONT-003", "SL-ORIG-005"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": pma1_bundle,
            "chain": ch_pma1,
            "executor_cfg": ecfg_pma1,
            "invocation": pma1_inv,
            "journal": {"journal_id": _h32("pma1-j")},
            "trusted_origin_issuer_pins": of_pma["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "CONTRACT_TERMS_MISMATCH",
        "Cluster C6 (_party_matches_actor L12171): Ward issuer without role_policy cannot match an unrelated signing_policy contract party.",
    )

    # 4.2 L12182 (and->or): recipient.mode == "group" whose threshold does NOT match any contract party's signing_policy!
    cfx_grp = rm._contract_fx()
    grp_k = _kp("pma2-grp")
    gp_grp = copy.deepcopy(cfx_grp["bundle"]["grants"][0]["payload"])
    gp_grp["recipient"] = {"mode": "group", "threshold": {"m": 1, "pks": [grp_k["xonly"]]}}
    g_grp = sl.sign_envelope(gp_grp, [cfx_grp["_keys"]["alice_gr"]["sk"]])
    gid_grp = sl.object_id(gp_grp)
    itx_grp = cfx_grp["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    cfx_grp["chain"]["txs"][itx_grp]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(g_grp)).hex()
    inv_grp = sl.sign_envelope(
        {**cfx_grp["invocation"]["payload"], "proof_path": [{"grant_id": gid_grp, "issuance_txid": itx_grp}]},
        [grp_k["sk"]],
    )
    add(
        "d19-mc6-party-matches-actor-group-mismatch-refuse",
        ["SL-CONT-003"],
        "invocation",
        {
            "bundle": {**cfx_grp["bundle"], "grants": [g_grp]},
            "chain": cfx_grp["chain"],
            "executor_cfg": cfx_grp["executor_cfg"],
            "invocation": inv_grp,
            "journal": {"journal_id": _h32("pma2-j")},
        },
        "REFUSE",
        "CONTRACT_TERMS_MISMATCH",
        "Cluster C6 (_party_matches_actor L12182): Group recipient threshold absent from contract.parties[] refuses CONTRACT_TERMS_MISMATCH.",
    )

    # 4.3 _check_target_authority L12246 (and->or): concrete executor + self_hosted=True + no holder manifest -> ADMIT (mutant refuses SERVICE_PROVIDER_UNBOUND!)
    fx_sh = rm._base_invocation_fixture()
    al_pin_sh = {"name": "id/alice", "owner_policy": fx_sh["_alice_owner_pol"], "registration": fx_sh["_alice_reg"]}
    gp_sh = copy.deepcopy(fx_sh["bundle"]["grants"][0]["payload"])
    gp_sh["executor"] = {"key": fx_sh["executor_cfg"]["key"], "name": "id/alice"}
    g_sh, gid_sh, itx_sh = _reanchor_mail_grant(fx_sh, gp_sh)
    inv_sh_p = copy.deepcopy(fx_sh["invocation"]["payload"])
    inv_sh_p["executor"] = gp_sh["executor"]
    inv_sh_p["proof_path"] = [{"grant_id": gid_sh, "issuance_txid": itx_sh}]
    inv_sh = sl.sign_envelope(inv_sh_p, [fx_sh["_keys"]["agent_req"]["sk"]])
    ecfg_sh = {
        "actions": ["mail/read"],
        "key": fx_sh["executor_cfg"]["key"],
        "name": "id/alice",
        "pin": al_pin_sh,
        "self_hosted": True,
        "service_type": "mail",
    }
    add(
        "d19-mc6-target-auth-self-hosted-no-manifest-admit",
        ["SL-GRNT-003", "SL-MAIL-001"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": {"grants": [g_sh]},
            "chain": fx_sh["chain"],
            "executor_cfg": ecfg_sh,
            "invocation": inv_sh,
            "journal": {"journal_id": _h32("sh-admit-j")},
        },
        "ADMIT",
        None,
        "Cluster C6 (_check_target_authority L12246): Self-hosted concrete mailbox grant admits without requiring an external provider manifest entry.",
    )

    # =========================================================================
    # SECTION 5: _verify_named_recipient_auth (L12337, L12363, L12390)
    # =========================================================================
    def _mk_named_rcpt_fx(tag: str, *, fido2: bool = False, fido2_flags: int = 0x05, presence: str = "uv", rp_id: str = "mail.example.org") -> dict[str, Any]:
        fx_n = rm._base_invocation_fixture()
        rcpt_own = _kp(f"nr-own-{tag}")
        rcpt_pol = {"kind": "key", "pk": rcpt_own["comp"]}
        rcpt_reg = {"txid": _h32(f"nr-reg-{tag}"), "vout": 0}
        rcpt_seal_tx = _h32(f"nr-seal-{tag}")
        rcpt_seal_pol = {"kind": "key", "pk": _kp(f"nr-sp-{tag}")["comp"]}
        fx_n["chain"]["txs"][rcpt_seal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(rcpt_seal_pol)}}}
        if fido2:
            ak_sk = sl.deterministic_p256_privkey(f"mc6-nr-f2-{tag}")
            ak_pk = sl.p256_compressed_pubkey(ak_sk)
            a_entry = {"alg": "fido2-es256", "key": ak_pk, "label": "bob-yk", "presence": presence, "rp_id": rp_id, "seal": {"script_policy": rcpt_seal_pol, "txid": rcpt_seal_tx, "vout": 0}}
        else:
            ak = _kp(f"nr-ak-{tag}")
            ak_sk = ak["sk"]
            ak_pk = ak["xonly"]
            a_entry = {"key": ak_pk, "label": "bob-k", "seal": {"script_policy": rcpt_seal_pol, "txid": rcpt_seal_tx, "vout": 0}}
        ah, aps = rm.make_salted_auth_set(f"id/bob-{tag}", [a_entry], salt_prefix=f"mc6-nr-{tag}")
        b_man = rm.bind_sets_manifest(fx_n["chain"], f"id/bob-{tag}", rcpt_pol, rcpt_reg, auth_head=ah)
        gp_n = copy.deepcopy(fx_n["bundle"]["grants"][0]["payload"])
        gp_n["recipient"] = {"mode": "name", "name": f"id/bob-{tag}", "owner_policy": rcpt_pol, "registration": rcpt_reg}
        g_n, gid_n, itx_n = _reanchor_mail_grant(fx_n, gp_n)
        inv_np = {**fx_n["invocation"]["payload"], "proof_path": [{"grant_id": gid_n, "issuance_txid": itx_n}]}
        if fido2:
            inv_n = sl.sign_envelope(inv_np, [ak_sk], alg="fido2-es256", rp_id=rp_id, origin=f"https://{rp_id}", fido2_flags=fido2_flags)
        else:
            inv_n = sl.sign_envelope(inv_np, [ak_sk])
        return {"ak_pk": ak_pk, "ak_sk": ak_sk, "ap": aps[0], "b_man": b_man, "fx": fx_n, "g": g_n, "gid": gid_n, "inv": inv_n, "inv_p": inv_np, "itx": itx_n}

    # 5.1 L12337 (or->and): 1-of-2 sig_pol (m==1, len(pks)==2) + omitted recipient_auth_proof -> Original WIRE_SIGNATURE, Mutant AUTH_KEY_UNPINNED!
    nr1 = _mk_named_rcpt_fx("1of2", fido2=False)
    extra_k12 = _kp("nr-1of2-extra")
    pks_12 = sorted([nr1["ak_pk"], extra_k12["xonly"]])
    inv_nr12 = sl.sign_envelope(nr1["inv_p"], [nr1["ak_sk"]], policy_pks=pks_12, m=1)
    add(
        "d19-mc6-named-rcpt-1of2-sig-refuse",
        ["SL-GRNT-003", "SL-IDEN-008"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": {"grants": [nr1["g"]], "manifests": {**nr1["fx"]["bundle"]["manifests"], sl.content_addr(nr1["b_man"]): nr1["b_man"]}, "recipient_manifest": nr1["b_man"]},
            "chain": nr1["fx"]["chain"],
            "executor_cfg": nr1["fx"]["executor_cfg"],
            "invocation": inv_nr12,
            "journal": {"journal_id": _h32("nr12-j")},
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "Cluster C6 (_verify_named_recipient_auth L12337): Named recipient 1-of-2 SignatureSet refuses WIRE_SIGNATURE before auth proof lookup.",
    )

    # 5.2 L12363 (or->and): matched.rp_id != expected_rp_id while expected_rp_id is non-empty & expected_hosts allows signature origin!
    nr2 = _mk_named_rcpt_fx("rpid-mis", fido2=True, fido2_flags=0x05, presence="uv", rp_id="mail.example.org")
    add(
        "d19-mc6-named-rcpt-fido2-rpid-mismatch-refuse",
        ["SL-WIRE-013"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": {"grants": [nr2["g"]], "manifests": {**nr2["fx"]["bundle"]["manifests"], sl.content_addr(nr2["b_man"]): nr2["b_man"]}, "recipient_auth_proof": nr2["ap"], "recipient_manifest": nr2["b_man"]},
            "chain": nr2["fx"]["chain"],
            "executor_cfg": {**nr2["fx"]["executor_cfg"], "expected_hosts": ["mail.example.org"], "expected_rp_id": "other.example.org"},
            "invocation": nr2["inv"],
            "journal": {"journal_id": _h32("nr-rp-j")},
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "Cluster C6 (_verify_named_recipient_auth L12363): Named FIDO2 recipient rp_id != expected_rp_id refuses WIRE_SIGNATURE even when expected_hosts matches.",
        module="webauthn-fido2",
    )

    # 5.3 L12390 (refusal-return): auth entry requires presence="uv", FIDO2 sig only sets UP (flags=0x01) -> verify_signature_set fails!
    nr3 = _mk_named_rcpt_fx("uv-fail", fido2=True, fido2_flags=0x01, presence="uv", rp_id="mail.example.org")
    add(
        "d19-mc6-named-rcpt-fido2-uv-missing-refuse",
        ["SL-WIRE-013"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": {"grants": [nr3["g"]], "manifests": {**nr3["fx"]["bundle"]["manifests"], sl.content_addr(nr3["b_man"]): nr3["b_man"]}, "recipient_auth_proof": nr3["ap"], "recipient_manifest": nr3["b_man"]},
            "chain": nr3["fx"]["chain"],
            "executor_cfg": {**nr3["fx"]["executor_cfg"], "expected_rp_id": "mail.example.org"},
            "invocation": nr3["inv"],
            "journal": {"journal_id": _h32("nr-uv-j")},
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "Cluster C6 (_verify_named_recipient_auth L12390): Named FIDO2 auth entry requiring uv refuses UP-only assertion with WIRE_SIGNATURE.",
        module="webauthn-fido2",
    )

    # =========================================================================
    # SECTION 6: admit_and_reserve (L12452, L12459, L12517) & _match_capability_where (L12866)
    # =========================================================================
    # 6.1 L12452 (or->and: bundle.contract.genesis != pinned_genesis on non-contract invocation -> mutant ADMITS!)
    fx_cgen = rm._base_invocation_fixture()
    bad_c_pre = {**c_t0, "genesis": _h32("admit-bad-cgen")}
    add(
        "d19-mc6-admit-bundle-contract-genesis-mismatch-refuse",
        ["SL-CONT-001"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": {**fx_cgen["bundle"], "contract": bad_c_pre},
            "chain": fx_cgen["chain"],
            "executor_cfg": fx_cgen["executor_cfg"],
            "invocation": fx_cgen["invocation"],
            "journal": {"journal_id": _h32("ar-cgen-j")},
        },
        "REFUSE",
        "CHAIN_MISMATCH",
        "Cluster C6 (admit_and_reserve L12452): Presented bundle.contract with wrong genesis refuses CHAIN_MISMATCH at Step 3a.",
    )

    # 6.2 L12459 (or->and: bundle.framework_contract.genesis != pinned_genesis on non-contract invocation -> mutant ADMITS!)
    fx_fgen = rm._base_invocation_fixture()
    add(
        "d19-mc6-admit-bundle-fw-genesis-mismatch-refuse",
        ["SL-CONT-001"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": {**fx_fgen["bundle"], "framework_contract": bad_c_pre},
            "chain": fx_fgen["chain"],
            "executor_cfg": fx_fgen["executor_cfg"],
            "invocation": fx_fgen["invocation"],
            "journal": {"journal_id": _h32("ar-fgen-j")},
        },
        "REFUSE",
        "CHAIN_MISMATCH",
        "Cluster C6 (admit_and_reserve L12459): Presented bundle.framework_contract with wrong genesis refuses CHAIN_MISMATCH at Step 3a.",
    )

    # 6.3 L12517 (or->and: key-mode FIDO2 recipient rp_id != expected_rp_id while expected_hosts allows signature origin!)
    fx_kf2 = rm._base_invocation_fixture()
    kf2_sk = sl.deterministic_p256_privkey("mc6-kf2-rp")
    kf2_pk = sl.p256_compressed_pubkey(kf2_sk)
    gp_kf2 = copy.deepcopy(fx_kf2["bundle"]["grants"][0]["payload"])
    gp_kf2["recipient"] = {"alg": "fido2-es256", "key": kf2_pk, "mode": "key", "presence": "uv", "rp_id": "mail.example.org"}
    g_kf2, gid_kf2, itx_kf2 = _reanchor_mail_grant(fx_kf2, gp_kf2)
    inv_kf2 = sl.sign_envelope(
        {**fx_kf2["invocation"]["payload"], "proof_path": [{"grant_id": gid_kf2, "issuance_txid": itx_kf2}]},
        [kf2_sk],
        alg="fido2-es256",
        rp_id="mail.example.org",
        origin="https://mail.example.org",
        fido2_flags=0x05,
    )
    add(
        "d19-mc6-admit-fido2-key-rpid-mismatch-refuse",
        ["SL-WIRE-013"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": {**fx_kf2["bundle"], "grants": [g_kf2]},
            "chain": fx_kf2["chain"],
            "executor_cfg": {**fx_kf2["executor_cfg"], "expected_hosts": ["mail.example.org"], "expected_rp_id": "other.example.org"},
            "invocation": inv_kf2,
            "journal": {"journal_id": _h32("ar-kf2-j")},
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "Cluster C6 (admit_and_reserve L12517): Key-mode FIDO2 recipient rp_id != expected_rp_id refuses WIRE_SIGNATURE even when expected_hosts matches.",
        module="webauthn-fido2",
    )

    # 6.4 _match_capability_where L12866 (and->or): mail/read where predicate on message_id (not in server-side meta tuple!) -> ADMIT (mutant refuses!)
    fx_wm = rm._base_invocation_fixture()
    gp_wm = copy.deepcopy(fx_wm["bundle"]["grants"][0]["payload"])
    gp_wm["capabilities"][0]["where"] = {"message_id": {"eq": "msg-1"}}
    g_wm, gid_wm, itx_wm = _reanchor_mail_grant(fx_wm, gp_wm)
    inv_wm = sl.sign_envelope(
        {**fx_wm["invocation"]["payload"], "arguments": {"folder": "Invoices", "message_id": "msg-1"}, "proof_path": [{"grant_id": gid_wm, "issuance_txid": itx_wm}]},
        [fx_wm["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d19-mc6-where-mail-read-message-id-no-meta-admit",
        ["SL-GRNT-012", "SL-MAIL-002"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": {**fx_wm["bundle"], "grants": [g_wm]},
            "chain": fx_wm["chain"],
            "executor_cfg": fx_wm["executor_cfg"],
            "invocation": inv_wm,
            "journal": {"journal_id": _h32("wm-admit-j")},
        },
        "ADMIT",
        None,
        "Cluster C6 (_match_capability_where L12866): mail/read where.message_id matches arguments without requiring message_id inside actual_message_meta.",
    )

    # =========================================================================
    # SECTION 7: _verify_contract_and_framework & _verify_contract_disclosed_clauses
    #            (L12955, L12961, L12963/12964, L12981, L12983/12984, L13002, L13004,
    #             L13020, L13050, L13069, L13114 c0=42, L13133, L13175)
    # =========================================================================
    # Helper: contract-backed federation fixture (reaches _verify_contract_and_framework WITHOUT admit_and_reserve Step 3a / Step 6!)
    def _mk_fed_contract_fx(tag: str, *, with_fw: bool = False, fw_cfg: str | None = None, c_cfg: str | None = None) -> dict[str, Any]:
        ff = _mk_fed_fx(f"fc-{tag}")
        cseal_a, cseal_b = _kp(f"fc-csa-{tag}"), _kp(f"fc-csb-{tag}")
        cseal_pol = {"keys": sl.canonical_branch_pair(cseal_a["comp"], cseal_b["comp"]), "kind": "branch", "template": "either_of_2"}
        cseal_tx = _h32(f"fc-cstx-{tag}")
        # D22-FIX-17: Confirm contract & framework seals at 749000 (MTP 1795218980 <= issued_at 1795219000) and attach 0x01 assent anchors!
        ff["chain"]["txs"][cseal_tx] = {"block_time": 1795218980, "confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(cseal_pol)}}}
        parties_fc = [
            {"name_pin": {"name": "id/alice", "owner_policy": ff["_alice_pol"], "registration": ff["_alice_reg"]}, "party_id": "p-alice", "role": "client", "signing_policy": {"m": 1, "pks": [ff["_alice_gr"]["xonly"]]}},
            {"name_pin": {"name": "id/peer-b", "owner_policy": ff["_pb_pol"], "registration": ff["_pb_reg"]}, "party_id": "p-peer", "role": "worker", "signing_policy": {"m": 1, "pks": [ff["_pb_gr"]["xonly"]]}},
        ]
        fw_obj = None
        fw_assents = None
        fw_id = None
        if with_fw:
            fw_stx = _h32(f"fc-fwstx-{tag}")
            ff["chain"]["txs"][fw_stx] = {"block_time": 1795218980, "confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(cseal_pol)}}}
            fw_obj = {
                "clause_commitments": [_h32(f"fc-fwcc0-{tag}")],
                "contract_salt": _h32(f"fc-fwsalt-{tag}"),
                "genesis": GENESIS_MAIN,
                "machine_clause_indices": [],
                "network": "main",
                "parties": copy.deepcopy(parties_fc),
                "profile": "org.seallink/mail-v1",
                "seal": {"script_policy": cseal_pol, "txid": fw_stx, "vout": 0},
                "type": "seallink-contract/1",
                "window": {"not_after_height": 775000, "not_before_height": 748500},
            }
            if fw_cfg is not None:
                fw_obj["config_sha256"] = fw_cfg
            fw_id = sl.object_id(fw_obj)
            fw_assents = [
                sl.sign_envelope({"expires_at": now0 + 180000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32(f"fc-fa1-{tag}"), "party_id": "p-alice", "party_name": "id/alice", "party_role": "client", "target_id": fw_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [ff["_alice_gr"]["sk"]]),
                sl.sign_envelope({"expires_at": now0 + 180000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32(f"fc-fa2-{tag}"), "party_id": "p-peer", "party_name": "id/peer-b", "party_role": "worker", "target_id": fw_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [ff["_pb_gr"]["sk"]]),
            ]
        c_fc: dict[str, Any] = {
            "clause_commitments": [_h32(f"fc-cc0-{tag}")],
            "contract_salt": _h32(f"fc-csalt-{tag}"),
            "genesis": GENESIS_MAIN,
            "machine_clause_indices": [],
            "network": "main",
            "parties": copy.deepcopy(parties_fc),
            "profile": "org.seallink/mail-v1",
            "seal": {"script_policy": cseal_pol, "txid": cseal_tx, "vout": 0},
            "type": "seallink-contract/1",
            "window": {"not_after_height": 770000, "not_before_height": 749000},
        }
        if fw_id is not None:
            c_fc["framework_id"] = fw_id
        if c_cfg is not None:
            c_fc["config_sha256"] = c_cfg
        cid_fc = sl.object_id(c_fc)
        c_assents = [
            sl.sign_envelope({"expires_at": now0 + 180000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32(f"fc-ca1-{tag}"), "party_id": "p-alice", "party_name": "id/alice", "party_role": "client", "target_id": cid_fc, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [ff["_alice_gr"]["sk"]]),
            sl.sign_envelope({"expires_at": now0 + 180000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32(f"fc-ca2-{tag}"), "party_id": "p-peer", "party_name": "id/peer-b", "party_role": "worker", "target_id": cid_fc, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [ff["_pb_gr"]["sk"]]),
        ]
        gp_fc = copy.deepcopy(ff["_gp"])
        gp_fc["contract_id"] = cid_fc
        g_fc = sl.sign_envelope(gp_fc, [ff["_alice_gr"]["sk"]])
        ff["grant"] = g_fc
        ff["chain"]["txs"][ff["_itx"]]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(g_fc)).hex()
        ff["chain"]["txs"][ff["_itx"]]["block_time"] = now0 - 50
        ff["peer_ctx"]["contract"] = c_fc
        ff["peer_ctx"]["contract_assents"] = c_assents
        rm.attach_assent_anchors(ff["chain"], ff["peer_ctx"], c_assents, anchor_height=749500, tag=f"fc-ca-{tag}")
        if fw_obj is not None and fw_assents is not None:
            ff["peer_ctx"]["framework_contract"] = fw_obj
            ff["peer_ctx"]["framework_assents"] = fw_assents
            rm.attach_assent_anchors(ff["chain"], ff["peer_ctx"], fw_assents, anchor_height=749500, anchor_key="framework_assent_anchors", tag=f"fc-fa-{tag}")
        ff["_cid"] = cid_fc
        ff["_fw_id"] = fw_id
        return ff

    # 7.1 L12955 (refusal-return): contract closure in journal reached via federation!
    fc_cl = _mk_fed_contract_fx("ccl")
    fc_cl["journal"] = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [
            {"body": {"cause": "SEAL_SPENT", "observed_at": now0, "observed_height": tip0, "subject": {"subject_id": fc_cl["_cid"], "subject_kind": "contract"}}, "kind": "closure"}
        ],
        "journal_id": _h32("fc-ccl-j"),
    }
    add(
        "d19-mc6-cfw-contract-closure-via-fed-refuse",
        ["SL-CONT-004", "SL-SERV-004"],
        "federation",
        fc_cl,
        "REFUSE",
        "SEAL_SPENT",
        "Cluster C6 (_verify_contract_and_framework L12955): Durable contract closure refuses SEAL_SPENT via federation.",
        module="federated-screening",
    )

    # 7.2 L12961 (refusal-return): malformed contract wire via federation!
    fc_badw = _mk_fed_contract_fx("badw")
    fc_badw["peer_ctx"]["contract"] = {"type": "wrong-type"}
    add(
        "d19-mc6-cfw-contract-bad-wire-via-fed-refuse",
        ["SL-CONT-001", "SL-SERV-004"],
        "federation",
        fc_badw,
        "REFUSE",
        "WIRE_TYPE",
        "Cluster C6 (_verify_contract_and_framework L12961): Malformed contract object wire via federation refuses WIRE_TYPE.",
        module="federated-screening",
    )

    # 7.3 L12963 (or->and) + L12964 (CHAIN_MISMATCH RR + WC): contract.genesis != pinned_genesis (keep network=="main", don't update grant.contract_id so mutant hits CONTRACT_ID_MISMATCH!)
    fc_cgen = _mk_fed_contract_fx("cgen")
    fc_cgen["peer_ctx"]["contract"]["genesis"] = _h32("fc-wrong-cgen")
    add(
        "d19-mc6-cfw-contract-genesis-mismatch-via-fed-refuse",
        ["SL-CONT-001", "SL-SERV-004"],
        "federation",
        fc_cgen,
        "REFUSE",
        "CHAIN_MISMATCH",
        "Cluster C6 (_verify_contract_and_framework L12963/L12964): Contract genesis mismatch via federation refuses CHAIN_MISMATCH before CONTRACT_ID_MISMATCH.",
        module="federated-screening",
    )

    # 7.4 L12981 (refusal-return): malformed framework_contract wire via federation!
    fc_fbadw = _mk_fed_contract_fx("fbadw", with_fw=True)
    fc_fbadw["peer_ctx"]["framework_contract"] = {"type": "wrong-fw-type"}
    add(
        "d19-mc6-cfw-fw-bad-wire-via-fed-refuse",
        ["SL-CONT-001", "SL-SERV-004"],
        "federation",
        fc_fbadw,
        "REFUSE",
        "WIRE_TYPE",
        "Cluster C6 (_verify_contract_and_framework L12981): Malformed framework_contract wire via federation refuses WIRE_TYPE.",
        module="federated-screening",
    )

    # 7.5 L12983 (or->and) + L12984 (CHAIN_MISMATCH RR + WC): fw_obj.genesis != pinned_genesis (keep network=="main", don't update framework_id so mutant hits CONTRACT_ID_MISMATCH!)
    fc_fgen = _mk_fed_contract_fx("fgen", with_fw=True)
    fc_fgen["peer_ctx"]["framework_contract"]["genesis"] = _h32("fc-wrong-fgen")
    add(
        "d19-mc6-cfw-fw-genesis-mismatch-via-fed-refuse",
        ["SL-CONT-001", "SL-SERV-004"],
        "federation",
        fc_fgen,
        "REFUSE",
        "CHAIN_MISMATCH",
        "Cluster C6 (_verify_contract_and_framework L12983/L12984): Framework contract genesis mismatch via federation refuses CHAIN_MISMATCH before CONTRACT_ID_MISMATCH.",
        module="federated-screening",
    )

    # 7.6 L13002 (CHAIN_FRAME_INVALID RR + WC): invalid/missing framework_anchor_txid
    fw_miss_anc = _mk_contract_with_fw_fx("fw-miss-anc")
    fw_miss_anc["bundle"]["framework_anchor_txid"] = _h32("missing-fw-anchor")
    add(
        "d19-mc6-cfw-fw-anchor-missing-refuse",
        ["SL-CONT-004"],
        "invocation",
        {"bundle": fw_miss_anc["bundle"], "chain": fw_miss_anc["chain"], "executor_cfg": fw_miss_anc["executor_cfg"], "invocation": fw_miss_anc["invocation"], "journal": {"journal_id": _h32("fw-manc-j")}},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "Cluster C6 (_verify_contract_and_framework L13002): Missing framework_anchor_txid refuses CHAIN_FRAME_INVALID.",
    )

    # 7.7 L13004 (CHAIN_TX_CONSTRUCTION RR + WC): framework_anchor_txid violates Witness Profile W
    fw_badw_anc = _mk_contract_with_fw_fx("fw-badw-anc", with_fw_anchor=True, fw_anchor_bad_wit=True)
    add(
        "d19-mc6-cfw-fw-anchor-bad-witness-w-refuse",
        ["SL-CONT-004", "SL-LDGR-005"],
        "invocation",
        {
            "_preserve_bad_witness_txids": fw_badw_anc["_preserve_bad_witness_txids"],
            "bundle": fw_badw_anc["bundle"],
            "chain": fw_badw_anc["chain"],
            "executor_cfg": fw_badw_anc["executor_cfg"],
            "invocation": fw_badw_anc["invocation"],
            "journal": {"journal_id": _h32("fw-bwanc-j")},
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Cluster C6 (_verify_contract_and_framework L13004): Framework 0x07 anchor violating Witness Profile W refuses CHAIN_TX_CONSTRUCTION.",
    )

    # 7.8 L13020 (refusal-return): missing framework_assents -> ASSENT_INCOMPLETE
    fw_noass = _mk_contract_with_fw_fx("fw-noass")
    fw_noass["bundle"]["framework_assents"] = []
    add(
        "d19-mc6-cfw-fw-assents-missing-refuse",
        ["SL-CONT-003"],
        "invocation",
        {"bundle": fw_noass["bundle"], "chain": fw_noass["chain"], "executor_cfg": fw_noass["executor_cfg"], "invocation": fw_noass["invocation"], "journal": {"journal_id": _h32("fw-noass-j")}},
        "REFUSE",
        "CONTRACT_ASSENT_INVALID",
        "Cluster C6 (_verify_contract_and_framework L13020): Omitted framework_assents refuses CONTRACT_ASSENT_INVALID.",
    )

    # 7.9 L13050 (refusal-return): framework disclosed clause missing -> CONTRACT_TERMS_MISMATCH
    fw_nocl = _mk_contract_with_fw_fx(
        "fw-nocl",
        fw_clause={
            "machine_terms": {
                "capabilities": [{"action": "agent/session", "quotas": [{"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}], "target": "station:id/station-a:slot1"}],
                "not_after_height": 770000,
            },
            "text": "Framework cap",
        },
    )
    fw_nocl["bundle"]["framework_disclosed_clauses"] = {}
    add(
        "d19-mc6-cfw-fw-clause-undisclosed-refuse",
        ["SL-CONT-002"],
        "invocation",
        {"bundle": fw_nocl["bundle"], "chain": fw_nocl["chain"], "executor_cfg": fw_nocl["executor_cfg"], "invocation": fw_nocl["invocation"], "journal": {"journal_id": _h32("fw-nocl-j")}},
        "REFUSE",
        "CONTRACT_TERMS_MISMATCH",
        "Cluster C6 (_verify_contract_and_framework L13050): Undisclosed framework machine clause refuses CONTRACT_TERMS_MISMATCH.",
    )

    # 7.10 L13069 (CHAIN_TX_CONSTRUCTION RR + WC): contract_anchor_txid violates Witness Profile W (plain _contract_fx so all prior txs already satisfy Witness Profile W!)
    c_badw_anc = rm._contract_fx()
    c_atx_bw = _h32("c-atx-badw")
    c_ftx_bw = _h32("c-aftx-badw")
    c_fpol_bw = {"kind": "key", "pk": _kp("ca-fund-bw")["comp"]}
    c_badw_anc["chain"]["txs"][c_ftx_bw] = {"block_hash": _h32("c-aftx-bh"), "confirmed_height": 749310, "outputs": {"0": {"script_pubkey_hex": _spk_hex(c_fpol_bw)}}}
    inp_c_bw = rm.make_policy_input(c_ftx_bw, 0, c_fpol_bw)
    inp_c_bw["script_sig_hex"] = "0101"
    c_badw_anc["chain"]["txs"][c_atx_bw] = {
        "block_hash": _h32("c-atx-bh"),
        "block_time": now0 - 40,
        "confirmed_height": 749460,
        "inputs": [inp_c_bw],
        "opreturn_hex": sl.encode_opreturn(0x07, sl.object_id(c_badw_anc["bundle"]["contract"])).hex(),
        "outputs": {},
    }
    c_badw_anc["bundle"]["contract_anchor_txid"] = c_atx_bw
    add(
        "d19-mc6-cfw-contract-anchor-bad-witness-w-refuse",
        ["SL-CONT-004", "SL-LDGR-005"],
        "invocation",
        {
            "_preserve_bad_witness_txids": [c_atx_bw],
            "bundle": c_badw_anc["bundle"],
            "chain": c_badw_anc["chain"],
            "executor_cfg": c_badw_anc["executor_cfg"],
            "invocation": c_badw_anc["invocation"],
            "journal": {"journal_id": _h32("c-bwanc-j")},
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Cluster C6 (_verify_contract_and_framework L13069): Contract 0x07 anchor violating Witness Profile W refuses CHAIN_TX_CONSTRUCTION.",
    )

    # 7.11 L13114 c0=42 (or->and): issuer_pts non-empty & rcpt_pts non-empty, but BOTH match ONLY the same party_id!
    cfx_self = rm._contract_fx()
    c_self = copy.deepcopy(cfx_self["bundle"]["contract"])
    # Party 0 = alice (signing_policy = alice_gr), Party 1 = bystander (agent_req); grant issuer = alice, recipient = key(alice_gr)!
    cid_self = sl.object_id(c_self)
    gp_self = copy.deepcopy(cfx_self["bundle"]["grants"][0]["payload"])
    gp_self["contract_id"] = cid_self
    gp_self["recipient"] = {"key": cfx_self["_keys"]["alice_gr"]["xonly"], "mode": "key"}
    g_self = sl.sign_envelope(gp_self, [cfx_self["_keys"]["alice_gr"]["sk"]])
    gid_self = sl.object_id(gp_self)
    itx_self = cfx_self["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    cfx_self["chain"]["txs"][itx_self]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(g_self)).hex()
    inv_self = sl.sign_envelope(
        {**cfx_self["invocation"]["payload"], "proof_path": [{"grant_id": gid_self, "issuance_txid": itx_self}]},
        [cfx_self["_keys"]["alice_gr"]["sk"]],
    )
    add(
        "d19-mc6-cfw-same-party-issuer-and-recipient-refuse",
        ["SL-CONT-003"],
        "invocation",
        {
            "bundle": {**cfx_self["bundle"], "grants": [g_self]},
            "chain": cfx_self["chain"],
            "executor_cfg": cfx_self["executor_cfg"],
            "invocation": inv_self,
            "journal": {"journal_id": _h32("cfw-self-j")},
        },
        "REFUSE",
        "CONTRACT_TERMS_MISMATCH",
        "Cluster C6 (_verify_contract_and_framework L13114 c0=42): Grant whose issuer and recipient match only the same contract party_id refuses CONTRACT_TERMS_MISMATCH.",
    )

    # 7.12 L13133 (CONTRACT_CONFIG_MISMATCH RR + WC): framework config_sha256 != contract config_sha256 via federation (pin policy.runtime_config_sha256 to child c_cfg)!
    fc_cfgmis = _mk_fed_contract_fx("cfgmis", with_fw=True, fw_cfg=_h32("fw-cfg-A"), c_cfg=_h32("c-cfg-B"))
    fc_cfgmis["policy"]["runtime_config_sha256"] = _h32("c-cfg-B")
    add(
        "d19-mc6-cfw-fw-vs-contract-config-mismatch-via-fed-refuse",
        ["SL-CONT-002", "SL-SERV-004"],
        "federation",
        fc_cfgmis,
        "REFUSE",
        "CONTRACT_CONFIG_MISMATCH",
        "Cluster C6 (_verify_contract_and_framework L13133): Framework config_sha256 != contract config_sha256 refuses CONTRACT_CONFIG_MISMATCH.",
        module="federated-screening",
    )

    # 7.13 _verify_contract_disclosed_clauses L13175 (or->and): mterms.not_after_height < leaf_gp.not_after_height (while not_before_height ok)!
    cfx_mna = rm._contract_fx()
    gp_mna = copy.deepcopy(cfx_mna["bundle"]["grants"][0]["payload"])
    c_mna = copy.deepcopy(cfx_mna["bundle"]["contract"])
    c0_mna = copy.deepcopy(cfx_mna["bundle"]["disclosed_clauses"]["0"]["clause"])
    c0_mna["machine_terms"]["not_after_height"] = int(gp_mna["not_after_height"]) - 1
    csalt_mna = _h32("mna-salt")
    c_mna["clause_commitments"] = [sl.clause_commit(csalt_mna, c0_mna)]
    cid_mna = sl.object_id(c_mna)
    ca_mna = [
        sl.sign_envelope({**a["payload"], "target_id": cid_mna}, [cfx_mna["_keys"]["alice_gr"]["sk"] if i == 0 else cfx_mna["_keys"]["agent_req"]["sk"]])
        for i, a in enumerate(cfx_mna["bundle"]["contract_assents"])
    ]
    gp_mna["contract_id"] = cid_mna
    g_mna, gid_mna, itx_mna = _reanchor_mail_grant(cfx_mna, gp_mna)
    mna_bundle = {**cfx_mna["bundle"], "contract": c_mna, "contract_assents": ca_mna, "disclosed_clauses": {"0": {"clause": c0_mna, "salt_hex": csalt_mna}}, "grants": [g_mna]}
    rm.attach_assent_anchors(cfx_mna["chain"], mna_bundle, ca_mna, anchor_height=749500, tag="c6-mna-aa")
    add(
        "d19-mc6-disclosed-clause-not-after-height-wider-refuse",
        ["SL-CONT-002"],
        "invocation",
        {
            "bundle": mna_bundle,
            "chain": cfx_mna["chain"],
            "executor_cfg": cfx_mna["executor_cfg"],
            "invocation": cfx_mna["invocation"],
            "journal": {"journal_id": _h32("mna-j")},
        },
        "REFUSE",
        "CONTRACT_TERMS_MISMATCH",
        "Cluster C6 (_verify_contract_disclosed_clauses L13175): Grant not_after_height exceeding disclosed machine_terms.not_after_height refuses CONTRACT_TERMS_MISMATCH.",
    )

    # =========================================================================
    # SECTION 8: _verify_backing_grant_chain (L13399, L13440 c0=41, L13541,
    #            L13544, L13545, L13707, L13721, L13749)
    # =========================================================================
    # 8.1 L13399 (refusal-return): resolve_role_policy returns WIRE_SIGNATURE (!= NAME_ROLE_CHANGED) on mismatched {"p": H}!
    fx_rerr = rm._base_invocation_fixture()
    fx_rerr["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice",
        fx_rerr["_alice_reg"],
        fx_rerr["_alice_owner_pol"],
        {"link": {"grant": {"p": _h32("wrong-role-pol-hash")}}},
        first_height=748000,
        update_height=749000,
    )
    add(
        "d19-mc6-bgc-role-pin-hash-mismatch-refuse",
        ["SL-IDEN-003", "SL-GRNT-002"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_rerr["bundle"],
            "chain": fx_rerr["chain"],
            "executor_cfg": fx_rerr["executor_cfg"],
            "invocation": fx_rerr["invocation"],
            "journal": {"journal_id": _h32("bgc-rerr-j")},
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "Cluster C6 (_verify_backing_grant_chain L13399): Role policy hash pin mismatch refuses WIRE_SIGNATURE.",
    )

    # 8.2 L13440 c0=41 (or->and): depth-2 where root_gp omits "delegate" AND leaf_gp has "parent" (no "delegate") -> Original GRANT_NOT_DELEGABLE, Mutant GRANT_CHILD_WIDER (0 KeyError on L13241!)
    dfx_nodel = rm._delegation_fx()
    rg_ndp = copy.deepcopy(dfx_nodel["bundle"]["grants"][0]["payload"])
    rg_ndp.pop("delegate", None)
    rg_nd = sl.sign_envelope(rg_ndp, [dfx_nodel["_keys"]["alice_gr"]["sk"]])
    rgid_nd = sl.object_id(rg_ndp)
    cg_ndp = copy.deepcopy(dfx_nodel["bundle"]["grants"][1]["payload"])
    cg_ndp["parent"]["grant_id"] = rgid_nd
    cg_nd = sl.sign_envelope(cg_ndp, [rm._kp("del-key")["sk"]])
    cgid_nd = sl.object_id(cg_ndp)
    itx_nd_r = dfx_nodel["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    itx_nd_c = dfx_nodel["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    dfx_nodel["chain"]["txs"][itx_nd_r]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(rg_nd)).hex()
    dfx_nodel["chain"]["txs"][itx_nd_c]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(cg_nd)).hex()
    inv_nd = sl.sign_envelope(
        {**dfx_nodel["invocation"]["payload"], "proof_path": [{"grant_id": rgid_nd, "issuance_txid": itx_nd_r}, {"grant_id": cgid_nd, "issuance_txid": itx_nd_c}]},
        [dfx_nodel["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d19-mc6-bgc-depth2-root-no-delegate-refuse",
        ["SL-GRNT-010"],
        "invocation",
        {"bundle": {"grants": [rg_nd, cg_nd]}, "chain": dfx_nodel["chain"], "executor_cfg": dfx_nodel["executor_cfg"], "invocation": inv_nd, "journal": {"journal_id": _h32("bgc-nd-j")}},
        "REFUSE",
        "GRANT_NOT_DELEGABLE",
        "Cluster C6 (_verify_backing_grant_chain L13440): Depth-2 child referencing root grant without delegate refuses GRANT_NOT_DELEGABLE.",
    )

    # 8.3 L13541 (refusal-return): child grant signed by wrong key (!= del_spec.key) -> WIRE_SIGNATURE
    dfx_cs = rm._delegation_fx()
    bad_del_k = _kp("bgc-bad-del")
    cg_cs_p = copy.deepcopy(dfx_cs["bundle"]["grants"][1]["payload"])
    cg_cs = sl.sign_envelope(cg_cs_p, [bad_del_k["sk"]])
    itx_cs_c = dfx_cs["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    dfx_cs["chain"]["txs"][itx_cs_c]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(cg_cs)).hex()
    add(
        "d19-mc6-bgc-child-bad-delegate-sig-refuse",
        ["SL-GRNT-010"],
        "invocation",
        {"bundle": {"grants": [dfx_cs["bundle"]["grants"][0], cg_cs]}, "chain": dfx_cs["chain"], "executor_cfg": dfx_cs["executor_cfg"], "invocation": dfx_cs["invocation"], "journal": {"journal_id": _h32("bgc-cs-j")}},
        "REFUSE",
        "WIRE_SIGNATURE",
        "Cluster C6 (_verify_backing_grant_chain L13541): Child grant signed by key other than delegate.key refuses WIRE_SIGNATURE.",
    )

    # 8.4 L13544 (or->and): leaf_gp.get("contract_id") != root_gp.get("contract_id") (root has real contract + anchored assents in bundle, child drops contract_id!)
    dfx_cid = rm._delegation_fx()
    _cid_csa, _cid_csb = _kp("bgc-cid-csa"), _kp("bgc-cid-csb")
    _cid_cpol = {"keys": sl.canonical_branch_pair(_cid_csa["comp"], _cid_csb["comp"]), "kind": "branch", "template": "either_of_2"}
    _cid_cstx = _h32("bgc-cid-cseal-tx")
    dfx_cid["chain"]["txs"][_cid_cstx] = {"block_time": 1795218980, "confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(_cid_cpol)}}}
    _cid_cobj = {
        "clause_commitments": [_h32("bgc-cid-cc0")],
        "contract_salt": _h32("bgc-cid-csalt"),
        "genesis": GENESIS_MAIN,
        "machine_clause_indices": [],
        "network": "main",
        "parties": [
            {"party_id": "client-1", "role": "client", "signing_policy": {"m": 1, "pks": [dfx_cid["_keys"]["alice_gr"]["xonly"]]}},
            {"party_id": "worker-1", "role": "worker", "signing_policy": {"m": 1, "pks": [dfx_cid["_keys"]["agent_req"]["xonly"]]}},
        ],
        "profile": "org.seallink/agent-tool-v1",
        "seal": {"script_policy": _cid_cpol, "txid": _cid_cstx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": 770000, "not_before_height": 749000},
    }
    _real_cid = sl.object_id(_cid_cobj)
    _cid_as = [
        sl.sign_envelope({"expires_at": 1795400000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32("bgc-cid-a1"), "party_id": "client-1", "party_role": "client", "target_id": _real_cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [dfx_cid["_keys"]["alice_gr"]["sk"]]),
        sl.sign_envelope({"expires_at": 1795400000, "genesis": GENESIS_MAIN, "issued_at": 1795219000, "network": "main", "nonce": _h32("bgc-cid-a2"), "party_id": "worker-1", "party_role": "worker", "target_id": _real_cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [dfx_cid["_keys"]["agent_req"]["sk"]]),
    ]
    rg_cid_p = copy.deepcopy(dfx_cid["bundle"]["grants"][0]["payload"])
    rg_cid_p["contract_id"] = _real_cid
    rg_cid = sl.sign_envelope(rg_cid_p, [dfx_cid["_keys"]["alice_gr"]["sk"]])
    rgid_cid = sl.object_id(rg_cid_p)
    cg_cid_p = copy.deepcopy(dfx_cid["bundle"]["grants"][1]["payload"])
    cg_cid_p["parent"]["grant_id"] = rgid_cid
    cg_cid = sl.sign_envelope(cg_cid_p, [rm._kp("del-key")["sk"]])
    cgid_cid = sl.object_id(cg_cid_p)
    itx_cid_r = dfx_cid["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    itx_cid_c = dfx_cid["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    dfx_cid["chain"]["txs"][itx_cid_r]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(rg_cid)).hex()
    dfx_cid["chain"]["txs"][itx_cid_c]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(cg_cid)).hex()
    inv_cid = sl.sign_envelope(
        {**dfx_cid["invocation"]["payload"], "proof_path": [{"grant_id": rgid_cid, "issuance_txid": itx_cid_r}, {"grant_id": cgid_cid, "issuance_txid": itx_cid_c}]},
        [dfx_cid["_keys"]["agent_req"]["sk"]],
    )
    _cid_bundle: dict[str, Any] = {"contract": _cid_cobj, "contract_assents": _cid_as, "grants": [rg_cid, cg_cid]}
    rm.attach_assent_anchors(dfx_cid["chain"], _cid_bundle, _cid_as, anchor_height=749500, tag="bgc-cid-aa")
    add(
        "d19-mc6-bgc-child-drops-contract-id-refuse",
        ["SL-GRNT-010"],
        "invocation",
        {"bundle": _cid_bundle, "chain": dfx_cid["chain"], "executed_resource_path": dfx_cid["executed_resource_path"], "executor_cfg": dfx_cid["executor_cfg"], "invocation": inv_cid, "journal": {"journal_id": _h32("bgc-cid-j")}, "raw_input_hex": dfx_cid["raw_input_hex"]},
        "REFUSE",
        "GRANT_CHILD_WIDER",
        "Cluster C6 (_verify_backing_grant_chain L13544): Child grant dropping parent contract_id refuses GRANT_CHILD_WIDER.",
    )

    # 8.5 L13545 (or->and): leaf_gp.get("executor") != tpl["executor"] (while leaf_gp.executor == executor_cfg!)
    dfx_tex = rm._delegation_fx()
    rg_tex_p = copy.deepcopy(dfx_tex["bundle"]["grants"][0]["payload"])
    rg_tex_p["delegate"]["groups"][0]["template"]["executor"]["name"] = "id/other-station"
    rg_tex = sl.sign_envelope(rg_tex_p, [dfx_tex["_keys"]["alice_gr"]["sk"]])
    rgid_tex = sl.object_id(rg_tex_p)
    cg_tex_p = copy.deepcopy(dfx_tex["bundle"]["grants"][1]["payload"])
    cg_tex_p["parent"]["grant_id"] = rgid_tex
    cg_tex = sl.sign_envelope(cg_tex_p, [rm._kp("del-key")["sk"]])
    cgid_tex = sl.object_id(cg_tex_p)
    itx_tex_r = dfx_tex["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    itx_tex_c = dfx_tex["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    dfx_tex["chain"]["txs"][itx_tex_r]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(rg_tex)).hex()
    dfx_tex["chain"]["txs"][itx_tex_c]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(cg_tex)).hex()
    inv_tex = sl.sign_envelope(
        {**dfx_tex["invocation"]["payload"], "proof_path": [{"grant_id": rgid_tex, "issuance_txid": itx_tex_r}, {"grant_id": cgid_tex, "issuance_txid": itx_tex_c}]},
        [dfx_tex["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d19-mc6-bgc-child-executor-ne-template-refuse",
        ["SL-GRNT-010"],
        "invocation",
        {"bundle": {"grants": [rg_tex, cg_tex]}, "chain": dfx_tex["chain"], "executor_cfg": dfx_tex["executor_cfg"], "invocation": inv_tex, "journal": {"journal_id": _h32("bgc-tex-j")}},
        "REFUSE",
        "GRANT_CHILD_WIDER",
        "Cluster C6 (_verify_backing_grant_chain L13545): Child grant executor != template.executor refuses GRANT_CHILD_WIDER.",
    )

    # Helper for executor_ref fixture (mail/read with provider manifest)
    def _mk_eref_fx(tag: str, *, holder_prov_label: str = "work", extra_cap: dict[str, Any] | None = None, prov_has_origin: bool = False) -> dict[str, Any]:
        fx_e = rm._base_invocation_fixture()
        prov_own = _kp(f"eref-po-{tag}")
        prov_pol = {"kind": "key", "pk": prov_own["comp"]}
        prov_reg = {"txid": _h32(f"eref-pr-{tag}"), "vout": 0}
        prov_name = fx_e["executor_cfg"]["name"]
        prov_pin = {"name": prov_name, "owner_policy": prov_pol, "registration": prov_reg}
        prov_man = {
            "network": "main",
            "owner": prov_name,
            "seq": 1,
            "service": {"actions": ["mail/read"], "endpoint": "https://mail.example.org", "receipt_key": fx_e["executor_cfg"]["key"], "service_type": "mail"},
            "type": "seallink-manifest/1",
        }
        al_man = {
            "network": "main",
            "owner": "id/alice",
            "providers": [{"label": holder_prov_label, "provider": prov_pin, "service_type": "mail"}],
            "seq": 1,
            "type": "seallink-manifest/1",
        }
        p_val: dict[str, Any] = {"m": {"h": sl.content_addr(prov_man), "s": 1}}
        if prov_has_origin:
            p_val["link"] = {"origin": _h32(f"eref-p-oid-{tag}")}
        fx_e["chain"]["names"][prov_name] = sv.make_name_history(prov_name, prov_reg, prov_pol, p_val, first_height=748000, update_height=749000)
        fx_e["chain"]["names"]["id/alice"] = sv.make_name_history(
            "id/alice",
            fx_e["_alice_reg"],
            fx_e["_alice_owner_pol"],
            {"link": {"grant": fx_e["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(al_man), "s": 1}},
            first_height=748000,
            update_height=749000,
        )
        gp_e = copy.deepcopy(fx_e["bundle"]["grants"][0]["payload"])
        gp_e.pop("executor", None)
        gp_e["executor_ref"] = {"label": "work", "provider_of": "id/alice", "service_type": "mail"}
        gp_e["capabilities"][0].pop("quotas", None)
        if extra_cap is not None:
            gp_e["capabilities"].append(extra_cap)
        g_e, gid_e, itx_e = _reanchor_mail_grant(fx_e, gp_e)
        fx_e["bundle"]["manifests"] = {sl.content_addr(al_man): al_man, sl.content_addr(prov_man): prov_man}
        fx_e["executor_cfg"]["pin"] = prov_pin
        return {"fx": fx_e, "g": g_e, "gid": gid_e, "itx": itx_e}

    # 8.6 L13707 (or->and): executor_ref grant with agent/brief capability (external_mutation=False, allows_executor_ref=False) -> GRANT_EXECUTOR_REF_FORBIDDEN (mutant ADMITS mail/read!)
    eref_brief = _mk_eref_fx("brief", extra_cap={"action": "agent/brief", "target": "station:id/station-a:slot1"})
    add(
        "d19-mc6-bgc-eref-nonmut-disallowed-action-refuse",
        ["SL-GRNT-003", "SL-AGNT-001"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": eref_brief["fx"]["bundle"],
            "chain": eref_brief["fx"]["chain"],
            "executor_cfg": eref_brief["fx"]["executor_cfg"],
            "invocation": eref_brief["fx"]["invocation"],
            "journal": {"journal_id": _h32("eref-brief-j")},
        },
        "REFUSE",
        "GRANT_EXECUTOR_REF_FORBIDDEN",
        "Cluster C6 (_verify_backing_grant_chain L13707): executor_ref grant including agent/brief (external_mutation=false, allows_executor_ref=false) refuses GRANT_EXECUTOR_REF_FORBIDDEN.",
    )

    # 8.7 L13721 (and->or): executor_ref holder manifest matches service_type=="mail" but label=="personal" != "work" -> SERVICE_PROVIDER_UNBOUND (mutant ADMITS!)
    eref_lbl = _mk_eref_fx("lbl-mis", holder_prov_label="personal")
    add(
        "d19-mc6-bgc-eref-provider-label-mismatch-refuse",
        ["SL-GRNT-003", "SL-SERV-001"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": eref_lbl["fx"]["bundle"],
            "chain": eref_lbl["fx"]["chain"],
            "executor_cfg": eref_lbl["fx"]["executor_cfg"],
            "invocation": eref_lbl["fx"]["invocation"],
            "journal": {"journal_id": _h32("eref-lbl-j")},
        },
        "REFUSE",
        "SERVICE_PROVIDER_UNBOUND",
        "Cluster C6 (_verify_backing_grant_chain L13721): executor_ref provider matching service_type but wrong label refuses SERVICE_PROVIDER_UNBOUND.",
    )

    # 8.8 L13749 (refusal-return): executor_ref provider has link.origin without origin_bundle -> ORIGIN_STATUS_INCOMPLETE!
    eref_orig = _mk_eref_fx("prov-orig", prov_has_origin=True)
    add(
        "d19-mc6-bgc-eref-provider-missing-origin-refuse",
        ["SL-GRNT-003", "SL-ORIG-005"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": eref_orig["fx"]["bundle"],
            "chain": eref_orig["fx"]["chain"],
            "executor_cfg": eref_orig["fx"]["executor_cfg"],
            "invocation": eref_orig["fx"]["invocation"],
            "journal": {"journal_id": _h32("eref-orig-j")},
        },
        "REFUSE",
        "ORIGIN_UNVERIFIED",
        "Cluster C6 (_verify_backing_grant_chain L13749): executor_ref provider bound to origin without presented origin_bundle refuses ORIGIN_UNVERIFIED.",
    )

    # =========================================================================
    # SECTION 9: commit_result (L13862 RR + WC, L13887 RR + WC)
    # =========================================================================
    def _mk_commit_fx(tag: str, *, empty_settlements: bool = False) -> dict[str, Any]:
        fx_c = rm._base_invocation_fixture()
        gp_c = copy.deepcopy(fx_c["bundle"]["grants"][0]["payload"])
        q_c = {"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "messages", "window": "term"}
        gp_c["capabilities"] = [{"action": "mail/send", "quotas": [q_c], "target": "mailbox:id/alice:work"}]
        g_c, gid_c, itx_c = _reanchor_mail_grant(fx_c, gp_c)
        b_cm = f"body-{tag:5s}"[:10].encode("utf-8").ljust(10, b"x")
        inv_c_p = {
            **fx_c["invocation"]["payload"],
            "action": "mail/send",
            "arguments": {"body_sha256": sl.sha256(b_cm).hex(), "size_bytes": str(len(b_cm)), "subject": "hi", "to": "bob@example.org"},
            "nonce": _h32(f"cm-n-{tag}"),
            "proof_path": [{"grant_id": gid_c, "issuance_txid": itx_c}],
        }
        inv_c = sl.sign_envelope(inv_c_p, [fx_c["_keys"]["agent_req"]["sk"]])
        inv_id_c = sl.object_id(inv_c_p)
        setts = [] if empty_settlements else [
            {"account": "own", "kind": "seallink/count", "released": "0", "reserved": "1", "resource": "mailbox:id/alice:work", "settled": "1", "unit": "messages", "window": "term"}
        ]
        rcpt_p = {
            "action": "mail/send",
            "executor_name": fx_c["executor_cfg"]["name"],
            "genesis": GENESIS_MAIN,
            "grant_id": gid_c,
            "invocation_id": inv_id_c,
            "network": "main",
            "outcome": "executed",
            "recorded_at": now0,
            "result_sha256": _h32(f"cm-res-{tag}"),
            "settlements": setts,
            "tip_hash": fx_c["chain"]["tip_hash"],
            "tip_height": tip0,
            "type": "seallink-receipt/1",
        }
        rcpt_env = sl.sign_envelope(rcpt_p, [fx_c["_keys"]["host_rcpt"]["sk"]])
        return {"bundle": fx_c["bundle"], "chain": fx_c["chain"], "executor_cfg": fx_c["executor_cfg"], "invocation": inv_c, "journal_id": _h32(f"cm-j-{tag}"), "raw_body_hex": b_cm.hex(), "receipt_env": rcpt_env}

    # 9.1 L13862 (WIRE_MEMBER RR + WC): len(rcpt_settlements) != len(durable_res_lines)
    add(
        "d19-mc6-commit-settlement-count-mismatch-refuse",
        ["SL-GRNT-007"],
        "commit_edge",
        _mk_commit_fx("len-mis", empty_settlements=True),
        "REFUSE",
        "WIRE_MEMBER",
        "Cluster C6 (commit_result L13862): Receipt settlements count != durable reservation lines refuses WIRE_MEMBER.",
    )

    # 9.2 L13887 (WIRE_MEMBER RR + WC): actual_quota_usage key unparseable by _normalize_qkey -> ValueError -> WIRE_MEMBER!
    cm_badk = _mk_commit_fx("bad-aqk", empty_settlements=False)
    cm_badk["actual_quota_usage"] = {"not_a_4_tuple_qkey": 1}
    add(
        "d19-mc6-commit-unparseable-actual-quota-key-refuse",
        ["SL-GRNT-007"],
        "commit_edge",
        cm_badk,
        "REFUSE",
        "WIRE_MEMBER",
        "Cluster C6 (commit_result L13887): Unparseable actual_quota_usage key refuses WIRE_MEMBER.",
    )

    # =========================================================================
    # SECTION 10: verify_session_open (L14079, L14093/14094, L14117, L14135,
    #             L14140, L14226, L14269/14270, L14279, L14304)
    # =========================================================================
    def _mk_sess_open_fx(tag: str) -> dict[str, Any]:
        fx_s = rm._base_invocation_fixture()
        g_s = fx_s["bundle"]["grants"][0]
        gid_s = sl.object_id(g_s["payload"])
        itx_s = fx_s["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        so_p = {
            "exp": now0 + 300,
            "executor": {"key": fx_s["executor_cfg"]["key"], "name": fx_s["executor_cfg"]["name"]},
            "genesis": GENESIS_MAIN,
            "iat": now0 - 10,
            "network": "main",
            "nonce": _h32(f"so-n-{tag}"),
            "op": "open",
            "proof_path": [{"grant_id": gid_s, "issuance_txid": itx_s}],
            "quotas": [],
            "slot_binding": f"slot:{tag}",
            "type": "seallink-session-open/1",
        }
        return {"fx": fx_s, "g": g_s, "gid": gid_s, "itx": itx_s, "so_p": so_p}

    # 10.1 L14079 (or->and): sp["network"] != pinned_network while cb_err is None & sp.genesis == GENESIS_MAIN
    sf_net = _mk_sess_open_fx("badnet")
    so_badnet = sl.sign_envelope({**sf_net["so_p"], "network": "regtest"}, [sf_net["fx"]["_keys"]["agent_req"]["sk"]])
    add(
        "d19-mc6-so-network-mismatch-refuse",
        ["SL-GRNT-013"],
        "session_lifecycle",
        {
            "executor_cfg": sf_net["fx"]["executor_cfg"],
            "journal": {"journal_id": _h32("so-net-j")},
            "steps": [{"bundle": sf_net["fx"]["bundle"], "chain": sf_net["fx"]["chain"], "kind": "session_open", "label": "badnet", "session_open": so_badnet, "want_refusal": "CHAIN_MISMATCH", "want_verdict": "REFUSE"}],
        },
        "ADMIT",
        None,
        "Cluster C6 (verify_session_open L14079): SessionOpen network mismatch refuses CHAIN_MISMATCH.",
        module="bearer-sessions",
    )

    # 10.2 L14093 (<-><=) + L14094 (INVOKE_REPLAY RR + WC): recovery_boundary_header_time exact boundary (iat == cutoff ADMIT vs iat == cutoff - 1 REFUSE INVOKE_REPLAY)!
    rec_cutoff_t = now0 - 100
    for lbl_rb, iat_rb, ev_rb, ec_rb in [("eq-admit", rec_cutoff_t, "ADMIT", None), ("lt-refuse", rec_cutoff_t - 1, "REFUSE", "INVOKE_REPLAY")]:
        sf_rb = _mk_sess_open_fx(f"rec-{lbl_rb}")
        so_rb = sl.sign_envelope({**sf_rb["so_p"], "iat": iat_rb}, [sf_rb["fx"]["_keys"]["agent_req"]["sk"]])
        j_rb = {
            "chain_scope": ["main", GENESIS_MAIN],
            "initial_entries": [
                {
                    "body": {
                        "boundary_header_time": rec_cutoff_t,
                        "boundary_height": tip0 - 10,
                        "fenced_at": rec_cutoff_t - 8000,
                        "new_write_token": 2,
                        "prev_write_token": 1,
                    },
                    "kind": "recovery",
                }
            ],
            "journal_id": _h32(f"so-rb-j-{lbl_rb}"),
        }
        add(
            f"d19-mc6-so-recovery-cutoff-{lbl_rb}",
            ["SL-GRNT-013", "SL-GRNT-008"],
            "session_lifecycle",
            {
                "executor_cfg": sf_rb["fx"]["executor_cfg"],
                "journal": j_rb,
                "steps": [{"bundle": sf_rb["fx"]["bundle"], "chain": sf_rb["fx"]["chain"], "kind": "session_open", "label": lbl_rb, "session_open": so_rb, "want_refusal": ec_rb, "want_verdict": ev_rb}],
            },
            "ADMIT",
            None,
            f"Cluster C6 (verify_session_open L14093/L14094): Recovery boundary cutoff iat ({lbl_rb}) yields {ev_rb}/{ec_rb}.",
            module="bearer-sessions",
        )

    # 10.3 L14117 (or->and): depth-2 proof_path with root present & leaf absent + nonce pre-seeded -> Original SESSION_INVALID, Mutant INVOKE_REPLAY (0 KeyError!)
    dfx_som = rm._delegation_fx()
    rg_som = dfx_som["bundle"]["grants"][0]
    cg_som = dfx_som["bundle"]["grants"][1]
    n_som = _h32("so-miss-leaf-n")
    so_som = sl.sign_envelope(
        {
            "exp": now0 + 300,
            "executor": {"key": dfx_som["executor_cfg"]["key"], "name": dfx_som["executor_cfg"]["name"]},
            "genesis": GENESIS_MAIN,
            "iat": now0 - 10,
            "network": "main",
            "nonce": n_som,
            "op": "open",
            "proof_path": dfx_som["invocation"]["payload"]["proof_path"],
            "quotas": cg_som["payload"]["capabilities"][0]["quotas"],
            "slot_binding": "slot:som",
            "type": "seallink-session-open/1",
        },
        [dfx_som["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d19-mc6-so-missing-leaf-grant-before-nonce-refuse",
        ["SL-GRNT-013"],
        "session_lifecycle",
        {
            "executor_cfg": dfx_som["executor_cfg"],
            "journal": {"journal_id": _h32("so-som-j"), "nonces": {sl.object_id(cg_som["payload"]): n_som}},
            "steps": [{"bundle": {"grants": [rg_som]}, "chain": dfx_som["chain"], "kind": "session_open", "label": "miss-leaf", "session_open": so_som, "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"}],
        },
        "ADMIT",
        None,
        "Cluster C6 (verify_session_open L14117): Missing leaf grant in depth-2 bundle refuses SESSION_INVALID before replay nonce check.",
        module="bearer-sessions",
    )

    # 10.4 L14135 (or->and) + L14140 (or->and): FIDO2 key recipient on verify_session_open
    # (a) L14135: no expected_rp_id -> Original WIRE_SIGNATURE, Mutant ADMITS!
    # (b) L14140: expected_rp_id="other.example.org" + expected_hosts=["mail.example.org"] -> Original WIRE_SIGNATURE, Mutant ADMITS!
    for lbl_sf2, ecfg_ovr_sf2 in [
        ("no-rpid", {}),
        ("rpid-mismatch", {"expected_hosts": ["mail.example.org"], "expected_rp_id": "other.example.org"}),
    ]:
        sf_f2 = _mk_sess_open_fx(f"f2-{lbl_sf2}")
        f2_sk_so = sl.deterministic_p256_privkey(f"mc6-so-f2-{lbl_sf2}")
        f2_pk_so = sl.p256_compressed_pubkey(f2_sk_so)
        gp_sf2 = copy.deepcopy(sf_f2["g"]["payload"])
        gp_sf2["recipient"] = {"alg": "fido2-es256", "key": f2_pk_so, "mode": "key", "presence": "uv", "rp_id": "mail.example.org"}
        g_sf2, gid_sf2, itx_sf2 = _reanchor_mail_grant(sf_f2["fx"], gp_sf2)
        so_f2 = sl.sign_envelope(
            {**sf_f2["so_p"], "proof_path": [{"grant_id": gid_sf2, "issuance_txid": itx_sf2}]},
            [f2_sk_so],
            alg="fido2-es256",
            rp_id="mail.example.org",
            origin="https://mail.example.org",
            fido2_flags=0x05,
        )
        add(
            f"d19-mc6-so-fido2-key-{lbl_sf2}-refuse",
            ["SL-GRNT-013", "SL-WIRE-013"],
            "session_lifecycle",
            {
                "enabled_modules": ["core", "bearer-sessions", "webauthn-fido2"],
                "executor_cfg": {**sf_f2["fx"]["executor_cfg"], **ecfg_ovr_sf2},
                "journal": {"journal_id": _h32(f"so-f2-j-{lbl_sf2}")},
                "steps": [{"bundle": {"grants": [g_sf2], "manifests": sf_f2["fx"]["bundle"]["manifests"]}, "chain": sf_f2["fx"]["chain"], "kind": "session_open", "label": lbl_sf2, "session_open": so_f2, "want_refusal": "WIRE_SIGNATURE", "want_verdict": "REFUSE"}],
            },
            "ADMIT",
            None,
            f"Cluster C6 (verify_session_open L14135/L14140): FIDO2 key recipient session open ({lbl_sf2}) refuses WIRE_SIGNATURE.",
            module="bearer-sessions",
        )

    # Note: verify_session_open L14226 (ward issuer self-close -> WIRE_SIGNATURE) requires `trusted_origin_issuer_pins`
    # on the `session_lifecycle` runner, which is not yet listed in schemas/runner-contract.schema.json's closed
    # session_lifecycle inputs schema (reported to coordinator).

    # 10.6 L14269 (or->and) + L14270 (QUOTA_EXCEEDED RR + WC): mail/send grant HAS required quota, session_open omits it!
    sf_sq = _mk_sess_open_fx("miss-sq")
    gp_sq = copy.deepcopy(sf_sq["g"]["payload"])
    gp_sq["capabilities"] = [
        {"action": "mail/send", "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "messages", "window": "term"}], "target": "mailbox:id/alice:work"}
    ]
    g_sq, gid_sq, itx_sq = _reanchor_mail_grant(sf_sq["fx"], gp_sq)
    so_sq = sl.sign_envelope({**sf_sq["so_p"], "proof_path": [{"grant_id": gid_sq, "issuance_txid": itx_sq}], "quotas": []}, [sf_sq["fx"]["_keys"]["agent_req"]["sk"]])
    add(
        "d19-mc6-so-missing-required-session-quota-refuse",
        ["SL-GRNT-013", "SL-GRNT-007"],
        "session_lifecycle",
        {
            "executor_cfg": sf_sq["fx"]["executor_cfg"],
            "journal": {"journal_id": _h32("so-sq-j")},
            "steps": [{"bundle": sf_sq["fx"]["bundle"], "chain": sf_sq["fx"]["chain"], "kind": "session_open", "label": "no-sess-q", "session_open": so_sq, "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"}],
        },
        "ADMIT",
        None,
        "Cluster C6 (verify_session_open L14269/L14270): SessionOpen omitting required mail/send quota while grant has it refuses QUOTA_EXCEEDED.",
        module="bearer-sessions",
    )

    # 10.7 L14279 (QUOTA_EXCEEDED RR + WC — true old L14257): depth-2 parent template omits required calls quota on session_open!
    dfx_spq = rm._delegation_fx()
    rg_spqp = copy.deepcopy(dfx_spq["bundle"]["grants"][0]["payload"])
    req_q_spq = copy.deepcopy(dfx_spq["bundle"]["grants"][1]["payload"]["capabilities"][0]["quotas"][0])
    rg_spqp["capabilities"][0].pop("quotas", None)
    rg_spqp["delegate"]["groups"][0]["template"]["capabilities"][0].pop("quotas", None)
    rg_spqp["delegate"]["pools"] = []
    rg_spq = sl.sign_envelope(rg_spqp, [dfx_spq["_keys"]["alice_gr"]["sk"]])
    rgid_spq = sl.object_id(rg_spqp)
    cg_spqp = copy.deepcopy(dfx_spq["bundle"]["grants"][1]["payload"])
    cg_spqp["parent"]["grant_id"] = rgid_spq
    cg_spq = sl.sign_envelope(cg_spqp, [rm._kp("del-key")["sk"]])
    cgid_spq = sl.object_id(cg_spqp)
    itx_spq_r = dfx_spq["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    itx_spq_c = dfx_spq["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    dfx_spq["chain"]["txs"][itx_spq_r]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(rg_spq)).hex()
    dfx_spq["chain"]["txs"][itx_spq_c]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(cg_spq)).hex()
    so_spq = sl.sign_envelope(
        {
            "exp": now0 + 300,
            "executor": {"key": dfx_spq["executor_cfg"]["key"], "name": dfx_spq["executor_cfg"]["name"]},
            "genesis": GENESIS_MAIN,
            "iat": now0 - 10,
            "network": "main",
            "nonce": _h32("so-spq-n"),
            "op": "open",
            "proof_path": [{"grant_id": rgid_spq, "issuance_txid": itx_spq_r}, {"grant_id": cgid_spq, "issuance_txid": itx_spq_c}],
            "quotas": [req_q_spq],
            "slot_binding": "slot:spq",
            "type": "seallink-session-open/1",
        },
        [dfx_spq["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d19-mc6-so-depth2-parent-missing-req-quota-refuse",
        ["SL-GRNT-013", "SL-GRNT-010"],
        "session_lifecycle",
        {
            "executor_cfg": dfx_spq["executor_cfg"],
            "journal": {"journal_id": _h32("so-spq-j")},
            "steps": [{"bundle": {"grants": [rg_spq, cg_spq]}, "chain": dfx_spq["chain"], "kind": "session_open", "label": "parent-no-q", "session_open": so_spq, "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"}],
        },
        "ADMIT",
        None,
        "Cluster C6 (verify_session_open L14279): Depth-2 SessionOpen whose parent template omits required calls quota refuses QUOTA_EXCEEDED.",
        module="bearer-sessions",
    )

    # 10.8 L14304 (GRANT_CHILD_WIDER RR + WC): depth-1 delegating root whose delegate.pools exceeds root cap on session_open!
    dfx_sr85 = rm._delegation_fx()
    rg_sr85_p = copy.deepcopy(dfx_sr85["bundle"]["grants"][0]["payload"])
    rg_sr85_p["capabilities"][0]["quotas"] = [{**rg_sr85_p["capabilities"][0]["quotas"][0], "max": "5"}]
    rg_sr85_p["delegate"]["pools"] = [{**rg_sr85_p["delegate"]["pools"][0], "max": "10"}]
    rg_sr85_p["recipient"] = {"key": dfx_sr85["_keys"]["agent_req"]["xonly"], "mode": "key"}
    rg_sr85 = sl.sign_envelope(rg_sr85_p, [dfx_sr85["_keys"]["alice_gr"]["sk"]])
    rgid_sr85 = sl.object_id(rg_sr85_p)
    itx_sr85 = dfx_sr85["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    dfx_sr85["chain"]["txs"][itx_sr85]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(rg_sr85)).hex()
    so_sr85 = sl.sign_envelope(
        {
            "exp": now0 + 300,
            "executor": {"key": dfx_sr85["executor_cfg"]["key"], "name": dfx_sr85["executor_cfg"]["name"]},
            "genesis": GENESIS_MAIN,
            "iat": now0 - 10,
            "network": "main",
            "nonce": _h32("so-sr85-n"),
            "op": "open",
            "proof_path": [{"grant_id": rgid_sr85, "issuance_txid": itx_sr85}],
            "quotas": [{**rg_sr85_p["capabilities"][0]["quotas"][0], "max": "5"}],
            "slot_binding": "slot:sr85",
            "type": "seallink-session-open/1",
        },
        [dfx_sr85["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d19-mc6-so-depth1-r85-pool-exceeds-cap-refuse",
        ["SL-GRNT-013", "SL-GRNT-010"],
        "session_lifecycle",
        {
            "executor_cfg": dfx_sr85["executor_cfg"],
            "journal": {"journal_id": _h32("so-sr85-j")},
            "steps": [{"bundle": {"grants": [rg_sr85]}, "chain": dfx_sr85["chain"], "kind": "session_open", "label": "d1-r85", "session_open": so_sr85, "want_refusal": "GRANT_CHILD_WIDER", "want_verdict": "REFUSE"}],
        },
        "ADMIT",
        None,
        "Cluster C6 (verify_session_open L14304): Depth-1 SessionOpen on delegating root with pool.max > cap.max refuses GRANT_CHILD_WIDER.",
        module="bearer-sessions",
    )

    # =========================================================================
    # SECTION 11: _validate_session_contract_env (L14410, L14411, L14412, L14413, L14421 x2)
    # =========================================================================
    def _mk_direct_cbs_fx(tag: str, *, contract_ovr: dict[str, Any] | None = None, rebind_grant_cid: bool = True) -> dict[str, Any]:
        cfx_b = rm._contract_fx()
        c_b = copy.deepcopy(cfx_b["bundle"]["contract"])
        if contract_ovr:
            for k, v in contract_ovr.items():
                if k == "window" and isinstance(v, dict):
                    c_b["window"].update(v)
                else:
                    c_b[k] = v
        cid_b = sl.object_id(c_b)
        gp_b = copy.deepcopy(cfx_b["bundle"]["grants"][0]["payload"])
        if rebind_grant_cid:
            gp_b["contract_id"] = cid_b
        g_b = sl.sign_envelope(gp_b, [cfx_b["_keys"]["alice_gr"]["sk"]])
        gid_b = sl.object_id(gp_b)
        itx_b = cfx_b["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        cfx_b["chain"]["txs"][itx_b]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(g_b)).hex()
        tok_b = _h32(f"cbs-tok-{tag}")
        j_b = {
            "journal_id": _h32(f"cbs-j-{tag}"),
            "sessions": {
                sl.sha256(tok_b.encode("utf-8")).hex(): {
                    "closed": False,
                    "exp": now0 + 900,
                    "grant_id": gid_b,
                    "proof_path": [{"grant_id": gid_b, "issuance_txid": itx_b}],
                    "quotas": gp_b["capabilities"][0]["quotas"],
                    "recorded_at": now0 - 5,
                    "root_recent_height": int(cfx_b["chain"]["blocks"][gp_b["recent_block"]]),
                    "session_id": _h32(f"cbs-sid-{tag}"),
                    "slot_binding": f"slot:cbs-{tag}",
                }
            },
        }
        return {
            "action": cfx_b["invocation"]["payload"]["action"],
            "arguments": cfx_b["invocation"]["payload"]["arguments"],
            "chain": cfx_b["chain"],
            "contract_env": c_b,
            "disclosed_clauses": cfx_b["bundle"]["disclosed_clauses"],
            "executor_cfg": cfx_b["executor_cfg"],
            "grant_env": g_b,
            "journal": j_b,
            "slot_binding": f"slot:cbs-{tag}",
            "target": cfx_b["invocation"]["payload"]["target"],
            "token": tok_b,
        }

    # L14410 (or->and): rc.network != pinned_network (keep genesis==main, rebind grant.contract_id)
    add(
        "d19-mc6-bs-contract-network-mismatch-refuse",
        ["SL-GRNT-013", "SL-CONT-001"],
        "bearer_session",
        _mk_direct_cbs_fx("net", contract_ovr={"network": "regtest"}, rebind_grant_cid=True),
        "REFUSE",
        "SESSION_INVALID",
        "Cluster C6 (_validate_session_contract_env L14410): Contract network mismatch refuses SESSION_INVALID.",
        module="bearer-sessions",
    )
    # L14411 (or->and): rc.genesis != pinned_genesis (keep network==main, rebind grant.contract_id)
    add(
        "d19-mc6-bs-contract-genesis-mismatch-refuse",
        ["SL-GRNT-013", "SL-CONT-001"],
        "bearer_session",
        _mk_direct_cbs_fx("gen", contract_ovr={"genesis": _h32("cbs-wrong-gen")}, rebind_grant_cid=True),
        "REFUSE",
        "SESSION_INVALID",
        "Cluster C6 (_validate_session_contract_env L14411): Contract genesis mismatch refuses SESSION_INVALID.",
        module="bearer-sessions",
    )
    # L14412 (or->and) + L14413 (or->and, D=True, E=False, F=False -> 0 KeyError!): valid contract with seal & different object_id!
    add(
        "d19-mc6-bs-contract-id-mismatch-refuse",
        ["SL-GRNT-013", "SL-CONT-004"],
        "bearer_session",
        _mk_direct_cbs_fx("cid", contract_ovr={"contract_salt": _h32("cbs-diff-salt")}, rebind_grant_cid=False),
        "REFUSE",
        "SESSION_INVALID",
        "Cluster C6 (_validate_session_contract_env L14412/L14413): Contract object_id != expected_cid (with valid seal) refuses SESSION_INVALID.",
        module="bearer-sessions",
    )
    # L14421 (>=->> & or->and): cw.not_after_height == chain.tip_height exact equality!
    add(
        "d19-mc6-bs-contract-nah-exact-eq-refuse",
        ["SL-GRNT-013", "SL-CONT-004"],
        "bearer_session",
        _mk_direct_cbs_fx("nah", contract_ovr={"window": {"not_after_height": tip0}}, rebind_grant_cid=True),
        "REFUSE",
        "SESSION_INVALID",
        "Cluster C6 (_validate_session_contract_env L14421): Contract not_after_height == tip_height refuses SESSION_INVALID.",
        module="bearer-sessions",
    )

    # =========================================================================
    # SECTION 12: _verify_issuance_anchor_live (L14479, L14486, L14489, L14491,
    #             L14497, L14507)
    # =========================================================================
    # 12.1 L14479 (CHAIN_TX_CONSTRUCTION RR + WC): ptx_i is None (itx references missing prev_txid with valid prevout_script_pubkey_hex!)
    fx_mptx = rm._base_invocation_fixture()
    itx_mp = fx_mptx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    mp_pol = {"kind": "key", "pk": _kp("ial-mptx")["comp"]}
    mp_in = rm.make_policy_input(_h32("ial-absent-ptx"), 0, mp_pol)
    mp_in["prevout_script_pubkey_hex"] = _spk_hex(mp_pol)
    fx_mptx["chain"]["txs"][itx_mp]["inputs"].append(mp_in)
    add(
        "d19-mc6-ial-missing-prev-tx-refuse",
        ["SL-LDGR-005"],
        "invocation",
        {
            "_preserve_orphan_txids": [_h32("ial-absent-ptx")],
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_mptx["bundle"],
            "chain": fx_mptx["chain"],
            "executor_cfg": fx_mptx["executor_cfg"],
            "invocation": fx_mptx["invocation"],
            "journal": {"journal_id": _h32("ial-mptx-j")},
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Cluster C6 (_verify_issuance_anchor_live L14479): Issuance tx referencing absent prev_txid refuses CHAIN_TX_CONSTRUCTION.",
    )

    # 12.2 L14486 (CHAIN_TX_CONSTRUCTION RR + WC): linkage seal_tx confirmed at ph_i == a_h + 1 (> a_h)!
    fx_lgt = rm._base_invocation_fixture()
    itx_lgt = fx_lgt["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    stx_lgt = fx_lgt["bundle"]["grants"][0]["payload"]["revocation"]["seal"]["txid"]
    ah_lgt = int(fx_lgt["chain"]["txs"][itx_lgt]["confirmed_height"])
    fx_lgt["chain"]["txs"][stx_lgt]["confirmed_height"] = ah_lgt + 1
    add(
        "d19-mc6-ial-linkage-after-anchor-height-refuse",
        ["SL-LDGR-005"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_lgt["bundle"],
            "chain": fx_lgt["chain"],
            "executor_cfg": fx_lgt["executor_cfg"],
            "invocation": fx_lgt["invocation"],
            "journal": {"journal_id": _h32("ial-lgt-j")},
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Cluster C6 (_verify_issuance_anchor_live L14486): Linkage seal_tx confirmed after issuance anchor height (ph_i > a_h) refuses CHAIN_TX_CONSTRUCTION.",
        allow_malformed_chain=True,
    )

    # 12.3 L14489 (CHAIN_TX_CONSTRUCTION RR): non-linkage fee input confirmed at ph_i == a_h!
    fx_nlf = rm._base_invocation_fixture()
    itx_nlf = fx_nlf["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    ah_nlf = int(fx_nlf["chain"]["txs"][itx_nlf]["confirmed_height"])
    nlf_tx = _h32("ial-nlf-tx")
    nlf_pol = {"kind": "key", "pk": _kp("ial-nlf-k")["comp"]}
    fx_nlf["chain"]["txs"][nlf_tx] = {"confirmed_height": ah_nlf, "outputs": {"0": {"script_pubkey_hex": _spk_hex(nlf_pol)}}}
    fx_nlf["chain"]["txs"][itx_nlf]["inputs"].append(rm.make_policy_input(nlf_tx, 0, nlf_pol))
    add(
        "d19-mc6-ial-nonlinkage-same-height-refuse",
        ["SL-LDGR-005"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_nlf["bundle"],
            "chain": fx_nlf["chain"],
            "executor_cfg": fx_nlf["executor_cfg"],
            "invocation": fx_nlf["invocation"],
            "journal": {"journal_id": _h32("ial-nlf-j")},
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Cluster C6 (_verify_issuance_anchor_live L14489): Non-linkage fee input confirmed at ph_i == a_h refuses CHAIN_TX_CONSTRUCTION.",
    )

    # 12.4 L14491 (CHAIN_TX_CONSTRUCTION RR + WC — true old L14467): seal_tx is None while itx has valid older non-linkage input!
    fx_nstx = rm._base_invocation_fixture()
    itx_nstx = fx_nstx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    stx_nstx = fx_nstx["bundle"]["grants"][0]["payload"]["revocation"]["seal"]["txid"]
    ah_nstx = int(fx_nstx["chain"]["txs"][itx_nstx]["confirmed_height"])
    alt_in_tx = _h32("ial-alt-in")
    alt_in_pol = {"kind": "key", "pk": _kp("ial-alt-in-k")["comp"]}
    fx_nstx["chain"]["txs"][alt_in_tx] = {"confirmed_height": ah_nstx - 5, "outputs": {"0": {"script_pubkey_hex": _spk_hex(alt_in_pol)}}}
    fx_nstx["chain"]["txs"][itx_nstx]["inputs"] = [rm.make_policy_input(alt_in_tx, 0, alt_in_pol)]
    del fx_nstx["chain"]["txs"][stx_nstx]
    add(
        "d19-mc6-ial-seal-tx-absent-refuse",
        ["SL-LDGR-005"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_nstx["bundle"],
            "chain": fx_nstx["chain"],
            "executor_cfg": fx_nstx["executor_cfg"],
            "invocation": fx_nstx["invocation"],
            "journal": {"journal_id": _h32("ial-nstx-j")},
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Cluster C6 (_verify_issuance_anchor_live L14491): Missing seal_tx refuses CHAIN_TX_CONSTRUCTION (before evaluate_seal SEAL_UNAVAILABLE).",
    )

    # 12.5 L14497 (>=->>): seal_tx funding input ph_t == a_h exact equality!
    fx_pht = rm._base_invocation_fixture()
    itx_pht = fx_pht["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    stx_pht = fx_pht["bundle"]["grants"][0]["payload"]["revocation"]["seal"]["txid"]
    ah_pht = int(fx_pht["chain"]["txs"][itx_pht]["confirmed_height"])
    pht_fund_tx = _h32("ial-pht-fund")
    pht_pol = {"kind": "key", "pk": _kp("ial-pht-k")["comp"]}
    fx_pht["chain"]["txs"][stx_pht]["confirmed_height"] = ah_pht
    fx_pht["chain"]["txs"][pht_fund_tx] = {"confirmed_height": ah_pht, "outputs": {"0": {"script_pubkey_hex": _spk_hex(pht_pol)}}}
    fx_pht["chain"]["txs"][stx_pht]["inputs"] = [rm.make_policy_input(pht_fund_tx, 0, pht_pol)]
    add(
        "d19-mc6-ial-seal-funding-same-height-refuse",
        ["SL-LDGR-005"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_pht["bundle"],
            "chain": fx_pht["chain"],
            "executor_cfg": fx_pht["executor_cfg"],
            "invocation": fx_pht["invocation"],
            "journal": {"journal_id": _h32("ial-pht-j")},
        },
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "Cluster C6 (_verify_issuance_anchor_live L14497): seal_tx funding input confirmed at exact ph_t == a_h refuses CHAIN_TX_CONSTRUCTION.",
    )

    # 12.6 L14507 (GRANT_WINDOW_CLOSED RR + WC): issuer name registered strictly AFTER a_h (iss_upd_at_a == [])!
    fx_prereg = rm._base_invocation_fixture()
    itx_pr = fx_prereg["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    ah_pr = int(fx_prereg["chain"]["txs"][itx_pr]["confirmed_height"])
    al_man_pr = next(m for m in fx_prereg["bundle"]["manifests"].values() if m.get("owner") == "id/alice")
    fx_prereg["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice",
        fx_prereg["_alice_reg"],
        fx_prereg["_alice_owner_pol"],
        {"link": {"grant": fx_prereg["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(al_man_pr), "s": 1}},
        first_height=ah_pr + 1,
        update_height=ah_pr + 2,
    )
    add(
        "d19-mc6-ial-pre-registration-anchor-refuse",
        ["SL-GRNT-004", "SL-LDGR-007"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_prereg["bundle"],
            "chain": fx_prereg["chain"],
            "executor_cfg": fx_prereg["executor_cfg"],
            "invocation": fx_prereg["invocation"],
            "journal": {"journal_id": _h32("ial-pr-j")},
        },
        "REFUSE",
        "NAME_OWNER_MISMATCH",
        "Cluster C6 (D25-FIX-11 / H06): Grant citing recent_block before issuer name firstupdate height has no baseline <= recent_block_height and refuses NAME_OWNER_MISMATCH at Step 7.",
    )

    # =========================================================================
    # SECTION 13: _validate_session_backing_grant (L14546, L14593, L14598/14599, L14600)
    #             & verify_bearer_session / _bucket_for (L14855, L14877, L14919, L14934,
    #             L15050, L15094, L15100)
    # =========================================================================
    # 13.1 L14546 (and->or): ok_g==True, sl.object_id(rg.payload) != gid (include valid proof_path so L22210 and->or mutant ADMITS cleanly under D27-FORK-4!)
    fx_bsgid = rm._base_invocation_fixture()
    g_bsgid = fx_bsgid["bundle"]["grants"][0]
    itx_bsgid = fx_bsgid["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    tok_bsgid = _h32("bs-gid-mis-tok")
    j_bsgid = {
        "journal_id": _h32("bs-gid-mis-j"),
        "sessions": {
            sl.sha256(tok_bsgid.encode("utf-8")).hex(): {
                "closed": False,
                "exp": now0 + 600,
                "grant_id": _h32("different-sess-gid"),
                "proof_path": [{"grant_id": _h32("different-sess-gid"), "issuance_txid": itx_bsgid}],
                "quotas": [],
                "recorded_at": now0 - 5,
                "root_recent_height": int(fx_bsgid["chain"]["blocks"][g_bsgid["payload"]["recent_block"]]),
                "session_id": _h32("bs-gid-mis-sid"),
                "slot_binding": "slot:gid-mis",
            }
        },
    }
    add(
        "d19-mc6-bs-grant-id-mismatch-refuse",
        ["SL-GRNT-013"],
        "bearer_session",
        {
            "action": "mail/read",
            "actual_message_meta": {"folder": "Invoices"},
            "arguments": {"folder": "Invoices", "message_id": "m1"},
            "chain": fx_bsgid["chain"],
            "executor_cfg": fx_bsgid["executor_cfg"],
            "grant_env": g_bsgid,
            "journal": j_bsgid,
            "manifests": fx_bsgid["bundle"]["manifests"],
            "slot_binding": "slot:gid-mis",
            "target": "mailbox:id/alice:work",
            "token": tok_bsgid,
        },
        "REFUSE",
        "SESSION_INVALID",
        "Cluster C6 (_validate_session_backing_grant L14546): Presented valid grant_env with object_id != session.grant_id refuses SESSION_INVALID.",
        module="bearer-sessions",
    )

    # 13.2 L14593 (or->and): depth-2 bearer_session where parent_grant_env is valid delegating grant with object_id != parent_gid (seed valid proof_path + 0x01 anchor for alt parent so mutant ADMITS!)
    dfx_bpg = rm._delegation_fx()
    rg_bpg_alt_p = copy.deepcopy(dfx_bpg["bundle"]["grants"][0]["payload"])
    rg_bpg_alt_p["not_after_height"] = int(rg_bpg_alt_p["not_after_height"]) - 1
    rg_bpg_alt = sl.sign_envelope(rg_bpg_alt_p, [dfx_bpg["_keys"]["alice_gr"]["sk"]])
    cg_bpg = dfx_bpg["bundle"]["grants"][1]
    cgid_bpg = sl.object_id(cg_bpg["payload"])
    pitx_bpg = dfx_bpg["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    opr_bpg_p = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(rg_bpg_alt), "grant_id": sl.object_id(rg_bpg_alt_p), "type": "seallink-issuance/1"}).hex()).hex()
    dfx_bpg["chain"]["txs"][pitx_bpg]["opreturn_hex"] = opr_bpg_p
    dfx_bpg["chain"]["txs"][pitx_bpg]["outputs"] = {"0": {"script_pubkey_hex": opr_bpg_p, "value_sat": 0}}
    tok_bpg = _h32("bs-pgid-tok")
    j_bpg = {
        "journal_id": _h32("bs-pgid-j"),
        "sessions": {
            sl.sha256(tok_bpg.encode("utf-8")).hex(): {
                "closed": False,
                "exp": now0 + 600,
                "grant_id": cgid_bpg,
                "proof_path": copy.deepcopy(dfx_bpg["invocation"]["payload"]["proof_path"]),
                "quotas": cg_bpg["payload"]["capabilities"][0]["quotas"],
                "recorded_at": now0 - 5,
                "root_recent_height": int(dfx_bpg["chain"]["blocks"][rg_bpg_alt_p["recent_block"]]),
                "session_id": _h32("bs-pgid-sid"),
                "slot_binding": "slot:pgid",
            }
        },
    }
    add(
        "d19-mc6-bs-parent-grant-id-mismatch-refuse",
        ["SL-GRNT-013", "SL-GRNT-010"],
        "bearer_session",
        {
            "action": dfx_bpg["invocation"]["payload"]["action"],
            "arguments": dfx_bpg["invocation"]["payload"]["arguments"],
            "chain": dfx_bpg["chain"],
            "executed_resource_path": dfx_bpg["executed_resource_path"],
            "executor_cfg": dfx_bpg["executor_cfg"],
            "grant_env": cg_bpg,
            "journal": j_bpg,
            "parent_grant_env": rg_bpg_alt,
            "raw_input_hex": dfx_bpg["raw_input_hex"],
            "slot_binding": "slot:pgid",
            "target": dfx_bpg["invocation"]["payload"]["target"],
            "token": tok_bpg,
        },
        "REFUSE",
        "SESSION_INVALID",
        "Cluster C6 (_validate_session_backing_grant L14593): Valid parent_grant_env with object_id != leaf.parent.grant_id refuses SESSION_INVALID.",
        module="bearer-sessions",
    )

    # 13.3 L14598 (or->and) + L14599 (or->and, B=True, C=False -> 0 KeyError!): parent_gp.genesis != pinned_genesis (network=="main", has "delegate", seed valid proof_path + 0x01 anchors!)
    dfx_pgen = rm._delegation_fx()
    rg_pgen_p = copy.deepcopy(dfx_pgen["bundle"]["grants"][0]["payload"])
    rg_pgen_p["genesis"] = _h32("bs-wrong-pgen")
    rg_pgen = sl.sign_envelope(rg_pgen_p, [dfx_pgen["_keys"]["alice_gr"]["sk"]])
    rgid_pgen = sl.object_id(rg_pgen_p)
    cg_pgen_p = copy.deepcopy(dfx_pgen["bundle"]["grants"][1]["payload"])
    cg_pgen_p["parent"]["grant_id"] = rgid_pgen
    cg_pgen = sl.sign_envelope(cg_pgen_p, [rm._kp("del-key")["sk"]])
    cgid_pgen = sl.object_id(cg_pgen_p)
    pitx_pgen = dfx_pgen["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    citx_pgen = dfx_pgen["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    opr_pgen_p = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": rg_pgen_p["genesis"], "grant_content_addr": sl.content_addr(rg_pgen), "grant_id": rgid_pgen, "type": "seallink-issuance/1"}).hex()).hex()
    opr_pgen_c = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(cg_pgen), "grant_id": cgid_pgen, "type": "seallink-issuance/1"}).hex()).hex()
    dfx_pgen["chain"]["txs"][pitx_pgen]["opreturn_hex"] = opr_pgen_p
    dfx_pgen["chain"]["txs"][pitx_pgen]["outputs"] = {"0": {"script_pubkey_hex": opr_pgen_p, "value_sat": 0}}
    dfx_pgen["chain"]["txs"][citx_pgen]["opreturn_hex"] = opr_pgen_c
    dfx_pgen["chain"]["txs"][citx_pgen]["outputs"] = {"0": {"script_pubkey_hex": opr_pgen_c, "value_sat": 0}}
    tok_pgen = _h32("bs-pgen-tok")
    j_pgen = {
        "journal_id": _h32("bs-pgen-j"),
        "sessions": {
            sl.sha256(tok_pgen.encode("utf-8")).hex(): {
                "closed": False,
                "exp": now0 + 600,
                "grant_id": cgid_pgen,
                "proof_path": [{"grant_id": rgid_pgen, "issuance_txid": pitx_pgen}, {"grant_id": cgid_pgen, "issuance_txid": citx_pgen}],
                "quotas": cg_pgen_p["capabilities"][0]["quotas"],
                "recorded_at": now0 - 5,
                "root_recent_height": int(dfx_pgen["chain"]["blocks"][rg_pgen_p["recent_block"]]),
                "session_id": _h32("bs-pgen-sid"),
                "slot_binding": "slot:pgen",
            }
        },
    }
    add(
        "d19-mc6-bs-parent-genesis-mismatch-refuse",
        ["SL-GRNT-013", "SL-GRNT-010"],
        "bearer_session",
        {
            "action": dfx_pgen["invocation"]["payload"]["action"],
            "arguments": dfx_pgen["invocation"]["payload"]["arguments"],
            "chain": dfx_pgen["chain"],
            "executed_resource_path": dfx_pgen["executed_resource_path"],
            "executor_cfg": dfx_pgen["executor_cfg"],
            "grant_env": cg_pgen,
            "journal": j_pgen,
            "parent_grant_env": rg_pgen,
            "raw_input_hex": dfx_pgen["raw_input_hex"],
            "slot_binding": "slot:pgen",
            "target": dfx_pgen["invocation"]["payload"]["target"],
            "token": tok_pgen,
        },
        "REFUSE",
        "SESSION_INVALID",
        "Cluster C6 (_validate_session_backing_grant L14598/L14599): Delegating parent grant with wrong genesis refuses SESSION_INVALID.",
        module="bearer-sessions",
    )

    # 13.4 L14600 (<-><=): parent_gp.not_after_height == chain.tip_height exact equality!
    dfx_pnah = rm._delegation_fx()
    rg_pnah_p = copy.deepcopy(dfx_pnah["bundle"]["grants"][0]["payload"])
    rg_pnah_p["not_after_height"] = tip0
    rg_pnah = sl.sign_envelope(rg_pnah_p, [dfx_pnah["_keys"]["alice_gr"]["sk"]])
    rgid_pnah = sl.object_id(rg_pnah_p)
    cg_pnah_p = copy.deepcopy(dfx_pnah["bundle"]["grants"][1]["payload"])
    cg_pnah_p["parent"]["grant_id"] = rgid_pnah
    cg_pnah = sl.sign_envelope(cg_pnah_p, [rm._kp("del-key")["sk"]])
    cgid_pnah = sl.object_id(cg_pnah_p)
    pitx_pnah = dfx_pnah["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    citx_pnah = dfx_pnah["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    opr_pnah_p = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(rg_pnah), "grant_id": rgid_pnah, "type": "seallink-issuance/1"}).hex()).hex()
    opr_pnah_c = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(cg_pnah), "grant_id": cgid_pnah, "type": "seallink-issuance/1"}).hex()).hex()
    dfx_pnah["chain"]["txs"][pitx_pnah]["opreturn_hex"] = opr_pnah_p
    dfx_pnah["chain"]["txs"][pitx_pnah]["outputs"] = {"0": {"script_pubkey_hex": opr_pnah_p, "value_sat": 0}}
    dfx_pnah["chain"]["txs"][citx_pnah]["opreturn_hex"] = opr_pnah_c
    dfx_pnah["chain"]["txs"][citx_pnah]["outputs"] = {"0": {"script_pubkey_hex": opr_pnah_c, "value_sat": 0}}
    tok_pnah = _h32("bs-pnah-tok")
    j_pnah = {
        "journal_id": _h32("bs-pnah-j"),
        "sessions": {
            sl.sha256(tok_pnah.encode("utf-8")).hex(): {
                "closed": False,
                "exp": now0 + 600,
                "grant_id": cgid_pnah,
                "proof_path": [{"grant_id": rgid_pnah, "issuance_txid": pitx_pnah}, {"grant_id": cgid_pnah, "issuance_txid": citx_pnah}],
                "quotas": cg_pnah_p["capabilities"][0]["quotas"],
                "recorded_at": now0 - 5,
                "root_recent_height": int(dfx_pnah["chain"]["blocks"][rg_pnah_p["recent_block"]]),
                "session_id": _h32("bs-pnah-sid"),
                "slot_binding": "slot:pnah",
            }
        },
    }
    add(
        "d19-mc6-bs-parent-nah-exact-eq-refuse",
        ["SL-GRNT-013", "SL-GRNT-010"],
        "bearer_session",
        {
            "action": dfx_pnah["invocation"]["payload"]["action"],
            "arguments": dfx_pnah["invocation"]["payload"]["arguments"],
            "chain": dfx_pnah["chain"],
            "executed_resource_path": dfx_pnah["executed_resource_path"],
            "executor_cfg": dfx_pnah["executor_cfg"],
            "grant_env": cg_pnah,
            "journal": j_pnah,
            "parent_grant_env": rg_pnah,
            "raw_input_hex": dfx_pnah["raw_input_hex"],
            "slot_binding": "slot:pnah",
            "target": dfx_pnah["invocation"]["payload"]["target"],
            "token": tok_pnah,
        },
        "REFUSE",
        "SESSION_INVALID",
        "Cluster C6 (_validate_session_backing_grant L14600): Parent grant not_after_height == tip_height refuses SESSION_INVALID.",
        module="bearer-sessions",
    )

    # 13.5 L14855 (SESSION_INVALID RR + WC): malformed bearer token format (not 64 lowercase hex!)
    fx_btok = rm._base_invocation_fixture()
    g_btok = fx_btok["bundle"]["grants"][0]
    gid_btok = sl.object_id(g_btok["payload"])
    bad_tok_str = "NOT-64-HEX-TOKEN"
    j_btok = {
        "journal_id": _h32("bs-btok-j"),
        "sessions": {
            sl.sha256(bad_tok_str.encode("utf-8")).hex(): {
                "closed": False,
                "exp": now0 + 600,
                "grant_id": gid_btok,
                "proof_path": copy.deepcopy(fx_btok["invocation"]["payload"]["proof_path"]),
                "quotas": [],
                "recorded_at": now0 - 5,
                "root_recent_height": int(fx_btok["chain"]["blocks"][g_btok["payload"]["recent_block"]]),
                "session_id": _h32("bs-btok-sid"),
                "slot_binding": "slot:btok",
            }
        },
    }
    add(
        "d19-mc6-bs-malformed-token-refuse",
        ["SL-GRNT-013"],
        "bearer_session",
        {
            "action": "mail/read",
            "actual_message_meta": {"folder": "Invoices"},
            "arguments": {"folder": "Invoices", "message_id": "m1"},
            "chain": fx_btok["chain"],
            "executor_cfg": fx_btok["executor_cfg"],
            "grant_env": g_btok,
            "journal": j_btok,
            "manifests": fx_btok["bundle"]["manifests"],
            "slot_binding": "slot:btok",
            "target": "mailbox:id/alice:work",
            "token": bad_tok_str,
        },
        "REFUSE",
        "SESSION_INVALID",
        "Cluster C6 (verify_bearer_session L14855): Non-64-hex bearer token refuses SESSION_INVALID.",
        module="bearer-sessions",
    )

    # 13.6 L14877 (SESSION_INVALID RR + WC — true old L14853): opener_auth_seal closed in journal while unspent on-chain!
    fx_oac = rm._base_invocation_fixture()
    g_oac = fx_oac["bundle"]["grants"][0]
    gid_oac = sl.object_id(g_oac["payload"])
    oa_pol = {"kind": "key", "pk": _kp("bs-oa-k")["comp"]}
    oa_tx = _h32("bs-oa-tx")
    fx_oac["chain"]["txs"][oa_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(oa_pol)}}}
    oa_seal = {"script_policy": oa_pol, "txid": oa_tx, "vout": 0}
    tok_oac = _h32("bs-oac-tok")
    j_oac = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [
            {"body": {"cause": "SEAL_SPENT", "observed_at": now0, "observed_height": tip0, "subject": {"outpoint": {"txid": oa_tx, "vout": 0}, "subject_kind": "seal"}}, "kind": "closure"}
        ],
        "journal_id": _h32("bs-oac-j"),
        "sessions": {
            sl.sha256(tok_oac.encode("utf-8")).hex(): {
                "closed": False,
                "exp": now0 + 600,
                "grant_id": gid_oac,
                "opener_auth_seal": oa_seal,
                "proof_path": copy.deepcopy(fx_oac["invocation"]["payload"]["proof_path"]),
                "quotas": [],
                "recorded_at": now0 - 5,
                "root_recent_height": int(fx_oac["chain"]["blocks"][g_oac["payload"]["recent_block"]]),
                "session_id": _h32("bs-oac-sid"),
                "slot_binding": "slot:oac",
            }
        },
    }
    add(
        "d19-mc6-bs-opener-auth-seal-closed-in-journal-refuse",
        ["SL-GRNT-013"],
        "bearer_session",
        {
            "action": "mail/read",
            "actual_message_meta": {"folder": "Invoices"},
            "arguments": {"folder": "Invoices", "message_id": "m1"},
            "chain": fx_oac["chain"],
            "executor_cfg": fx_oac["executor_cfg"],
            "grant_env": g_oac,
            "journal": j_oac,
            "manifests": fx_oac["bundle"]["manifests"],
            "slot_binding": "slot:oac",
            "target": "mailbox:id/alice:work",
            "token": tok_oac,
        },
        "REFUSE",
        "SESSION_INVALID",
        "Cluster C6 (verify_bearer_session L14877): Durable journal closure on opener_auth_seal halts bearer session with SESSION_INVALID.",
        module="bearer-sessions",
    )

    # 13.7 L14919 (INVOKE_ACTION_DENIED RR + WC): action not in executor_cfg["actions"]!
    fx_bact = rm._base_invocation_fixture()
    g_bact = fx_bact["bundle"]["grants"][0]
    gid_bact = sl.object_id(g_bact["payload"])
    itx_bact = fx_bact["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    tok_bact = _h32("bs-act-tok")
    j_bact = {
        "journal_id": _h32("bs-act-j"),
        "sessions": {
            sl.sha256(tok_bact.encode("utf-8")).hex(): {
                "closed": False,
                "exp": now0 + 600,
                "grant_id": gid_bact,
                "proof_path": [{"grant_id": gid_bact, "issuance_txid": itx_bact}],
                "quotas": [],
                "recorded_at": now0 - 5,
                "root_recent_height": int(fx_bact["chain"]["blocks"][g_bact["payload"]["recent_block"]]),
                "session_id": _h32("bs-act-sid"),
                "slot_binding": "slot:act",
            }
        },
    }
    add(
        "d19-mc6-bs-action-not-enabled-on-executor-refuse",
        ["SL-GRNT-013"],
        "bearer_session",
        {
            "action": "mail/read",
            "actual_message_meta": {"folder": "Invoices"},
            "arguments": {"folder": "Invoices", "message_id": "m1"},
            "chain": fx_bact["chain"],
            "executor_cfg": {**fx_bact["executor_cfg"], "actions": ["mail/list"]},
            "grant_env": g_bact,
            "journal": j_bact,
            "manifests": fx_bact["bundle"]["manifests"],
            "slot_binding": "slot:act",
            "target": "mailbox:id/alice:work",
            "token": tok_bact,
        },
        "REFUSE",
        "INVOKE_ACTION_DENIED",
        "Cluster C6 (verify_bearer_session L14919): Action absent from executor_cfg.actions refuses INVOKE_ACTION_DENIED.",
        module="bearer-sessions",
    )

    # 13.8 L14934 (and->or): executor_ref bearer_session where holder manifest provider matches service_type=="mail" but label=="personal" != "work"!
    eref_bs = _mk_eref_fx("bs-lbl", holder_prov_label="personal")
    tok_ebs = _h32("bs-eref-tok")
    j_ebs = {
        "journal_id": _h32("bs-eref-j"),
        "sessions": {
            sl.sha256(tok_ebs.encode("utf-8")).hex(): {
                "closed": False,
                "exp": now0 + 600,
                "grant_id": eref_bs["gid"],
                "proof_path": [{"grant_id": eref_bs["gid"], "issuance_txid": eref_bs["itx"]}],
                "quotas": [],
                "recorded_at": now0 - 5,
                "root_recent_height": int(eref_bs["fx"]["chain"]["blocks"][eref_bs["g"]["payload"]["recent_block"]]),
                "session_id": _h32("bs-eref-sid"),
                "slot_binding": "slot:ebs",
            }
        },
    }
    add(
        "d19-mc6-bs-eref-provider-label-mismatch-refuse",
        ["SL-GRNT-013", "SL-SERV-001"],
        "bearer_session",
        {
            "action": "mail/read",
            "actual_message_meta": {"folder": "Invoices"},
            "arguments": {"folder": "Invoices", "message_id": "m1"},
            "chain": eref_bs["fx"]["chain"],
            "executor_cfg": eref_bs["fx"]["executor_cfg"],
            "grant_env": eref_bs["g"],
            "journal": j_ebs,
            "manifests": eref_bs["fx"]["bundle"]["manifests"],
            "slot_binding": "slot:ebs",
            "target": "mailbox:id/alice:work",
            "token": tok_ebs,
        },
        "REFUSE",
        "SERVICE_PROVIDER_UNBOUND",
        "Cluster C6 (verify_bearer_session L14934): executor_ref bearer session with mismatched provider label refuses SERVICE_PROVIDER_UNBOUND.",
        module="bearer-sessions",
    )

    # 13.9 L15050 (or->and): bearer_session on mail/send where grant HAS required quota & session omits it!
    fx_bsq = rm._base_invocation_fixture()
    gp_bsq = copy.deepcopy(fx_bsq["bundle"]["grants"][0]["payload"])
    gp_bsq["capabilities"] = [
        {"action": "mail/send", "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "messages", "window": "term"}], "target": "mailbox:id/alice:work"}
    ]
    g_bsq, gid_bsq, itx_bsq = _reanchor_mail_grant(fx_bsq, gp_bsq)
    tok_bsq = _h32("bs-bsq-tok")
    j_bsq = {
        "journal_id": _h32("bs-bsq-j"),
        "sessions": {
            sl.sha256(tok_bsq.encode("utf-8")).hex(): {
                "closed": False,
                "exp": now0 + 600,
                "grant_id": gid_bsq,
                "proof_path": [{"grant_id": gid_bsq, "issuance_txid": itx_bsq}],
                "quotas": [],
                "recorded_at": now0 - 5,
                "root_recent_height": int(fx_bsq["chain"]["blocks"][gp_bsq["recent_block"]]),
                "session_id": _h32("bs-bsq-sid"),
                "slot_binding": "slot:bsq",
            }
        },
    }
    _bsq_raw_body = b"m" * 10
    add(
        "d19-mc6-bs-missing-required-session-quota-refuse",
        ["SL-GRNT-013", "SL-GRNT-007"],
        "bearer_session",
        {
            "action": "mail/send",
            "arguments": {"body_sha256": sl.sha256(_bsq_raw_body).hex(), "size_bytes": "10", "subject": "hi", "to": "bob@example.org"},
            "chain": fx_bsq["chain"],
            "executor_cfg": fx_bsq["executor_cfg"],
            "grant_env": g_bsq,
            "journal": j_bsq,
            "manifests": fx_bsq["bundle"]["manifests"],
            "raw_body_hex": _bsq_raw_body.hex(),
            "slot_binding": "slot:bsq",
            "target": "mailbox:id/alice:work",
            "token": tok_bsq,
        },
        "REFUSE",
        "QUOTA_EXCEEDED",
        "Cluster C6 (verify_bearer_session L15050): Bearer session omitting required mail/send quota while grant includes it refuses QUOTA_EXCEEDED.",
        module="bearer-sessions",
    )

    # 13.10 L15094 (GRANT_CHILD_WIDER RR + WC): depth-1 direct bearer_session on delegating root violating R8.5!
    tok_br85_1 = _h32("bs-r85-1-tok")
    j_br85_1 = {
        "journal_id": _h32("bs-r85-1-j"),
        "sessions": {
            sl.sha256(tok_br85_1.encode("utf-8")).hex(): {
                "closed": False,
                "exp": now0 + 600,
                "grant_id": rgid_sr85,
                "proof_path": [{"grant_id": rgid_sr85, "issuance_txid": itx_sr85}],
                "quotas": [{**rg_sr85_p["capabilities"][0]["quotas"][0], "max": "5"}],
                "recorded_at": now0 - 5,
                "root_recent_height": int(dfx_sr85["chain"]["blocks"][rg_sr85_p["recent_block"]]),
                "session_id": _h32("bs-r85-1-sid"),
                "slot_binding": "slot:br85-1",
            }
        },
    }
    add(
        "d19-mc6-bs-depth1-r85-pool-exceeds-cap-refuse",
        ["SL-GRNT-013", "SL-GRNT-010"],
        "bearer_session",
        {
            "action": dfx_sr85["invocation"]["payload"]["action"],
            "arguments": dfx_sr85["invocation"]["payload"]["arguments"],
            "chain": dfx_sr85["chain"],
            "executed_resource_path": dfx_sr85["executed_resource_path"],
            "executor_cfg": dfx_sr85["executor_cfg"],
            "grant_env": rg_sr85,
            "journal": j_br85_1,
            "raw_input_hex": dfx_sr85["raw_input_hex"],
            "slot_binding": "slot:br85-1",
            "target": dfx_sr85["invocation"]["payload"]["target"],
            "token": tok_br85_1,
        },
        "REFUSE",
        "GRANT_CHILD_WIDER",
        "Cluster C6 (verify_bearer_session L15094): Depth-1 bearer session on delegating root violating R8.5 refuses GRANT_CHILD_WIDER.",
        module="bearer-sessions",
    )

    # 13.11 L15100 (GRANT_CHILD_WIDER RR + WC): depth-2 direct bearer_session whose parent violates R8.5!
    dfx_br85_2 = rm._delegation_fx()
    rg_b2p = copy.deepcopy(dfx_br85_2["bundle"]["grants"][0]["payload"])
    rg_b2p["capabilities"][0]["quotas"] = [{**rg_b2p["capabilities"][0]["quotas"][0], "max": "5"}]
    rg_b2p["delegate"]["pools"] = [{**rg_b2p["delegate"]["pools"][0], "max": "10"}]
    rg_b2 = sl.sign_envelope(rg_b2p, [dfx_br85_2["_keys"]["alice_gr"]["sk"]])
    rgid_b2 = sl.object_id(rg_b2p)
    cg_b2p = copy.deepcopy(dfx_br85_2["bundle"]["grants"][1]["payload"])
    cg_b2p["parent"]["grant_id"] = rgid_b2
    cg_b2 = sl.sign_envelope(cg_b2p, [rm._kp("del-key")["sk"]])
    cgid_b2 = sl.object_id(cg_b2p)
    itx_b2_r = dfx_br85_2["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    itx_b2_c = dfx_br85_2["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    dfx_br85_2["chain"]["txs"][itx_b2_r]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(rg_b2)).hex()
    dfx_br85_2["chain"]["txs"][itx_b2_c]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(cg_b2)).hex()
    tok_br85_2 = _h32("bs-r85-2-tok")
    j_br85_2 = {
        "journal_id": _h32("bs-r85-2-j"),
        "sessions": {
            sl.sha256(tok_br85_2.encode("utf-8")).hex(): {
                "closed": False,
                "exp": now0 + 600,
                "grant_id": cgid_b2,
                "proof_path": [{"grant_id": rgid_b2, "issuance_txid": itx_b2_r}, {"grant_id": cgid_b2, "issuance_txid": itx_b2_c}],
                "quotas": cg_b2p["capabilities"][0]["quotas"],
                "recorded_at": now0 - 5,
                "root_recent_height": int(dfx_br85_2["chain"]["blocks"][rg_b2p["recent_block"]]),
                "session_id": _h32("bs-r85-2-sid"),
                "slot_binding": "slot:br85-2",
            }
        },
    }
    add(
        "d19-mc6-bs-depth2-parent-r85-pool-exceeds-cap-refuse",
        ["SL-GRNT-013", "SL-GRNT-010"],
        "bearer_session",
        {
            "action": dfx_br85_2["invocation"]["payload"]["action"],
            "arguments": dfx_br85_2["invocation"]["payload"]["arguments"],
            "chain": dfx_br85_2["chain"],
            "executed_resource_path": dfx_br85_2["executed_resource_path"],
            "executor_cfg": dfx_br85_2["executor_cfg"],
            "grant_env": cg_b2,
            "journal": j_br85_2,
            "parent_grant_env": rg_b2,
            "raw_input_hex": dfx_br85_2["raw_input_hex"],
            "slot_binding": "slot:br85-2",
            "target": dfx_br85_2["invocation"]["payload"]["target"],
            "token": tok_br85_2,
        },
        "REFUSE",
        "GRANT_CHILD_WIDER",
        "Cluster C6 (verify_bearer_session L15100): Depth-2 bearer session whose parent violates R8.5 refuses GRANT_CHILD_WIDER.",
        module="bearer-sessions",
    )

    # =========================================================================
    # SECTION 14: verify_migration (L15353, L15425 x2, L15450, L15465, L15484,
    #             L15496/15497, L15499, L15501)
    # =========================================================================
    # 14.1 L15353 (or->and): export_bundle.source_journal_commitment != mp.journal_commitment (while source_journal_pos matches!)
    m_jc = _mk_mig_fx("bad-jc", now_base=now0)
    m_jc["export_bundle"]["source_journal_commitment"] = _h32("mig-wrong-eb-jc")
    add(
        "d19-mc6-mig-export-journal-commitment-mismatch-refuse",
        ["SL-SERV-003"],
        "migration",
        m_jc,
        "REFUSE",
        "SERVICE_MIGRATION_INVALID",
        "Cluster C6 (verify_migration L15353): export_bundle.source_journal_commitment != migration.journal_commitment refuses SERVICE_MIGRATION_INVALID.",
        module="service-migration",
    )

    # 14.2 L15425 (>->>= & or->and): holder_assent TTL exact 259200s (ADMIT -> kills >->>=) vs 259201s (REFUSE -> kills or->and)!
    for lbl_ttl, ttl_s, ev_ttl, ec_ttl in [("ttl-72h-exact-admit", 259200, "ADMIT", None), ("ttl-72h-plus1-refuse", 259201, "REFUSE", "SERVICE_MIGRATION_INVALID")]:
        m_ttl = _mk_mig_fx(lbl_ttl, now_base=now0)
        hap_ttl = {**m_ttl["_h_assent_p"], "expires_at": (now0 - 10) + ttl_s, "issued_at": now0 - 10}
        m_ttl["holder_assent"] = sl.sign_envelope(hap_ttl, [m_ttl["_alice_gr"]["sk"]])
        add(
            f"d19-mc6-mig-holder-assent-{lbl_ttl}",
            ["SL-SERV-003"],
            "migration",
            m_ttl,
            ev_ttl,
            ec_ttl,
            f"Cluster C6 (verify_migration L15425): holder_assent TTL={ttl_s}s yields {ev_ttl}/{ec_ttl}.",
            module="service-migration",
        )

    # 14.3 L15450 (or->and): source_executor is emancipated id/child-leo (autonomous origin, no voluntary rebinds), holder is id/alice (NO origin), origin_bundle passed -> ADMIT!
    src_rk_so = _kp("mig-so-leo-rk")
    dst_own_so, dst_rk_so = _kp("mig-so-dst-own"), _kp("mig-so-dst-rk")
    dst_pol_so = {"kind": "key", "pk": dst_own_so["comp"]}
    dst_reg_so = {"txid": _h32("mig-so-dst-reg"), "vout": 0}
    dst_pin_so = {"name": "id/mdst-so", "owner_policy": dst_pol_so, "registration": dst_reg_so}
    src_man_so = {"network": "main", "owner": "id/child-leo", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://leo-src.example.org", "receipt_key": src_rk_so["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    dst_man_so = {"network": "main", "owner": "id/mdst-so", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dst.example.org", "receipt_key": dst_rk_so["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    al_man_so = {"network": "main", "owner": "id/alice", "providers": [{"label": "work", "provider": dst_pin_so, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
    em_src = _mk_emancipated_leo_origin("mig-src", manifest_obj=src_man_so)
    ch_so = em_src["chain"]
    now_so = int(ch_so["now"])
    ch_so["names"]["id/mdst-so"] = sv.make_name_history("id/mdst-so", dst_reg_so, dst_pol_so, {"m": {"h": sl.content_addr(dst_man_so), "s": 1}}, first_height=748000, update_height=749000)
    ch_so["names"]["id/alice"] = sv.make_name_history("id/alice", fx0["_alice_reg"], fx0["_alice_owner_pol"], {"link": {"grant": fx0["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(al_man_so), "s": 1}}, first_height=748000, update_height=749000)
    src_pin_so = em_src["leo_pin"]
    h_pin_so = {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]}
    mid_so = _h32("mig-so-id")
    inv_so = {"holder_name": "id/alice", "items": [{"media_type": "message/rfc822", "path": "mail/m1.eml", "sha256": _h32("mig-so-i1"), "size_bytes": "12"}], "label": "work", "migration_id": mid_so, "service_type": "mail"}
    inv_so_sha = sl.sha256(sl.jcs_encode(inv_so)).hex()
    jc_so = _h32("mig-so-jc")
    mp_so = {"dest_executor": dst_pin_so, "genesis": GENESIS_MAIN, "holder": h_pin_so, "inventory_sha256": inv_so_sha, "issued_at": now_so - 10, "journal_commitment": jc_so, "journal_pos": 10, "label": "work", "migration_id": mid_so, "network": "main", "outstanding_exposure": [], "service_type": "mail", "source_executor": src_pin_so, "type": "seallink-migration/1"}
    f_so = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": src_pin_so, "network": "main", "not_after": now_so + 600, "not_before": now_so - 10, "seq": 1, "statement_kind": "migration-fence", "subject": {"dest_executor": dst_pin_so, "holder": h_pin_so, "inventory_sha256": inv_so_sha, "migration_id": mid_so, "predecessor_grant_seals": [], "source_journal_commitment": jc_so, "source_journal_pos": 10}, "type": "seallink-statement/1"}, [src_rk_so["sk"]])
    ha_so = sl.sign_envelope({"expires_at": now_so + 600, "genesis": GENESIS_MAIN, "issued_at": now_so - 10, "network": "main", "nonce": _h32("mig-so-ha"), "party_id": "holder-1", "party_name": "id/alice", "party_role": "holder", "target_id": sl.object_id(mp_so), "target_type": "seallink-migration/1", "type": "seallink-assent/1"}, [fx0["_keys"]["alice_gr"]["sk"]])
    acc_so = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": dst_pin_so, "network": "main", "not_after": now_so + 600, "not_before": now_so - 10, "seq": 1, "statement_kind": "migration-accept", "subject": {"fencing_statement_id": sl.object_id(f_so["payload"]), "holder": h_pin_so, "inventory_sha256": inv_so_sha, "migration_id": mid_so, "source_executor": src_pin_so}, "type": "seallink-statement/1"}, [dst_rk_so["sk"]])
    add(
        "d19-mc6-mig-source-origin-bundle-admit",
        ["SL-SERV-003", "SL-ORIG-005"],
        "migration",
        {
            "chain": ch_so,
            "dest_accept_stmt": acc_so,
            "export_bundle": {"fencing_statement": f_so, "inventory": inv_so, "source_journal_commitment": jc_so, "source_journal_pos": 10},
            "holder_assent": ha_so,
            "journal": {"journal_id": _h32("mig-so-j")},
            "local_executor_pin": dst_pin_so,
            "manifests": {sl.content_addr(src_man_so): src_man_so, sl.content_addr(dst_man_so): dst_man_so, sl.content_addr(al_man_so): al_man_so},
            "migration": sl.sign_envelope(mp_so, [src_rk_so["sk"]]),
            "mode": "activate",
            "origin_bundle": em_src["origin_bundle"],
            "trusted_origin_issuer_pins": em_src["trusted_origin_issuer_pins"],
        },
        "ADMIT",
        None,
        "Cluster C6 (verify_migration L15450): Migration where source_executor carries an autonomous origin_bundle (and holder has no origin) admits cleanly.",
        module="service-migration",
    )

    # 14.4 L15465 (and->or): holder is emancipated id/child-leo (autonomous origin, hist_oid_h truthy, matching wstate_h.origin_id) -> ADMIT (mutant refuses ORIGIN_BINDING_INVALID!)
    src_own_ho, src_rk_ho = _kp("mig-ho-src-own"), _kp("mig-ho-src-rk")
    dst_own_ho, dst_rk_ho = _kp("mig-ho-dst-own"), _kp("mig-ho-dst-rk")
    leo_gr_ho = _kp("mig-ho-leo-gr")
    src_pol_ho, dst_pol_ho = {"kind": "key", "pk": src_own_ho["comp"]}, {"kind": "key", "pk": dst_own_ho["comp"]}
    src_reg_ho, dst_reg_ho = {"txid": _h32("mig-ho-sreg"), "vout": 0}, {"txid": _h32("mig-ho-dreg"), "vout": 0}
    src_pin_ho = {"name": "id/msrc-ho", "owner_policy": src_pol_ho, "registration": src_reg_ho}
    dst_pin_ho = {"name": "id/mdst-ho", "owner_policy": dst_pol_ho, "registration": dst_reg_ho}
    src_man_ho = {"network": "main", "owner": "id/msrc-ho", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://src.example.org", "receipt_key": src_rk_ho["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    dst_man_ho = {"network": "main", "owner": "id/mdst-ho", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dst.example.org", "receipt_key": dst_rk_ho["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    leo_man_ho = {"network": "main", "owner": "id/child-leo", "providers": [{"label": "work", "provider": dst_pin_ho, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
    em_h = _mk_emancipated_leo_origin("mig-h", extra_link={"grant": leo_gr_ho["xonly"]}, manifest_obj=leo_man_ho)
    ch_ho = em_h["chain"]
    now_ho = int(ch_ho["now"])
    ch_ho["names"]["id/msrc-ho"] = sv.make_name_history("id/msrc-ho", src_reg_ho, src_pol_ho, {"m": {"h": sl.content_addr(src_man_ho), "s": 1}}, first_height=748000, update_height=749000)
    ch_ho["names"]["id/mdst-ho"] = sv.make_name_history("id/mdst-ho", dst_reg_ho, dst_pol_ho, {"m": {"h": sl.content_addr(dst_man_ho), "s": 1}}, first_height=748000, update_height=749000)
    h_pin_ho = em_h["leo_pin"]
    mid_ho = _h32("mig-ho-id")
    inv_ho = {"holder_name": "id/child-leo", "items": [{"media_type": "message/rfc822", "path": "mail/m1.eml", "sha256": _h32("mig-ho-i1"), "size_bytes": "12"}], "label": "work", "migration_id": mid_ho, "service_type": "mail"}
    inv_ho_sha = sl.sha256(sl.jcs_encode(inv_ho)).hex()
    jc_ho = _h32("mig-ho-jc")
    mp_ho = {"dest_executor": dst_pin_ho, "genesis": GENESIS_MAIN, "holder": h_pin_ho, "inventory_sha256": inv_ho_sha, "issued_at": now_ho - 10, "journal_commitment": jc_ho, "journal_pos": 10, "label": "work", "migration_id": mid_ho, "network": "main", "outstanding_exposure": [], "service_type": "mail", "source_executor": src_pin_ho, "type": "seallink-migration/1"}
    f_ho = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": src_pin_ho, "network": "main", "not_after": now_ho + 600, "not_before": now_ho - 10, "seq": 1, "statement_kind": "migration-fence", "subject": {"dest_executor": dst_pin_ho, "holder": h_pin_ho, "inventory_sha256": inv_ho_sha, "migration_id": mid_ho, "predecessor_grant_seals": [], "source_journal_commitment": jc_ho, "source_journal_pos": 10}, "type": "seallink-statement/1"}, [src_rk_ho["sk"]])
    ha_ho = sl.sign_envelope({"expires_at": now_ho + 600, "genesis": GENESIS_MAIN, "issued_at": now_ho - 10, "network": "main", "nonce": _h32("mig-ho-ha"), "party_id": "holder-1", "party_name": "id/child-leo", "party_role": "holder", "target_id": sl.object_id(mp_ho), "target_type": "seallink-migration/1", "type": "seallink-assent/1"}, [leo_gr_ho["sk"]])
    acc_ho = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": dst_pin_ho, "network": "main", "not_after": now_ho + 600, "not_before": now_ho - 10, "seq": 1, "statement_kind": "migration-accept", "subject": {"fencing_statement_id": sl.object_id(f_ho["payload"]), "holder": h_pin_ho, "inventory_sha256": inv_ho_sha, "migration_id": mid_ho, "source_executor": src_pin_ho}, "type": "seallink-statement/1"}, [dst_rk_ho["sk"]])
    add(
        "d19-mc6-mig-holder-autonomous-origin-admit",
        ["SL-SERV-003", "SL-ORIG-005"],
        "migration",
        {
            "chain": ch_ho,
            "dest_accept_stmt": acc_ho,
            "export_bundle": {"fencing_statement": f_ho, "inventory": inv_ho, "source_journal_commitment": jc_ho, "source_journal_pos": 10},
            "holder_assent": ha_ho,
            "journal": {"journal_id": _h32("mig-ho-j")},
            "local_executor_pin": dst_pin_ho,
            "manifests": {sl.content_addr(src_man_ho): src_man_ho, sl.content_addr(dst_man_ho): dst_man_ho, sl.content_addr(leo_man_ho): leo_man_ho},
            "migration": sl.sign_envelope(mp_ho, [src_rk_ho["sk"]]),
            "mode": "activate",
            "origin_bundle": em_h["origin_bundle"],
            "trusted_origin_issuer_pins": em_h["trusted_origin_issuer_pins"],
        },
        "ADMIT",
        None,
        "Cluster C6 (verify_migration L15465): Migration where holder carries a matching autonomous origin_bundle admits cleanly.",
        module="service-migration",
    )

    # 14.5 L15484 (SERVICE_MIGRATION_INVALID RR + WC): holder_assent signed by wrong key (!= alice link.grant -> resolve_role_policy fails!)
    m_hbadk = _mk_mig_fx("h-badk", now_base=now0)
    wrong_hk = _kp("mig-wrong-hk")
    m_hbadk["holder_assent"] = sl.sign_envelope(m_hbadk["_h_assent_p"], [wrong_hk["sk"]])
    add(
        "d19-mc6-mig-holder-assent-wrong-key-refuse",
        ["SL-SERV-003"],
        "migration",
        m_hbadk,
        "REFUSE",
        "SERVICE_MIGRATION_INVALID",
        "Cluster C6 (verify_migration L15484): holder_assent signed by key other than holder link.grant refuses SERVICE_MIGRATION_INVALID.",
        module="service-migration",
    )

    # 14.6 L15496 (>=->>) + L15497 (CRED_ISSUER_CLOSED RR + WC): holder grant role closure at exact tip_height == cutoff_height!
    m_hcl = _mk_mig_fx("h-cl", now_base=now0)
    m_hcl["journal"] = _make_role_closure_journal(
        "mig-hcl-j",
        "id/alice",
        m_hcl["_alice_reg"],
        {"m": 1, "pks": [m_hcl["_alice_gr"]["xonly"]]},
        tip0,
        now0,
    )
    add(
        "d19-mc6-mig-holder-role-closure-exact-cutoff-refuse",
        ["SL-SERV-003", "SL-CONT-009"],
        "migration",
        m_hcl,
        "REFUSE",
        "CRED_ISSUER_CLOSED",
        "Cluster C6 (verify_migration L15496/L15497): Durable CRED_ISSUER_CLOSED closure on holder grant role at exact cutoff_height == tip_height refuses CRED_ISSUER_CLOSED.",
        module="service-migration",
    )

    # 14.7 L15499 (CRED_ISSUER_CLOSED RR + WC): holder grant role compromised on-chain via confirmed 0x0b tx!
    m_h0b = _mk_mig_fx("h-0b", now_base=now0)
    u_m0b = m_h0b["chain"]["names"]["id/alice"]["updates"][-1]
    brk_m0b = {
        "compromised_policy": {"m": 1, "pks": [m_h0b["_alice_gr"]["xonly"]]},
        "genesis": GENESIS_MAIN,
        "h_c": 749000,
        "issuer": {"name": "id/alice", "registration": m_h0b["_alice_reg"]},
        "name_input": {"txid": u_m0b["txid"], "vout": 0},
        "role": "grant",
        "type": "seallink-credential-break/1",
    }
    tx_m0b = _h32("mig-h0b-tx")
    op_m0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk_m0b).hex(), h_c=749000).hex()
    m_h0b["chain"]["names"]["id/alice"]["updates"].append(
        {
            "confirmed_height": 749500,
            "op": "NAME_UPDATE",
            "opreturn_hex": op_m0b,
            "output_script_hex": u_m0b["output_script_hex"],
            "owner_policy": m_h0b["_alice_pol"],
            "prev_input": {"sighash_bytes": [0x01], "txid": u_m0b["txid"], "vout": 0, "witness_policy": m_h0b["_alice_pol"]},
            "txid": tx_m0b,
            "vout": 0,
        }
    )
    m_h0b["chain"]["txs"][tx_m0b] = {
        "confirmed_height": 749500,
        "inputs": [rm.make_policy_input(u_m0b["txid"], 0, m_h0b["_alice_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": u_m0b["output_script_hex"], "value_sat": 1000000},
            "1": {"script_pubkey_hex": op_m0b, "value_sat": 0},
        },
        "version": 0x7100,
    }
    add(
        "d19-mc6-mig-holder-0x0b-compromised-refuse",
        ["SL-SERV-003", "SL-CONT-009"],
        "migration",
        m_h0b,
        "REFUSE",
        "CRED_ISSUER_CLOSED",
        "Cluster C6 (verify_migration L15499): On-chain 0x0b compromise on holder grant role refuses CRED_ISSUER_CLOSED.",
        module="service-migration",
    )

    # 14.8 L15501 (SERVICE_MIGRATION_INVALID RR + WC — true old L15475): non-ward holder presenting guardian_approvals assent (no "signatures")!
    m_hga = _mk_mig_fx("h-ga", now_base=now0)
    ha_ga_p = {
        **m_hga["_h_assent_p"],
        "guardian_context": {"event_class": "contract_assent", "origin_id": _h32("fake-oid-ga"), "revision": 1, "ward_name": "id/alice"},
    }
    m_hga["holder_assent"] = sl.sign_guardian_envelope(
        ha_ga_p, [{"guardian_name": "id/parent-a", "revision": 1, "signers": [m_hga["_alice_gr"]["sk"]], "slot": 1}]
    )
    add(
        "d19-mc6-mig-nonward-holder-guardian-assent-refuse",
        ["SL-SERV-003"],
        "migration",
        m_hga,
        "REFUSE",
        "SERVICE_MIGRATION_INVALID",
        "Cluster C6 (verify_migration L15501): Non-ward holder presenting guardian_approvals assent (omitting signatures) refuses SERVICE_MIGRATION_INVALID.",
        module="service-migration",
    )

    # =========================================================================
    # SECTION 15: verify_federation_disclosure (L15608, L15623, L15645, L15715,
    #             L15837, L15855, L15868, L15872, L15877)
    # =========================================================================
    # 15.1 L15608 (CHAIN_UNHEALTHY RR + WC): chain is None!
    ff_noc = _mk_fed_fx("no-chain")
    ff_noc["chain"] = None
    add(
        "d19-mc6-fed-missing-chain-refuse",
        ["SL-SERV-004"],
        "federation",
        ff_noc,
        "REFUSE",
        "CHAIN_UNHEALTHY",
        "Cluster C6 (verify_federation_disclosure L15608): Missing chain (None) refuses CHAIN_UNHEALTHY.",
        module="federated-screening",
    )

    # 15.2 L15623 (FEDERATION_POLICY_DENIED RR + WC): invalid phase string!
    ff_ph = _mk_fed_fx("bad-phase")
    ff_ph["peer_ctx"]["phase"] = "unknown_phase"
    add(
        "d19-mc6-fed-unknown-phase-refuse",
        ["SL-SERV-004"],
        "federation",
        ff_ph,
        "REFUSE",
        "FEDERATION_POLICY_DENIED",
        "Cluster C6 (verify_federation_disclosure L15623): Unknown federation phase refuses FEDERATION_POLICY_DENIED.",
        module="federated-screening",
    )

    # 15.3 L15645 (FEDERATION_POLICY_DENIED RR + WC — true old L15619): phase=="pii_disclosure" missing policy.local_executor_name!
    ff_nolen = _mk_fed_fx("p2-nolen")
    ff_nolen["policy"].pop("local_executor_name", None)
    ff_nolen["peer_ctx"] = {
        "approval_command": {"dummy": 1},
        "fields_sha256": _h32("p2-fsha"),
        "issuance_txid": ff_nolen["_itx"],
        "phase": "pii_disclosure",
        "route_hops": [{"actor": "id/peer-b", "role": "recipient"}],
    }
    add(
        "d19-mc6-fed-pii-missing-local-exec-name-refuse",
        ["SL-SERV-004"],
        "federation",
        ff_nolen,
        "REFUSE",
        "FEDERATION_POLICY_DENIED",
        "Cluster C6 (verify_federation_disclosure L15645): Phase-2 pii_disclosure omitting policy.local_executor_name refuses FEDERATION_POLICY_DENIED.",
        module="federated-screening",
    )

    # 15.4 L15715 (ORIGIN_STATUS_INCOMPLETE RR + WC): issuer name has 0x13 voluntary rebind + unrelated origin_bundles_by_oid (so resolve_name passes and L15715 fires!)
    ff_vrb = _mk_fed_fx("vrb")
    of_vrb_dummy = rm._base_origin_fixture()
    u_vrb0 = ff_vrb["chain"]["names"]["id/alice"]["updates"][-1]
    tx_vrb = _h32("fed-vrb-tx")
    op_vrb = sl.encode_opreturn(0x13, _h32("fed-vrb-bid"), delay_blocks=10, b2_reg_txid_hex=_h32("fed-vrb-b2"), b2_reg_vout=0).hex()
    ff_vrb["chain"]["names"]["id/alice"]["updates"].append(
        {
            "confirmed_height": 749200,
            "op": "NAME_UPDATE",
            "opreturn_hex": op_vrb,
            "output_script_hex": u_vrb0["output_script_hex"],
            "owner_policy": ff_vrb["_alice_pol"],
            "prev_input": {"sighash_bytes": [0x01], "txid": u_vrb0["txid"], "vout": 0, "witness_policy": ff_vrb["_alice_pol"]},
            "txid": tx_vrb,
            "vout": 0,
        }
    )
    ff_vrb["chain"]["txs"][tx_vrb] = {
        "confirmed_height": 749200,
        "inputs": [rm.make_policy_input(u_vrb0["txid"], 0, ff_vrb["_alice_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": u_vrb0["output_script_hex"], "value_sat": 1000000},
            "1": {"script_pubkey_hex": op_vrb, "value_sat": 0},
        },
        "version": 0x7100,
    }
    ff_vrb["peer_ctx"]["origin_bundles_by_oid"] = {of_vrb_dummy["_origin_id"]: of_vrb_dummy["origin_bundle"]}
    add(
        "d19-mc6-fed-issuer-voluntary-rebind-no-origin-refuse",
        ["SL-SERV-004", "SL-ORIG-005"],
        "federation",
        ff_vrb,
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "Cluster C6 (verify_federation_disclosure L15715): Issuer with 0x13 voluntary rebind and no matching origin bundle refuses ORIGIN_STATUS_INCOMPLETE.",
        module="federated-screening",
    )

    # 15.5 L15837 (and->or): screening phase where rcpt_ok==True and caps_ok==False (capability missing quotas)!
    ff_noq = _mk_fed_fx("noq")
    gp_noq = copy.deepcopy(ff_noq["_gp"])
    gp_noq["capabilities"][0].pop("quotas", None)
    g_noq = sl.sign_envelope(gp_noq, [ff_noq["_alice_gr"]["sk"]])
    ff_noq["grant"] = g_noq
    ff_noq["chain"]["txs"][ff_noq["_itx"]]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(g_noq)).hex()
    add(
        "d19-mc6-fed-screening-caps-no-quota-refuse",
        ["SL-SERV-004"],
        "federation",
        ff_noq,
        "REFUSE",
        "FEDERATION_POLICY_DENIED",
        "Cluster C6 (verify_federation_disclosure L15837): Screening grant with trusted recipient but missing capability quotas refuses FEDERATION_POLICY_DENIED.",
        module="federated-screening",
    )

    # 15.6 L15855, L15868, L15872, L15877 (FEDERATION_POLICY_DENIED RR + WC): phase=="pii_disclosure" hop / disclosure_fields / fields_sha256 gates!
    for lbl_p2, pctx_ovr in [
        ("relay-hop", {"fields_sha256": _h32("p2-hop-f"), "route_hops": [{"actor": "id/peer-b", "role": "relay"}]}),
        ("empty-df-key", {"disclosure_fields": {"": _h32("p2-df-v")}, "route_hops": [{"actor": "id/peer-b", "role": "recipient"}]}),
        ("lf-df-key", {"disclosure_fields": {"bad\nkey": _h32("p2-df-lf")}, "route_hops": [{"actor": "id/peer-b", "role": "recipient"}]}),
        ("missing-fields-sha", {"route_hops": [{"actor": "id/peer-b", "role": "recipient"}]}),
    ]:
        ff_p2 = _mk_fed_fx(f"p2-{lbl_p2}")
        ff_p2["peer_ctx"] = {
            "approval_command": {"dummy": 1},
            "issuance_txid": ff_p2["_itx"],
            "phase": "pii_disclosure",
            **pctx_ovr,
        }
        add(
            f"d19-mc6-fed-pii-{lbl_p2}-refuse",
            ["SL-SERV-004"],
            "federation",
            ff_p2,
            "REFUSE",
            "FEDERATION_POLICY_DENIED",
            f"Cluster C6 (verify_federation_disclosure L15855-L15877): Phase-2 pii_disclosure {lbl_p2} refuses FEDERATION_POLICY_DENIED.",
            module="federated-screening",
        )

    # =========================================================================
    # Wave 6 Final Closure Additions (C6: L1083, L12295, L12385, L13259, L13289, L13406, L7386, L14102, L15539)
    # =========================================================================
    # L1083 (both or->and): replay_persisted_entries session-state extend on closed session & reuse of previously seen token_sha256 -> JOURNAL_LOST!
    def _build_chained_entries(jid_r: str, items: list[tuple[str, dict[str, Any]]]) -> tuple[list[dict[str, Any]], int, str]:
        c_cur = sl.journal_commit_init(jid_r, "main", GENESIS_MAIN)
        out_e: list[dict[str, Any]] = []
        for pos_i, (k_i, b_i) in enumerate(items, start=1):
            ent_i = {"body": b_i, "journal_id": jid_r, "kind": k_i, "pos": pos_i, "prev_commitment": c_cur, "type": "seallink-journal-entry/1"}
            c_cur = sl.journal_commit_step(c_cur, ent_i)
            out_e.append(ent_i)
        return out_e, len(out_e), c_cur

    jid_r1 = _h32("rjt-closed-ext")
    sid_r1 = _h32("rjt-sid-1")
    gid_r1 = _h32("rjt-gid-1")
    e_r1, p_r1, c_r1 = _build_chained_entries(
        jid_r1,
        [
            ("session-state", {"expires_at": now0 + 300, "grant_id": gid_r1, "nonce": _h32("rjt-n1"), "op": "close", "quotas": [], "recorded_at": now0, "request_id": _h32("rjt-req1"), "session_id": sid_r1, "slot_binding": "s:1"}),
        ],
    )
    add(
        "d19-mc6-replay-session-token-map-closed-refuse",
        ["SL-GRNT-013", "SL-GRNT-008"],
        "replay_journal_tamper",
        {"entries": e_r1, "journal_id": jid_r1, "session_token_map": {sid_r1: _h32("tok-fresh-r1")}, "witness_commitment": c_r1, "witness_pos": p_r1},
        "REFUSE",
        "JOURNAL_LOST",
        "Persisted journal restart remapping a token_sha256 onto a closed tokenless session MUST fail continuity JOURNAL_LOST (kills L1083 first or->and).",
        module="bearer-sessions",
    )
    jid_r2 = _h32("rjt-seen-tok")
    sid_r2a = _h32("rjt-sid-2a")
    sid_r2b = _h32("rjt-sid-2b")
    e_r2, p_r2, c_r2 = _build_chained_entries(
        jid_r2,
        [
            ("session-state", {"expires_at": now0 + 300, "grant_id": gid_r1, "nonce": _h32("rjt-m1"), "op": "open", "quotas": [], "recorded_at": now0, "request_id": _h32("rjt-reqm1"), "session_id": sid_r2a, "slot_binding": "s:2a", "token_sha256": _h32("tok-old")}),
            ("session-state", {"expires_at": now0 + 350, "grant_id": gid_r1, "nonce": _h32("rjt-m2"), "op": "extend", "quotas": [], "recorded_at": now0 + 1, "request_id": _h32("rjt-reqm2"), "session_id": sid_r2a, "slot_binding": "s:2a", "token_sha256": _h32("tok-mid")}),
            ("session-state", {"expires_at": now0 + 400, "grant_id": gid_r1, "nonce": _h32("rjt-m3"), "op": "extend", "quotas": [], "recorded_at": now0 + 2, "request_id": _h32("rjt-reqm3"), "session_id": sid_r2b, "slot_binding": "s:2b"}),
        ],
    )
    add(
        "d19-mc6-replay-session-token-map-seen-tok-refuse",
        ["SL-GRNT-013", "SL-GRNT-008"],
        "replay_journal_tamper",
        {"entries": e_r2, "journal_id": jid_r2, "session_token_map": {sid_r2b: _h32("tok-old")}, "witness_commitment": c_r2, "witness_pos": p_r2},
        "REFUSE",
        "JOURNAL_LOST",
        "Persisted journal restart remapping a retired previously seen token_sha256 onto an open tokenless session MUST fail continuity JOURNAL_LOST (kills L1083 second or->and).",
        module="bearer-sessions",
    )

    # L12295 (_verify_named_recipient_auth manifest-head rollback -> MANIFEST_ROLLBACK)
    nr_rb = _mk_named_rcpt_fx("nr-mh-rb")
    nr_fx_rb = nr_rb["fx"]
    nr_reg_rb = nr_fx_rb["chain"]["names"]["id/bob-nr-mh-rb"]["registration"]
    nr_fx_rb["journal"]["manifest_heads"] = [
        {
            "anchoring_txid_active": True,
            "name": "id/bob-nr-mh-rb",
            "reg_key": f"{nr_reg_rb['txid']}:{nr_reg_rb['vout']}",
            "removed_sets": {},
            "seq": 5,
            "sha256": _h32("bob-future-man"),
        }
    ]
    add(
        "d19-mc6-named-rcpt-manifest-rollback-refuse",
        ["SL-GRNT-005", "SL-IDEN-005"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": {
                "grants": [nr_rb["g"]],
                "manifests": {**nr_fx_rb["bundle"]["manifests"], sl.content_addr(nr_rb["b_man"]): nr_rb["b_man"]},
                "recipient_auth_proof": nr_rb["ap"],
                "recipient_manifest": nr_rb["b_man"],
            },
            "chain": nr_fx_rb["chain"],
            "executor_cfg": nr_fx_rb["executor_cfg"],
            "invocation": nr_rb["inv"],
            "journal": nr_fx_rb["journal"],
        },
        "REFUSE",
        "MANIFEST_ROLLBACK",
        "Named recipient manifest seq rolling back below persisted journal manifest-head refuses MANIFEST_ROLLBACK (kills L12295).",
    )

    # L12385 (admit_and_reserve missing leaf_grant in depth-2 proof_path -> WIRE_MEMBER RR + WC)
    fx_d2m = rm._base_invocation_fixture()
    root_g_d2m = fx_d2m["bundle"]["grants"][0]
    root_gid_d2m = sl.object_id(root_g_d2m["payload"])
    root_itx_d2m = fx_d2m["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    inv_d2m = sl.sign_envelope(
        {
            **fx_d2m["invocation"]["payload"],
            "nonce": _h32("d2m-nonce"),
            "proof_path": [
                {"grant_id": root_gid_d2m, "issuance_txid": root_itx_d2m},
                {"grant_id": _h32("missing-leaf-gid"), "issuance_txid": _h32("missing-leaf-itx")},
            ],
        },
        [fx_d2m["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d19-mc6-admit-missing-leaf-grant-in-bundle-refuse",
        ["SL-GRNT-001"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_d2m["bundle"],
            "chain": fx_d2m["chain"],
            "executor_cfg": fx_d2m["executor_cfg"],
            "invocation": inv_d2m,
            "journal": fx_d2m["journal"],
        },
        "REFUSE",
        "WIRE_MEMBER",
        "Depth-2 invocation whose leaf grant_id is absent from bundle.grants[] refuses WIRE_MEMBER (kills L12385 RR + WC).",
    )

    # L13259, L13289, L13406, L7386: invocation closure write_race="fence" -> JOURNAL_FENCED!
    def _attach_cas_fence(fx_f: dict[str, Any], jid_f: str) -> None:
        fx_f["journal"] = {"chain_scope": ["main", GENESIS_MAIN], "journal_id": jid_f}
        fx_f["external_witness"] = {
            "active_write_token": 1,
            "commitment": sl.journal_commit_init(jid_f, "main", GENESIS_MAIN),
            "genesis": GENESIS_MAIN,
            "journal_id": jid_f,
            "network": "main",
            "pos": 0,
        }
        fx_f["write_race"] = "fence"
        fx_f["write_token"] = 1

    # 1) L13259 (0x0b issuer grant break closure fenced -> JOURNAL_FENCED)
    fx_cl1 = rm._base_invocation_fixture()
    al_nrec1 = fx_cl1["chain"]["names"]["id/alice"]
    al_u_last1 = al_nrec1["updates"][-1]
    al_opol1 = al_u_last1["owner_policy"]
    al_gr_pk1 = fx_cl1["_keys"]["alice_gr"]["xonly"]
    brk1_h = int(al_u_last1["confirmed_height"]) + 1
    brk1_bh = _h32("cl1-brk-bh")
    fx_cl1["chain"]["blocks"][brk1_bh] = brk1_h
    brk1_c = sl.signing_digest(
        {
            "compromised_policy": {"m": 1, "pks": [al_gr_pk1]},
            "genesis": GENESIS_MAIN,
            "h_c": brk1_h - 1,
            "issuer": {"name": "id/alice", "registration": al_nrec1["registration"]},
            "name_input": {"txid": al_u_last1["txid"], "vout": 0},
            "role": "grant",
            "type": "seallink-credential-break/1",
        }
    ).hex()
    al_nrec1["updates"].append(
        {
            "block_hash": brk1_bh,
            "block_time": now0 - 10,
            "confirmed_height": brk1_h,
            "op": "NAME_UPDATE",
            "opreturn_hex": sl.encode_opreturn(0x0B, brk1_c, h_c=brk1_h - 1).hex(),
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy(al_opol1)[0], name=b"id/alice", value=sl.jcs_encode({"link": {"grant": al_gr_pk1}})).hex(),
            "owner_policy": al_opol1,
            "prev_input": {"sighash_bytes": [1], "txid": al_u_last1["txid"], "vout": 0, "witness_policy": al_opol1},
            "txid": _h32("cl1-brk-tx"),
            "vout": 0,
        }
    )
    _attach_cas_fence(fx_cl1, _h32("j-cl1"))
    add(
        "d19-mc6-inv-closure-fence-0x0b-issuer-refuse",
        ["SL-GRNT-008"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_cl1["bundle"],
            "chain": fx_cl1["chain"],
            "executor_cfg": fx_cl1["executor_cfg"],
            "external_witness": fx_cl1["external_witness"],
            "invocation": fx_cl1["invocation"],
            "journal": fx_cl1["journal"],
            "write_race": "fence",
            "write_token": 1,
        },
        "REFUSE",
        "JOURNAL_FENCED",
        "CAS write fence during 0x0b issuer role closure write propagates JOURNAL_FENCED (kills L13259).",
    )

    # 2) L13289 (NAME_ROLE_CHANGED closure fenced -> JOURNAL_FENCED)
    fx_cl2 = rm._base_invocation_fixture()
    al_nrec2 = fx_cl2["chain"]["names"]["id/alice"]
    al_u_last2 = al_nrec2["updates"][-1]
    al_opol2 = al_u_last2["owner_policy"]
    k_new_gr2 = _kp("cl2-new-gr")
    rot2_h = tip0 - 1
    rot2_bh = _h32("cl2-rot-bh")
    fx_cl2["chain"]["blocks"][rot2_bh] = rot2_h
    al_nrec2["updates"].append(
        {
            "block_hash": rot2_bh,
            "block_time": now0 - 10,
            "confirmed_height": rot2_h,
            "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy(al_opol2)[0], name=b"id/alice", value=sl.jcs_encode({"link": {"grant": k_new_gr2["xonly"]}})).hex(),
            "owner_policy": al_opol2,
            "prev_input": {"sighash_bytes": [1], "txid": al_u_last2["txid"], "vout": 0, "witness_policy": al_opol2},
            "txid": _h32("cl2-rot-tx"),
            "vout": 0,
        }
    )
    _attach_cas_fence(fx_cl2, _h32("j-cl2"))
    add(
        "d19-mc6-inv-closure-fence-role-changed-refuse",
        ["SL-GRNT-008"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_cl2["bundle"],
            "chain": fx_cl2["chain"],
            "executor_cfg": fx_cl2["executor_cfg"],
            "external_witness": fx_cl2["external_witness"],
            "invocation": fx_cl2["invocation"],
            "journal": fx_cl2["journal"],
            "write_race": "fence",
            "write_token": 1,
        },
        "REFUSE",
        "JOURNAL_FENCED",
        "CAS write fence during NAME_ROLE_CHANGED role closure write propagates JOURNAL_FENCED (kills L13289).",
    )

    # 3) L13389 (depth-2 stop_outpoint spent -> GRANT_ROW_STOPPED closure fenced -> JOURNAL_FENCED)
    fx_cl3 = rm._delegation_fx(with_stop=True)
    stop_sp_tx3 = _h32("cl3-stop-sp")
    stop_sp_bh3 = _h32("cl3-stop-bh")
    fx_cl3["chain"]["blocks"][stop_sp_bh3] = tip0 - 1
    fx_cl3["chain"]["txs"][rm._h32("stop-tx")]["outputs"]["0"]["spent_by_txid"] = stop_sp_tx3
    fx_cl3["chain"]["txs"][stop_sp_tx3] = {
        "block_hash": stop_sp_bh3,
        "confirmed_height": tip0 - 1,
        "inputs": [rm.make_policy_input(rm._h32("stop-tx"), 0, {"kind": "key", "pk": rm._kp("stop")["comp"]})],
        "outputs": {},
    }
    _attach_cas_fence(fx_cl3, _h32("j-cl3"))
    add(
        "d19-mc6-inv-closure-fence-depth2-row-stopped-refuse",
        ["SL-GRNT-008"],
        "invocation",
        {
            "bundle": fx_cl3["bundle"],
            "chain": fx_cl3["chain"],
            "executor_cfg": fx_cl3["executor_cfg"],
            "external_witness": fx_cl3["external_witness"],
            "invocation": fx_cl3["invocation"],
            "journal": fx_cl3["journal"],
            "write_race": "fence",
            "write_token": 1,
        },
        "REFUSE",
        "JOURNAL_FENCED",
        "CAS write fence during depth-2 GRANT_ROW_STOPPED closure write propagates JOURNAL_FENCED (kills L13389).",
    )

    # Helper: Ward-issued grant + invocation fixture built directly on rm._base_origin_fixture() + rm._base_invocation_fixture()
    def _mk_ward_grant_fx(tag: str) -> dict[str, Any]:
        fx_w = rm._base_invocation_fixture()
        of_w = rm._base_origin_fixture()
        for nm_w, rec_w in of_w["chain"]["names"].items():
            fx_w["chain"]["names"][nm_w] = copy.deepcopy(rec_w)
        for tx_w, to_w in of_w["chain"]["txs"].items():
            fx_w["chain"]["txs"][tx_w] = copy.deepcopy(to_w)
        for bh_w, h_w in of_w["chain"].get("blocks", {}).items():
            if h_w <= fx_w["chain"]["tip_height"]:
                fx_w["chain"]["blocks"][bh_w] = h_w
        if "credible_utc_interval" in of_w["chain"]:
            fx_w["chain"]["credible_utc_interval"] = copy.deepcopy(of_w["chain"]["credible_utc_interval"])
        leo_nrec = of_w["chain"]["names"]["id/child-leo"]
        leo_pol = leo_nrec["updates"][-1]["owner_policy"]
        leo_man = {
            "network": "main",
            "owner": "id/child-leo",
            "providers": [{"label": "work", "provider": fx_w["executor_cfg"]["pin"], "service_type": "mail"}],
            "seq": 1,
            "type": "seallink-manifest/1",
        }
        leo_man_h = sl.content_addr(leo_man)
        leo_val = {"link": {"grant": of_w["_keys"]["ward_gr"]["xonly"], "origin": of_w["_origin_id"]}, "m": {"h": leo_man_h, "s": 1}}
        leo_u_last = fx_w["chain"]["names"]["id/child-leo"]["updates"][-1]
        leo_u_last["output_script_hex"] = sl.encode_name_output(
            leo_u_last["op"], sl.compile_script_policy(leo_pol)[0], name=b"id/child-leo", value=sl.jcs_encode(leo_val)
        ).hex()
        fx_w["bundle"]["manifests"][leo_man_h] = leo_man
        fx_w["executor_cfg"]["mailbox_bindings"]["mailbox:id/child-leo:work"] = {
            "name": "id/child-leo",
            "owner_policy": leo_pol,
            "registration": leo_nrec["registration"],
        }
        gp_w = copy.deepcopy(fx_w["bundle"]["grants"][0]["payload"])
        gp_w["issuer"] = {"name": "id/child-leo", "owner_policy": leo_pol, "registration": leo_nrec["registration"]}
        gp_w["capabilities"] = [{"action": "mail/read", "target": "mailbox:id/child-leo:work"}]
        gp_w["guardian_context"] = {"event_class": "routine_read", "origin_id": of_w["_origin_id"], "revision": 1, "ward_name": "id/child-leo"}
        gp_w["not_after_unix"] = int(of_w["_maj_unix"])
        g_w = sl.sign_guardian_envelope(
            gp_w,
            [{"guardian_name": "id/parent-a", "revision": 1, "signers": [of_w["_keys"]["g1_gr"]["sk"]], "slot": 1}],
        )
        gid_w = sl.object_id(gp_w)
        itx_w = fx_w["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        fx_w["chain"]["txs"][itx_w]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(g_w)).hex()
        fx_w["bundle"]["grants"] = [g_w]
        fx_w["bundle"]["origin_bundle"] = of_w["origin_bundle"]
        inv_wp = {
            **fx_w["invocation"]["payload"],
            "nonce": _h32(f"wg-inv-{tag}"),
            "proof_path": [{"grant_id": gid_w, "issuance_txid": itx_w}],
            "target": "mailbox:id/child-leo:work",
        }
        fx_w["invocation"] = sl.sign_envelope(inv_wp, [fx_w["_keys"]["agent_req"]["sk"]])
        fx_w["trusted_origin_issuer_pins"] = of_w["trusted_origin_issuer_pins"]
        fx_w["_of_keys"] = of_w["_keys"]
        fx_w["_gid"] = gid_w
        fx_w["_itx"] = itx_w
        return fx_w

    # 4) L7386 (ward guardian 0x0b break closure fenced during invocation -> JOURNAL_FENCED)
    fx_cl4 = _mk_ward_grant_fx("cl4-g1-0b")
    g1_nrec4 = fx_cl4["chain"]["names"]["id/parent-a"]
    g1_u_last4 = g1_nrec4["updates"][-1]
    g1_opol4 = g1_u_last4["owner_policy"]
    g1_gr_pk4 = fx_cl4["_of_keys"]["g1_gr"]["xonly"]
    brk4_h = 749990
    brk4_bh = _h32("cl4-brk-bh")
    fx_cl4["chain"]["blocks"][brk4_bh] = brk4_h
    brk4_c = sl.signing_digest(
        {
            "compromised_policy": {"m": 1, "pks": [g1_gr_pk4]},
            "genesis": GENESIS_MAIN,
            "h_c": 749980,
            "issuer": {"name": "id/parent-a", "registration": g1_nrec4["registration"]},
            "name_input": {"txid": g1_u_last4["txid"], "vout": 0},
            "role": "grant",
            "type": "seallink-credential-break/1",
        }
    ).hex()
    g1_nrec4["updates"].append(
        {
            "block_hash": brk4_bh,
            "block_time": now0 - 10,
            "confirmed_height": brk4_h,
            "op": "NAME_UPDATE",
            "opreturn_hex": sl.encode_opreturn(0x0B, brk4_c, h_c=749980).hex(),
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy(g1_opol4)[0], name=b"id/parent-a", value=sl.jcs_encode({"link": {"grant": g1_gr_pk4}})).hex(),
            "owner_policy": g1_opol4,
            "prev_input": {"sighash_bytes": [1], "txid": g1_u_last4["txid"], "vout": 0, "witness_policy": g1_opol4},
            "txid": _h32("cl4-brk-tx"),
            "vout": 0,
        }
    )
    _attach_cas_fence(fx_cl4, _h32("j-cl4"))
    add(
        "d19-mc6-inv-closure-fence-ward-guardian-0x0b-refuse",
        ["SL-GRNT-008", "SL-ORIG-006"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_cl4["bundle"],
            "chain": fx_cl4["chain"],
            "executor_cfg": fx_cl4["executor_cfg"],
            "external_witness": fx_cl4["external_witness"],
            "invocation": fx_cl4["invocation"],
            "journal": fx_cl4["journal"],
            "trusted_origin_issuer_pins": fx_cl4["trusted_origin_issuer_pins"],
            "write_race": "fence",
            "write_token": 1,
        },
        "REFUSE",
        "JOURNAL_FENCED",
        "CAS write fence during ward guardian 0x0b closure write propagates JOURNAL_FENCED (kills L7386).",
    )

    # L14102 (was L14120 RR + WC): ward issuer attempting session op="close" directly refuses WIRE_SIGNATURE!
    fx_ws = _mk_ward_grant_fx("ws-close")
    now_ws = int(fx_ws["chain"]["now"])
    so_ws_open_p = {
        "exp": now_ws + 300,
        "executor": {"key": fx_ws["executor_cfg"]["key"], "name": fx_ws["executor_cfg"]["name"]},
        "genesis": GENESIS_MAIN,
        "iat": now_ws - 10,
        "network": "main",
        "nonce": _h32("ws-so-open"),
        "op": "open",
        "proof_path": [{"grant_id": fx_ws["_gid"], "issuance_txid": fx_ws["_itx"]}],
        "quotas": [],
        "slot_binding": "slot:ward-close",
        "type": "seallink-session-open/1",
    }
    so_ws_open = sl.sign_envelope(so_ws_open_p, [fx_ws["_keys"]["agent_req"]["sk"]])
    so_ws_close_p = {**so_ws_open_p, "nonce": _h32("ws-so-close"), "op": "close", "session_id": sl.object_id(so_ws_open_p)}
    so_ws_close = sl.sign_envelope(so_ws_close_p, [fx_ws["_of_keys"]["ward_gr"]["sk"]])
    add(
        "d19-mc6-so-ward-issuer-close-refuse",
        ["SL-GRNT-013", "SL-ORIG-006"],
        "session_lifecycle",
        {
            "executor_cfg": fx_ws["executor_cfg"],
            "journal": {"journal_id": _h32("ws-so-j")},
            "steps": [
                {"bundle": fx_ws["bundle"], "chain": fx_ws["chain"], "kind": "session_open", "label": "open", "session_open": so_ws_open, "want_refusal": None, "want_verdict": "ADMIT"},
                {"bundle": fx_ws["bundle"], "chain": fx_ws["chain"], "kind": "session_open", "label": "ward-issuer-close", "session_open": so_ws_close, "want_refusal": "WIRE_SIGNATURE", "want_verdict": "REFUSE"},
            ],
            "trusted_origin_issuer_pins": fx_ws["trusted_origin_issuer_pins"],
        },
        "ADMIT",
        None,
        "Ward issuer attempting session op='close' directly refuses WIRE_SIGNATURE (kills L14120 RR + WC).",
        module="bearer-sessions",
    )

    # L15539 (or->and): verify_federation_disclosure with single_use grant refuses FEDERATION_POLICY_DENIED!
    ff_su = _mk_fed_fx("single-use-grant")
    gp_fsu = copy.deepcopy(ff_su["grant"]["payload"])
    k_fsu_g = _kp("fsu-grantee")
    k_fsu_i = _kp("fsu-issuer")
    su_fpol = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"grantee": k_fsu_g["comp"], "issuer": k_fsu_i["comp"]}}
    gp_fsu["revocation"] = {"construction": "W", "kind": "single_use", "mode": "seal", "seal": {**gp_fsu["revocation"]["seal"], "script_policy": su_fpol}}
    g_fsu = sl.sign_envelope(gp_fsu, [rm._base_invocation_fixture()["_keys"]["alice_gr"]["sk"]])
    ff_su["grant"] = g_fsu
    add(
        "d19-mc6-fed-single-use-grant-refuse",
        ["SL-SERV-004"],
        "federation",
        ff_su,
        "REFUSE",
        "FEDERATION_POLICY_DENIED",
        "Federation disclosure with single_use grant (kind != 'revocable') refuses FEDERATION_POLICY_DENIED (kills L15539 or->and).",
        module="federated-screening",
    )

    # L7367 (verify_ward_approvals RR): ward grant slot 1 validly signed by stranger key (passes wire check, fails expected_policy=gpol -> WIRE_SIGNATURE)!
    fx_wg_bk = _mk_ward_grant_fx("wg-bad-gkey")
    k_str_g1 = _kp("stranger-g1-l7367")
    gp_wg_bk = copy.deepcopy(fx_wg_bk["bundle"]["grants"][0]["payload"])
    g_wg_bk = sl.sign_guardian_envelope(
        gp_wg_bk,
        [{"guardian_name": "id/parent-a", "revision": 1, "signers": [k_str_g1["sk"]], "slot": 1}],
    )
    fx_wg_bk["bundle"]["grants"] = [g_wg_bk]
    fx_wg_bk["chain"]["txs"][fx_wg_bk["_itx"]]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(g_wg_bk)).hex()
    add(
        "d19-mc6-ward-grant-wrong-guardian-key-refuse",
        ["SL-ORIG-006", "SL-WIRE-013"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_wg_bk["bundle"],
            "chain": fx_wg_bk["chain"],
            "executor_cfg": fx_wg_bk["executor_cfg"],
            "invocation": fx_wg_bk["invocation"],
            "journal": {"journal_id": _h32("j-wg-bk-7367")},
            "trusted_origin_issuer_pins": fx_wg_bk["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "Ward grant slot 1 validly signed by stranger key passes wire check but refuses WIRE_SIGNATURE in verify_ward_approvals (kills L7367 RR).",
    )

    # L3364 (_resolve_historical_role_policy RR): issuer rotated grant key old->new; grant signed by old key but claims role_policy=other -> WIRE_SIGNATURE (mutant returns old -> NAME_ROLE_CHANGED)!
    fx_hrp = rm._base_invocation_fixture()
    k_hrp_new = _kp("hrp-new-3364")
    k_hrp_oth = _kp("hrp-oth-3364")
    k_hrp_old_sk = fx_hrp["_keys"]["alice_gr"]["sk"]
    alice_upds_hrp = fx_hrp["chain"]["names"]["id/alice"]["updates"]
    alice_pol_hrp = alice_upds_hrp[-1]["owner_policy"]
    alice_u_prev_hrp = alice_upds_hrp[-1]
    bh_rot_hrp = _h32("bh-hrp-rot-3364")
    h_rot_hrp = int(fx_hrp["chain"]["tip_height"]) - 2
    fx_hrp["chain"]["blocks"][bh_rot_hrp] = h_rot_hrp
    alice_upds_hrp.append(
        {
            "block_hash": bh_rot_hrp,
            "block_time": int(fx_hrp["chain"]["now"]) - 60,
            "confirmed_height": h_rot_hrp,
            "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output(
                "NAME_UPDATE",
                sl.compile_script_policy(alice_pol_hrp)[0],
                name=b"id/alice",
                value=sl.jcs_encode({"link": {"grant": k_hrp_new["xonly"]}}),
            ).hex(),
            "owner_policy": alice_pol_hrp,
            "prev_input": {"sighash_bytes": [1], "txid": alice_u_prev_hrp["txid"], "vout": 0, "witness_policy": alice_pol_hrp},
            "txid": _h32("tx-hrp-rot-3364"),
            "vout": 0,
        }
    )
    gp_hrp = copy.deepcopy(fx_hrp["bundle"]["grants"][0]["payload"])
    gp_hrp["issuer"]["role_policy"] = {"m": 1, "pks": [k_hrp_oth["xonly"]]}
    g_hrp = sl.sign_envelope(gp_hrp, [k_hrp_old_sk])
    gid_hrp = sl.object_id(gp_hrp)
    itx_hrp = fx_hrp["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_hrp["chain"]["txs"][itx_hrp]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(g_hrp)).hex()
    fx_hrp["bundle"]["grants"] = [g_hrp]
    inv_p_hrp = copy.deepcopy(fx_hrp["invocation"]["payload"])
    inv_p_hrp["proof_path"][0]["grant_id"] = gid_hrp
    fx_hrp["invocation"] = sl.sign_envelope(inv_p_hrp, [fx_hrp["_keys"]["agent_req"]["sk"]])
    add(
        "d19-mc6-hist-role-pol-mismatch-signed-old-refuse",
        ["SL-LDGR-007", "SL-GRNT-004"],
        "invocation",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "bundle": fx_hrp["bundle"],
            "chain": fx_hrp["chain"],
            "executor_cfg": fx_hrp["executor_cfg"],
            "invocation": fx_hrp["invocation"],
            "journal": {"journal_id": _h32("j-hrp-3364")},
        },
        "REFUSE",
        "WIRE_SIGNATURE",
        "Grant signed by historical on-chain key while claiming different issuer.role_policy refuses WIRE_SIGNATURE instead of NAME_ROLE_CHANGED (kills L3364 RR).",
    )
