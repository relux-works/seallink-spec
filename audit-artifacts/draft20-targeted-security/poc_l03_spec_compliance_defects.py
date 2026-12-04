"""PoC S3-5 [LOW — Spec-Compliance / Refusal-Code & Liveness Defects]:

Empirically verifies two fail-closed normative spec-compliance defects under strict Draft 2020-12 JSON Schema validation
(enforce_schemas=True, require_jsonschema=True) against unmodified commit e28f381:
  (A) Depth-2 `required_act` notary refusal propagation (`seallink_verifier.py:15008-15017` vs SPEC-05 §5 line 144):
      `SUBJECT_ENDED` returned by `verify_notary_act` (for an ended origin-bound notary) is NOT in the propagation
      allowlist and is swallowed into `NOTARY_REQUIRED`.
      Negative control: `verify_notary_act` directly returns `SUBJECT_ENDED`, AND `SEAL_SPENT` on the identical depth-2
      path propagates `SEAL_SPENT` verbatim.
  (B) Framework contract anchor fallback (`seallink_verifier.py:14449-14477` vs SPEC-05 §2.2 line 46 / D20-FIX-23):
      When `framework_anchor_txid` is omitted while the bound child contract has a confirmed `0x07` `contract_anchor_txid`,
      `_verify_contract_and_framework` fails to fall back to `contract_anchor_txid` and evaluates framework assents against
      live tip `decision_now`, refusing valid >72h child-anchored framework assents with `CONTRACT_ASSENT_INVALID`.
      Negative control: identical framework assents with explicit `framework_anchor_txid` ADMIT.
"""
from __future__ import annotations

import sys
from pathlib import Path
_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import copy
from _harness_s3 import (
    CHAIN_SCOPE,
    GENESIS,
    FencedJournal,
    add_name,
    add_tx,
    bh,
    clean_ch,
    h32,
    kp,
    make_chain,
    make_ended_origin_bundle,
    make_grant_with_anchor,
    make_verifier,
    sl,
    w_input,
)


def test_5a_depth2_notary_subject_ended_swallow() -> None:
    ch = make_chain(tip_h=750000, now=1770000000)

    # Trusted origin certifier
    k_ca_o, k_ca_c = kp("5a-ca-o"), kp("5a-ca-c")
    ca_reg = {"txid": h32("5a-ca-reg"), "vout": 0}
    add_name(ch, "id/5a-ca", ca_reg, k_ca_o["owner_pol"], {"link": {"cred": k_ca_c["xonly"]}}, first_h=748000, upd_h=748050)

    # Ended origin-bound notary id/5a-notary (with link.notary set on updates!)
    k_not_o, k_not_n = kp("5a-not-o"), kp("5a-not-n")
    not_reg = {"txid": h32("5a-not-reg"), "vout": 0}
    not_oid, not_ob = make_ended_origin_bundle(
        ch,
        prefix="5a-not",
        iss_name="id/5a-ca",
        iss_reg=ca_reg,
        iss_owner_pol=k_ca_o["owner_pol"],
        iss_cred_k=k_ca_c,
        subj_name="id/5a-notary",
        subj_reg=not_reg,
        subj_owner_k=k_not_o,
        h_origin=748200,
        h_fu=748300,
        h_bind=748350,
        h_end=749500,
    )
    # Add owner-authored update setting link.notary (preserving link.origin) BEFORE end height
    add_name(
        ch,
        "id/5a-notary",
        not_reg,
        k_not_o["owner_pol"],
        {"link": {"notary": k_not_n["xonly"], "origin": not_oid}},
        first_h=748300,
        upd_h=748400,
        firstupdate_self_funded=True,
    )

    # Autonomous non-origin notary id/5a-notary2 (for negative control: revocable notary_seal spent -> SEAL_SPENT propagates!)
    k_not2_o, k_not2_n, k_not2_s = kp("5a-not2-o"), kp("5a-not2-n"), kp("5a-not2-s")
    not2_reg = {"txid": h32("5a-not2-reg"), "vout": 0}
    add_name(ch, "id/5a-notary2", not2_reg, k_not2_o["owner_pol"], {"link": {"notary": k_not2_n["xonly"]}}, first_h=748000, upd_h=748100)
    not2_seal_tx, not2_spend_tx = h32("5a-not2-seal-tx"), h32("5a-not2-spend-tx")
    add_tx(ch, not2_seal_tx, 749000, {"0": {"script_pubkey_hex": k_not2_s["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, not2_spend_tx, 749600, {}, inputs=[w_input(ch, not2_seal_tx, 0, key_info=k_not2_s)])
    ch["txs"][not2_seal_tx]["outputs"]["0"]["spent_by_txid"] = not2_spend_tx

    # Issuer, delegate, executor, child recipient
    k_iss_o, k_iss_g = kp("5a-iss-o"), kp("5a-iss-g")
    k_del, k_cseal, k_exec, k_rcpt, k_row = kp("5a-del"), kp("5a-cseal"), kp("5a-exec"), kp("5a-rcpt"), kp("5a-row")
    iss_reg, exec_reg = {"txid": h32("5a-iss-reg"), "vout": 0}, {"txid": h32("5a-exec-reg"), "vout": 0}
    add_name(ch, "id/5a-exec", exec_reg, k_exec["owner_pol"], {}, first_h=748000, upd_h=748100)
    iss_man = {
        "network": "main",
        "owner": "id/5a-iss",
        "providers": [
            {"label": "work", "provider": {"name": "id/5a-exec", "owner_policy": k_exec["owner_pol"], "registration": exec_reg}, "service_type": "mail"}
        ],
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    add_name(
        ch,
        "id/5a-iss",
        iss_reg,
        k_iss_o["owner_pol"],
        {"link": {"grant": k_iss_g["xonly"]}, "m": {"h": sl.content_addr(iss_man), "s": 1}},
        first_h=748000,
        upd_h=748200,
    )

    target = "mailbox:id/5a-iss:work"
    q_parent = [{"kind": "seallink/count", "max": "10", "resource": target, "unit": "messages", "window": "term"}]
    q_child = [{"kind": "seallink/count", "max": "5", "resource": target, "unit": "messages", "window": "term"}]
    row_tx = h32("5a-row-tx")
    add_tx(ch, row_tx, 749800, {"0": {"script_pubkey_hex": k_row["p2wpkh_spk"], "value_sat": 1000}})

    not1_pin = {"name": "id/5a-notary", "owner_policy": k_not_o["owner_pol"], "registration": not_reg}
    not2_pin = {"name": "id/5a-notary2", "owner_policy": k_not2_o["owner_pol"], "registration": not2_reg}

    delegate_spec = {
        "child_seal_key": k_cseal["pk33"],
        "groups": [
            {
                "ranges": [{"count": 1, "first": 0, "script_policy": k_row["owner_pol"], "txid": row_tx}],
                "template": {
                    "capabilities": [{"action": "mail/read", "quotas": q_child, "target": target}],
                    "executor": {"key": k_exec["xonly"], "name": "id/5a-exec"},
                    "notary_mode": "required_act",
                    "notary_name": "id/5a-notary",
                    "recipient_rule": {"key": k_rcpt["xonly"], "mode": "exact_key"},
                },
            }
        ],
        "key": k_del["xonly"],
        "notaries": [not1_pin, not2_pin],
        "pools": q_child,
    }
    iss_pin = {"name": "id/5a-iss", "owner_policy": k_iss_o["owner_pol"], "registration": iss_reg, "role_policy": k_iss_g["role_pol"]}
    parent_g, parent_itx, _ = make_grant_with_anchor(
        ch,
        prefix="5a-pg",
        issuer_pin=iss_pin,
        issuer_grant_k=k_iss_g,
        recipient={"key": k_del["xonly"], "mode": "key"},
        executor={"key": k_exec["xonly"], "name": "id/5a-exec"},
        capabilities=[{"action": "mail/read", "quotas": q_parent, "target": target}],
        delegate=delegate_spec,
    )
    pgid = sl.object_id(parent_g["payload"])

    # Depth-2 child grant anchored with 0x01 spending linkage + row_coin
    k_clink = kp("5a-clink")
    cseal_tx = h32("5a-cseal-tx")
    add_tx(
        ch,
        cseal_tx,
        749905,
        {
            "0": {"script_pubkey_hex": k_cseal["p2wpkh_spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k_clink["p2wpkh_spk"], "value_sat": 1000},
        },
    )
    child_gp = {
        "capabilities": [{"action": "mail/read", "quotas": q_child, "target": target}],
        "executor": {"key": k_exec["xonly"], "name": "id/5a-exec"},
        "genesis": GENESIS,
        "network": "main",
        "not_after_height": 755000,
        "not_before_height": 749900,
        "parent": {"grant_id": pgid, "ordinal": 1},
        "recent_block": bh(749900),
        "recipient": {"key": k_rcpt["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k_cseal["owner_pol"], "txid": cseal_tx, "vout": 0}},
        "type": "seallink-grant/1",
    }
    child_g = sl.sign_envelope(child_gp, [k_del["sk"]])
    cgid = sl.object_id(child_gp)
    child_itx = h32("5a-c-itx")
    c_iss_prep = {"genesis": GENESIS, "grant_content_addr": sl.content_addr(child_g), "grant_id": cgid, "type": "seallink-issuance/1"}
    add_tx(
        ch,
        child_itx,
        749910,
        {},
        inputs=[w_input(ch, cseal_tx, 1, key_info=k_clink), w_input(ch, row_tx, 0, key_info=k_row)],
        opreturn_hex=sl.encode_opreturn(0x01, sl.signing_digest(c_iss_prep).hex()).hex(),
    )
    ch["txs"][cseal_tx]["outputs"]["1"]["spent_by_txid"] = child_itx
    ch["txs"][row_tx]["outputs"]["0"]["spent_by_txid"] = child_itx

    # Revocable notary act by ENDED notary id/5a-notary (evaluated at tip -> SUBJECT_ENDED!)
    k_n1s = kp("5a-n1-seal")
    n1s_tx = h32("5a-n1-seal-tx")
    add_tx(ch, n1s_tx, 749000, {"0": {"script_pubkey_hex": k_n1s["p2wpkh_spk"], "value_sat": 1000}})
    na1_p = {
        "act_kind": "child-within-parent",
        "attested_at": ch["block_times"]["749915"],
        "details": {"child_grant_id": cgid, "kind": "child-within-parent", "ordinal": 1, "parent_grant_id": pgid},
        "genesis": GENESIS,
        "lifecycle": "revocable",
        "network": "main",
        "notary": {**not1_pin, "role_policy": k_not_n["role_pol"]},
        "notary_seal": {"script_policy": k_n1s["owner_pol"], "txid": n1s_tx, "vout": 0},
        "target_sha256": cgid,
        "tip_hash": bh(749915),
        "tip_height": 749915,
        "type": "seallink-notary/1",
    }
    na1 = sl.sign_envelope(na1_p, [k_not_n["sk"]])
    na1_atx = h32("5a-na1-0x04")
    add_tx(ch, na1_atx, 749915, {}, opreturn_hex=sl.encode_opreturn(0x04, sl.content_addr(na1)).hex())

    # Revocable notary act by id/5a-notary2 with SPENT notary_seal (negative control: SEAL_SPENT propagates!)
    na2_p = {
        **na1_p,
        "notary": {**not2_pin, "role_policy": k_not2_n["role_pol"]},
        "notary_seal": {"script_policy": k_not2_s["owner_pol"], "txid": not2_seal_tx, "vout": 0},
    }
    na2 = sl.sign_envelope(na2_p, [k_not2_n["sk"]])
    na2_atx = h32("5a-na2-0x04")
    add_tx(ch, na2_atx, 749915, {}, opreturn_hex=sl.encode_opreturn(0x04, sl.content_addr(na2)).hex())

    v = make_verifier(trusted_origin_issuer_pins=[{"name": "id/5a-ca", "registration": ca_reg}])

    # Direct verify_notary_act confirms SUBJECT_ENDED on na1
    direct_res = v.verify_notary_act(
        na1, na1_atx, clean_ch(ch), allowed_notaries=[not1_pin, not2_pin],
        expected_child_binding={"child_grant_id": cgid, "ordinal": 1, "parent_grant_id": pgid},
        origin_bundle=not_ob,
    )
    assert direct_res.verdict == "REFUSE" and direct_res.refusal_code == "SUBJECT_ENDED", direct_res

    inv_env = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "Inbox", "message_id": "m1"},
            "executor": {"key": k_exec["xonly"], "name": "id/5a-exec"},
            "exp": ch["now"] + 600,
            "genesis": GENESIS,
            "iat": ch["now"] - 10,
            "network": "main",
            "nonce": h32("5a-inv-n"),
            "proof_path": [{"grant_id": pgid, "issuance_txid": parent_itx}, {"grant_id": cgid, "issuance_txid": child_itx}],
            "target": target,
            "type": "seallink-invocation/1",
        },
        [k_rcpt["sk"]],
    )
    exec_cfg = {
        "key": k_exec["xonly"],
        "mailbox_bindings": {target: {"name": "id/5a-iss", "registration": iss_reg}},
        "name": "id/5a-exec",
        "pin": {"name": "id/5a-exec", "owner_policy": k_exec["owner_pol"], "registration": exec_reg},
    }

    # POSITIVE DEFECT 5A: depth-2 admit_and_reserve collapses SUBJECT_ENDED -> NOTARY_REQUIRED (violating SPEC-05 §5 line 144!)
    j_pos = FencedJournal(h32("j-5a-pos"), chain_scope=CHAIN_SCOPE)
    res_pos = v.admit_and_reserve(
        inv_env,
        {"grants": [parent_g, child_g], "manifests": {"id/5a-iss": iss_man}, "notary_act": na1, "notary_anchor_txid": na1_atx, "notary_origin_bundle": not_ob},
        clean_ch(ch),
        j_pos,
        exec_cfg,
    )
    assert res_pos.verdict == "REFUSE" and res_pos.refusal_code == "NOTARY_REQUIRED", res_pos

    # NEGATIVE CONTROL 5A: Same depth-2 path with an un-ended notary whose notary_seal is SPENT -> propagates SEAL_SPENT verbatim!
    ch_neg = copy.deepcopy(ch)
    # Remove end_tx spend on id/5a-notary status_seal so notary origin is active, and spend na1's notary_seal instead!
    not_ss_tx = h32("5a-not-ss-tx")
    ch_neg["txs"][not_ss_tx]["outputs"]["0"].pop("spent_by_txid", None)
    n1s_spend = h32("5a-n1-seal-spend")
    add_tx(ch_neg, n1s_spend, 749950, {}, inputs=[w_input(ch_neg, n1s_tx, 0, key_info=k_n1s)])
    ch_neg["txs"][n1s_tx]["outputs"]["0"]["spent_by_txid"] = n1s_spend
    not_ob_live = {k: val for k, val in not_ob.items() if k != "end_record"}
    j_neg = FencedJournal(h32("j-5a-neg"), chain_scope=CHAIN_SCOPE)
    res_neg = v.admit_and_reserve(
        inv_env,
        {"grants": [parent_g, child_g], "manifests": {"id/5a-iss": iss_man}, "notary_act": na1, "notary_anchor_txid": na1_atx, "notary_origin_bundle": not_ob_live},
        clean_ch(ch_neg),
        j_neg,
        exec_cfg,
    )
    assert res_neg.verdict == "REFUSE" and res_neg.refusal_code == "SEAL_SPENT", res_neg
    print(
        f"[PASS] S3-5A (depth-2 required_act:15008-15017): direct verify_notary_act->{direct_res.refusal_code}, "
        f"depth-2 admit_and_reserve SWALLOWED into {res_pos.refusal_code} "
        f"(neg control: spent notary_seal propagated {res_neg.refusal_code})"
    )


def test_5b_framework_anchor_fallback() -> None:
    # Child contract anchored via 0x07 10 days ago (1440 blocks = 864000s > 72h!), framework_anchor_txid omitted
    ch = make_chain(tip_h=750000, now=1770000000)
    k_iss_o, k_iss_g = kp("5b-iss-o"), kp("5b-iss-g")
    k_exec, k_rcpt = kp("5b-exec"), kp("5b-rcpt")
    k_fw_s, k_c_s = kp("5b-fw-s"), kp("5b-c-s")
    iss_reg, exec_reg = {"txid": h32("5b-iss-reg"), "vout": 0}, {"txid": h32("5b-exec-reg"), "vout": 0}
    add_name(ch, "id/5b-iss", iss_reg, k_iss_o["owner_pol"], {"link": {"grant": k_iss_g["xonly"]}}, first_h=747500, upd_h=748000)
    add_name(ch, "id/5b-exec", exec_reg, k_exec["owner_pol"], {}, first_h=747500, upd_h=748000)

    fw_stx, c_stx = h32("5b-fw-stx"), h32("5b-c-stx")
    add_tx(ch, fw_stx, 748200, {"0": {"script_pubkey_hex": k_fw_s["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, c_stx, 748210, {"0": {"script_pubkey_hex": k_c_s["p2wpkh_spk"], "value_sat": 1000}})

    cfg_sha = h32("5b-cfg")
    target = "station:id/5b-exec:ws1"
    quotas = [{"kind": "seallink/count", "max": "5", "resource": target, "unit": "starts", "window": "term"}]
    parties = [
        {"name_pin": {"name": "id/5b-iss", "owner_policy": k_iss_o["owner_pol"], "registration": iss_reg}, "party_id": "p1", "role": "client", "signing_policy": k_iss_g["role_pol"]},
        {"party_id": "p2", "role": "operator", "signing_policy": k_rcpt["role_pol"]},
    ]
    fw_c = {
        "clause_commitments": [sl.clause_commit(h32("5b-fw-cs"), {"text": "FW"})],
        "config_sha256": cfg_sha,
        "contract_salt": h32("5b-fw-salt"),
        "genesis": GENESIS,
        "network": "main",
        "parties": parties,
        "profile": "seallink/agent-session-v1",
        "seal": {"script_policy": k_fw_s["owner_pol"], "txid": fw_stx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": 760000, "not_before_height": 748200},
    }
    fw_id = sl.object_id(fw_c)
    c_c = {
        "clause_commitments": [sl.clause_commit(h32("5b-c-cs"), {"text": "Child"})],
        "config_sha256": cfg_sha,
        "contract_salt": h32("5b-c-salt"),
        "framework_id": fw_id,
        "genesis": GENESIS,
        "network": "main",
        "parties": parties,
        "profile": "seallink/agent-session-v1",
        "seal": {"script_policy": k_c_s["owner_pol"], "txid": c_stx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": 756000, "not_before_height": 748300},
    }
    c_id = sl.object_id(c_c)

    # Both contracts concluded 10 days ago at height 748500 (864000s ago > 259200s = 72h!)
    h_concl = 748500
    t_concl = ch["block_times"][str(h_concl)]

    def _mk_a(cid: str, pid: str, role: str, sk_k: dict, nlbl: str, pname: str | None = None):
        ap = {"expires_at": t_concl + 100000, "genesis": GENESIS, "issued_at": t_concl - 600, "network": "main", "nonce": h32(nlbl), "party_id": pid, "party_role": role, "target_id": cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}
        if pname:
            ap["party_name"] = pname
        return sl.sign_envelope(ap, [sk_k["sk"]])

    fw_assents = [_mk_a(fw_id, "p1", "client", k_iss_g, "5b-fa1", "id/5b-iss"), _mk_a(fw_id, "p2", "operator", k_rcpt, "5b-fa2")]
    c_assents = [_mk_a(c_id, "p1", "client", k_iss_g, "5b-ca1", "id/5b-iss"), _mk_a(c_id, "p2", "operator", k_rcpt, "5b-ca2")]

    # Anchor ALL assents via 0x01 at h=748490 <= h_concl=748500
    fw_ancs, c_ancs = {}, {}
    for i, a in enumerate(fw_assents):
        tx = h32(f"5b-fa-anc-{i}")
        add_tx(ch, tx, 748490, {}, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(a)).hex())
        fw_ancs[a["payload"]["party_id"]] = {"txid": tx}
    for i, a in enumerate(c_assents):
        tx = h32(f"5b-ca-anc-{i}")
        add_tx(ch, tx, 748490, {}, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(a)).hex())
        c_ancs[a["payload"]["party_id"]] = {"txid": tx}

    c_atx = h32("5b-c-0x07")
    add_tx(ch, c_atx, h_concl, {}, opreturn_hex=sl.encode_opreturn(0x07, c_id).hex())
    fw_atx = h32("5b-fw-0x07")
    add_tx(ch, fw_atx, h_concl, {}, opreturn_hex=sl.encode_opreturn(0x07, fw_id).hex())

    iss_pin = {"name": "id/5b-iss", "owner_policy": k_iss_o["owner_pol"], "registration": iss_reg, "role_policy": k_iss_g["role_pol"]}
    genv, itx, _ = make_grant_with_anchor(
        ch,
        prefix="5b-g",
        issuer_pin=iss_pin,
        issuer_grant_k=k_iss_g,
        recipient={"key": k_rcpt["xonly"], "mode": "key"},
        executor={"key": k_exec["xonly"], "name": "id/5b-exec"},
        capabilities=[{"action": "agent/session", "quotas": quotas, "target": target}],
        contract_id=c_id,
    )
    gid = sl.object_id(genv["payload"])
    inv_env = sl.sign_envelope(
        {
            "action": "agent/session",
            "arguments": {"config_sha256": cfg_sha, "op": "start", "session_slot": "ws1"},
            "executor": {"key": k_exec["xonly"], "name": "id/5b-exec"},
            "exp": ch["now"] + 600,
            "genesis": GENESIS,
            "iat": ch["now"] - 10,
            "network": "main",
            "nonce": h32("5b-inv-n"),
            "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
            "target": target,
            "type": "seallink-invocation/1",
        },
        [k_rcpt["sk"]],
    )
    exec_cfg = {
        "key": k_exec["xonly"],
        "name": "id/5b-exec",
        "pin": {"name": "id/5b-exec", "owner_policy": k_exec["owner_pol"], "registration": exec_reg},
        "runtime_config_sha256": cfg_sha,
        "station_slot_bindings": {target: [{"name": "id/5b-iss", "owner_policy": k_iss_o["owner_pol"], "registration": iss_reg}]},
    }
    base_bundle = {
        "assent_anchors": c_ancs,
        "contract": c_c,
        "contract_anchor_txid": c_atx,
        "contract_assents": c_assents,
        "framework_assent_anchors": fw_ancs,
        "framework_assents": fw_assents,
        "framework_contract": fw_c,
        "grants": [genv],
    }

    v = make_verifier()
    # POSITIVE DEFECT 5B: Omitting framework_anchor_txid while contract_anchor_txid is present fails with CONTRACT_ASSENT_INVALID
    # instead of falling back to contract_anchor_txid per SPEC-05 §2.2 line 46 (D20-FIX-23)!
    j_pos = FencedJournal(h32("j-5b-pos"), chain_scope=CHAIN_SCOPE)
    res_pos = v.admit_and_reserve(inv_env, base_bundle, clean_ch(ch), j_pos, exec_cfg)
    assert res_pos.verdict == "REFUSE" and res_pos.refusal_code == "CONTRACT_ASSENT_INVALID", res_pos

    # NEGATIVE CONTROL 5B: Supplying explicit framework_anchor_txid at the exact same height ADMITS!
    j_neg = FencedJournal(h32("j-5b-neg"), chain_scope=CHAIN_SCOPE)
    res_neg = v.admit_and_reserve(inv_env, {**base_bundle, "framework_anchor_txid": fw_atx}, clean_ch(ch), j_neg, exec_cfg)
    assert res_neg.verdict == "ADMIT", res_neg
    print(
        f"[PASS] L-03b (framework_anchor_txid fallback:14449-14477): omitted framework_anchor_txid with confirmed 0x07 "
        f"contract_anchor_txid refused {res_pos.refusal_code} instead of falling back per SPEC-05 §2.2:46 "
        f"(neg control: explicit framework_anchor_txid -> {res_neg.verdict})"
    )


def test_5c_federation_phase2_issuer_origin_bundle_drop() -> None:
    """L-03c: verify_federation_disclosure:17511 passes peer_ctx.get('origin_bundle') instead of ob_iss_f
    into Phase-2 verify_owner_command, refusing legitimate origin-bound issuers who use the canonical
    D20-FIX-14(c) peer_ctx['issuer_origin_bundle'] key!
    """
    import _harness_s2 as h2
    import seallink_verifier as sv

    env = h2.build_autonomous_origin_env(tag="l03c", with_recovery=False)
    cv = env["cv"]
    tip_h = cv["tip_height"]
    now = cv["now"]
    k_b1 = env["k_b1"]
    k_b1_grant = env["k_b1_grant"]
    f2_sk = sl.deterministic_p256_privkey("l03c-f2")
    f2_pk = sl.p256_compressed_pubkey(f2_sk)
    k_exec_own = h2.kp("l03c-exec-own")
    k_exec_act = h2.kp("l03c-exec-act")
    k_rcpt_own = h2.kp("l03c-rcpt-own")
    k_dseal = h2.kp("l03c-dseal")
    dseal_tx = h2.h32("l03c-dseal-tx")
    h2.add_confirmed_tx(cv, dseal_tx, 748150, {"0": {"script_pubkey_hex": k_dseal["spk_hex"], "value_sat": 1000}})
    k_gfund = h2.kp("l03c-gfund")
    k_gseal = h2.kp("l03c-gseal")
    k_glink = h2.kp("l03c-glink")
    gfund_tx = h2.h32("l03c-gfund-tx")
    gseal_tx = h2.h32("l03c-gseal-tx")
    giss_tx = h2.h32("l03c-giss-tx")
    h2.add_confirmed_tx(cv, gfund_tx, tip_h - 20, {"0": {"script_pubkey_hex": k_gfund["spk_hex"], "value_sat": 2000, "spent_by_txid": gseal_tx}})
    h2.add_confirmed_tx(
        cv,
        gseal_tx,
        tip_h - 9,
        {
            "0": {"script_pubkey_hex": k_gseal["spk_hex"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k_glink["spk_hex"], "value_sat": 1000, "spent_by_txid": giss_tx},
        },
        inputs=[h2.spend_input_for_policy(cv, gfund_tx, 0, k_gfund["owner_pol"])],
    )

    dev_entry = {
        "type": "seallink-device-entry/1",
        "network": "main",
        "owner": "id/l03c-b1",
        "salt": h2.h32("l03c-dsalt"),
        "label": "dev-1",
        "ceiling": 2,
        "alg": "fido2-es256",
        "key": f2_pk,
        "presence": "up",
        "rp_id": "example.org",
        "seal": {"txid": dseal_tx, "vout": 0, "script_policy": k_dseal["owner_pol"]},
    }
    dev_root, dev_proofs = sl.build_salted_set_merkle([dev_entry], depth=16, mask_seed=bytes.fromhex(h2.h32("l03c-mask")))
    dev_head = {
        "type": "seallink-set-head/1",
        "network": "main",
        "owner": "id/l03c-b1",
        "set_kind": "devices",
        "seq": 1,
        "merkle_root": dev_root,
    }
    dev_proof = {"entry": dev_entry, "head": dev_head, "proof": dev_proofs[sl.signing_digest(dev_entry).hex()]}
    man_payload = {
        "type": "seallink-manifest/1",
        "network": "main",
        "owner": "id/l03c-b1",
        "seq": 1,
        "sets": {"devices": {"seq": 1, "sha256": sl.content_addr(dev_head)}},
    }
    man_caddr = sl.content_addr(man_payload)
    h2.append_name_update(
        cv,
        env["b1_rec"],
        "id/l03c-b1",
        h2.h32("l03c-b1-upd-man"),
        748200,
        k_b1["owner_pol"],
        {"link": {"origin": env["oid"], "grant": k_b1_grant["xpk"]}, "m": {"h": man_caddr, "s": 1}},
    )
    exec_reg = h2.h32("l03c-exec-reg")
    h2.add_name_lineage(cv, "id/l03c-exec", exec_reg, k_exec_own["owner_pol"], {"link": {"act": k_exec_act["xpk"]}}, first_h=748050)
    rcpt_reg = h2.h32("l03c-rcpt-reg")
    h2.add_name_lineage(cv, "id/l03c-rcpt", rcpt_reg, k_rcpt_own["owner_pol"], {}, first_h=748050)

    iss_pin = {
        "name": "id/l03c-b1",
        "registration": {"txid": env["b1_reg_tx"], "vout": 0},
        "owner_policy": k_b1["owner_pol"],
        "role_policy": k_b1_grant["role_pol"],
    }
    grant_p = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": h2.GENESIS_MAIN,
        "issuer": iss_pin,
        "executor": {"name": "id/l03c-exec", "key": k_exec_act["xpk"]},
        "recipient": {"mode": "name", "name": "id/l03c-rcpt", "owner_policy": k_rcpt_own["owner_pol"], "registration": {"txid": rcpt_reg, "vout": 0}},
        "capabilities": [{"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "1", "resource": "mailbox:id/l03c-b1:work", "unit": "messages", "window": "term"}], "target": "mailbox:id/l03c-b1:work"}],
        "not_before_height": tip_h - 10,
        "not_after_height": tip_h + 100,
        "recent_block": h2.bh(tip_h - 10),
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"txid": gseal_tx, "vout": 0, "script_policy": k_gseal["owner_pol"]}},
    }
    grant_env = sl.sign_envelope(grant_p, [k_b1_grant["sk"]])
    gid = sl.object_id(grant_p)
    h2.add_confirmed_tx(
        cv,
        giss_tx,
        tip_h - 8,
        {},
        inputs=[h2.spend_input_for_policy(cv, gseal_tx, 1, k_glink["owner_pol"])],
        opreturn_hex=sl.encode_opreturn(0x01, sl.signing_digest({"genesis": h2.GENESIS_MAIN, "grant_content_addr": sl.content_addr(grant_env), "grant_id": gid, "type": "seallink-issuance/1"}).hex()).hex(),
    )

    disc_fields = {"legal_name": h2.h32("Alice Smith")}
    fsha = sl.pii_disclosure_digest("id/l03c-b1", "id/l03c-rcpt", "id/l03c-exec", disc_fields)
    cmd_p = {
        "type": "seallink-owner-command/1",
        "network": "main",
        "genesis": h2.GENESIS_MAIN,
        "owner": "id/l03c-b1",
        "target_executor": "id/l03c-exec",
        "level": 2,
        "command": "approve-pii-disclosure",
        "arguments": {"grant_id": gid, "route_mode": "direct", "recipient_name": "id/l03c-rcpt", "fields_sha256": fsha},
        "iat": now - 30,
        "exp": now + 300,
        "nonce": h2.h32("l03c-cmd-nonce"),
    }
    cmd_env = sl.sign_envelope(cmd_p, [f2_sk], alg="fido2-es256", rp_id="example.org", origin="https://example.org")
    policy = {
        "trust_root_pin": {"name": "id/l03c-b1", "registration": {"txid": env["b1_reg_tx"], "vout": 0}, "owner_policy": k_b1["owner_pol"]},
        "local_executor_name": "id/l03c-exec",
        "trusted_peers": ["id/l03c-rcpt"],
        "disclosure_fields": disc_fields,
        "expected_rp_id": "example.org",
    }
    v = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=h2.GENESIS_MAIN,
        trusted_origin_issuer_pins=[{"name": "id/l03c-iss", "registration": {"txid": env["iss_pin"]["registration"]["txid"], "vout": 0}}],
        enabled_modules={"core", "federated-screening", "webauthn-fido2"},
        enforce_schemas=True,
        require_jsonschema=True,
    )
    chain_obj = sv.ChainView(cv)

    # NEGATIVE CONTROL 5C: legacy peer_ctx["origin_bundle"] -> ADMIT
    j_neg = sv.FencedJournal(h2.h32("l03c-j-neg"), write_token=1, chain_scope=CHAIN_SCOPE)
    res_neg = v.verify_federation_disclosure(
        policy,
        {
            "phase": "pii_disclosure",
            "peer_id": "id/l03c-rcpt",
            "route_hops": [{"actor": "id/l03c-rcpt", "role": "service"}],
            "approval_command": cmd_env,
            "device_proof": dev_proof,
            "manifests": {"id/l03c-b1": man_payload},
            "issuance_txid": giss_tx,
            "origin_bundle": env["ob"],
        },
        grant_env,
        chain_obj,
        journal=j_neg,
    )
    assert res_neg.verdict == "ADMIT", res_neg

    # POSITIVE DEFECT 5C: D20-FIX-14(c) canonical peer_ctx["issuer_origin_bundle"] -> REFUSE ORIGIN_UNVERIFIED!
    j_pos = sv.FencedJournal(h2.h32("l03c-j-pos"), write_token=1, chain_scope=CHAIN_SCOPE)
    res_pos = v.verify_federation_disclosure(
        policy,
        {
            "phase": "pii_disclosure",
            "peer_id": "id/l03c-rcpt",
            "route_hops": [{"actor": "id/l03c-rcpt", "role": "service"}],
            "approval_command": cmd_env,
            "device_proof": dev_proof,
            "manifests": {"id/l03c-b1": man_payload},
            "issuance_txid": giss_tx,
            "issuer_origin_bundle": env["ob"],
        },
        grant_env,
        chain_obj,
        journal=j_pos,
    )
    assert res_pos.verdict == "REFUSE" and res_pos.refusal_code == "ORIGIN_UNVERIFIED", res_pos
    print(
        f"[PASS] L-03c (verify_federation_disclosure:17511): canonical peer_ctx['issuer_origin_bundle'] dropped in "
        f"Phase-2 verify_owner_command -> {res_pos.verdict} {res_pos.refusal_code} "
        f"(neg control: peer_ctx['origin_bundle'] -> {res_neg.verdict})"
    )


if __name__ == "__main__":
    test_5a_depth2_notary_subject_ended_swallow()
    test_5b_framework_anchor_fallback()
    test_5c_federation_phase2_issuer_origin_bundle_drop()
    print("ALL L-03 ASSERTIONS PASSED!")
