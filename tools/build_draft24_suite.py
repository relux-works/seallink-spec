#!/usr/bin/env python3
"""
v1.0.0-draft.24 Conformance, Security Regression & Coverage-Closure Suite (D24-FIX-01..D24-FIX-21).

Compact, discriminating portable vectors closing every BLOCKER, HIGH group, CAA-1 Trap,
and MEDIUM/LOW coverage gap ratified in `v1.0.0-draft.24`.
"""

from __future__ import annotations

import copy
from typing import Any, Callable

import build_draft11_suite as bd11
import build_draft13_suite as bd13
import build_draft22_suite as bd22
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
GENESIS_REGTEST = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
_h32 = rm._h32
_kp = rm._kp
_spk_hex = rm._spk_hex
P2A_SPK_HEX = "51024e73"


def _flip_hex64(h: str) -> str:
    return ("0" if h[0] != "0" else "1") + h[1:]


def _issuance_digest(grant_env: dict[str, Any]) -> str:
    gp = grant_env["payload"]
    gid = sl.object_id(gp)
    prep: dict[str, Any] = {
        "genesis": GENESIS_MAIN,
        "grant_content_addr": sl.content_addr(grant_env),
        "grant_id": gid,
        "type": "seallink-issuance/1",
    }
    if "contract_id" in gp:
        prep["contract_id"] = gp["contract_id"]
    return sl.signing_digest(prep).hex()


def _name_upd(
    name: str,
    pol: dict[str, Any],
    val_obj: dict[str, Any],
    *,
    txid: str,
    height: int,
    prev_txid: str,
    prev_pol: dict[str, Any],
    prev_vout: int = 0,
    vout: int = 0,
    sighash: list[int] | None = None,
    opreturn_hex: str | None = None,
) -> dict[str, Any]:
    u: dict[str, Any] = {
        "confirmed_height": height,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output(
            "NAME_UPDATE", bytes.fromhex(_spk_hex(pol)), name=name.encode("utf-8"), value=sl.jcs_encode(val_obj)
        ).hex(),
        "owner_policy": pol,
        "prev_input": {
            "sighash_bytes": sighash if sighash is not None else [1],
            "txid": prev_txid,
            "vout": prev_vout,
            "witness_policy": prev_pol,
        },
        "txid": txid,
        "vout": vout,
    }
    if opreturn_hex is not None:
        u["opreturn_hex"] = opreturn_hex
    return u


def _mk_tea_from_log4(log: dict[str, Any], idx: int, *, ancestor_log_ids: list[str] | None = None) -> dict[str, Any]:
    cp_p = log["cps"][idx]["payload"]
    tea: dict[str, Any] = {
        "checkpoint_state_id": sl.checkpoint_state_id(cp_p),
        "checkpoint_txid": log["cp_txs"][idx],
        "checkpoints_root": cp_p["checkpoints_root"],
        "denials_root": cp_p["denials_root"],
        "genesis_seal_outpoint": copy.deepcopy(log["gen_op"]),
        "issuer_name": log["iss_name"],
        "issuer_registration": copy.deepcopy(log["iss_reg"]),
        "log_id": log["log_id"],
        "log_root_height": int(log["cp_hs"][0]),
        "next_log_policy": copy.deepcopy(log["seal_pol"]),
        "next_log_vout": 1,
        "root_log_id": log["log_id"],
        "seq": int(cp_p["seq"]),
        "terminal": bool(cp_p.get("terminal", False)),
    }
    if ancestor_log_ids:
        tea["ancestor_log_ids"] = list(ancestor_log_ids)
    return tea


def _mk_agent_tool_fx(label: str, *, include_resource_path: bool = True) -> dict[str, Any]:
    fx = rm._base_invocation_fixture()
    fx["executor_cfg"]["name"] = "id/station-a"
    fx["executor_cfg"].pop("pin", None)
    fx["executor_cfg"]["station_slot_bindings"] = {
        "station:id/station-a:slot1": [{"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}]
    }
    raw_inp = b'{"cmd":"pytest","args":["-q"]}'
    inp_sha = sl.sha256(raw_inp).hex()
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["executor"] = {"key": fx["_keys"]["host_rcpt"]["xonly"], "name": "id/station-a"}
    gp["capabilities"] = [{
        "action": "agent/tool",
        "quotas": [{"kind": "seallink/count", "max": "10", "resource": "station:id/station-a:slot1", "unit": "calls", "window": "term"}],
        "target": "station:id/station-a:slot1",
    }]
    rm._reanchor_grant(fx, gp)
    inv_p = copy.deepcopy(fx["invocation"]["payload"])
    inv_p["action"] = "agent/tool"
    inv_p["executor"] = gp["executor"]
    inv_p["target"] = "station:id/station-a:slot1"
    inv_p["nonce"] = _h32(f"{label}-nonce")
    args: dict[str, Any] = {"input_sha256": inp_sha, "max_output_bytes": "65536", "tool_name": "pytest"}
    if include_resource_path:
        args["resource_path"] = "/workspace/tests"
    inv_p["arguments"] = args
    fx["invocation"] = sl.sign_envelope(inv_p, [fx["_keys"]["agent_req"]["sk"]])
    fx["raw_input_hex"] = raw_inp.hex()
    return fx


def _mk_bearer_agent_tool_step(label: str, *, include_resource_path: bool = True) -> dict[str, Any]:
    fx = _mk_agent_tool_fx(label, include_resource_path=include_resource_path)
    now0 = fx["chain"]["now"]
    ge = fx["bundle"]["grants"][0]
    gid = sl.object_id(ge["payload"])
    itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    so = sl.sign_envelope(
        {
            "executor": fx["invocation"]["payload"]["executor"],
            "exp": now0 + 600,
            "genesis": GENESIS_MAIN,
            "iat": now0,
            "network": "main",
            "nonce": _h32(f"{label}-so-n"),
            "op": "open",
            "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
            "quotas": [{"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:slot1", "unit": "calls", "window": "term"}],
            "slot_binding": f"slot-{label}",
            "type": "seallink-session-open/1",
        },
        [fx["_keys"]["agent_req"]["sk"]],
    )
    args: dict[str, Any] = {
        "input_sha256": sl.sha256(bytes.fromhex(fx["raw_input_hex"])).hex(),
        "max_output_bytes": "65536",
        "tool_name": "pytest",
    }
    if include_resource_path:
        args["resource_path"] = "/workspace/tests"
    return {
        "args": args,
        "bundle": fx["bundle"],
        "chain": fx["chain"],
        "executor_cfg": fx["executor_cfg"],
        "grant_env": ge,
        "raw_input_hex": fx["raw_input_hex"],
        "session_open": so,
        "slot_binding": f"slot-{label}",
    }


def _mk_pre_theft_log_fixture(label: str, *, log_root_height: int, h_seg: int, h_c: int, h_cp: int) -> dict[str, Any]:
    """Build compact log fixture with custody break at h_seg and post-break 0x0b(log_seal, h_c)."""
    fx = rm._base_invocation_fixture()
    ch = copy.deepcopy(fx["chain"])
    k_own1, k_own2 = _kp(f"{label}-own1"), _kp(f"{label}-own2")
    k_role, k_seal = _kp(f"{label}-role"), _kp(f"{label}-seal")
    pol1, pol2 = {"kind": "key", "pk": k_own1["comp"]}, {"kind": "key", "pk": k_own2["comp"]}
    seal_pol = {"kind": "key", "pk": k_seal["comp"]}
    seal_spk = _spk_hex(seal_pol)
    iss_name = f"id/{label}"
    iss_reg = {"txid": _h32(f"{label}-reg"), "vout": 0}
    cp_owner_pol = pol1 if h_cp < h_seg else pol2
    iss_pin = {"name": iss_name, "owner_policy": cp_owner_pol, "registration": iss_reg}
    iss_rpin = {**iss_pin, "role_policy": {"m": 1, "pks": [k_role["xonly"]]}}

    gen_tx = _h32(f"{label}-gen")
    gen_op = {"txid": gen_tx, "vout": 0}
    lid = sl.compute_log_id("main", GENESIS_MAIN, "notary", iss_name, iss_reg, gen_op)

    u0_tx = iss_reg["txid"]
    u1_tx = _h32(f"{label}-u1")
    u_brk_tx = _h32(f"{label}-ubrk")
    u_self_tx = _h32(f"{label}-uself")
    u_0b_tx = _h32(f"{label}-u0b")
    nval = {"link": {"notary": k_role["xonly"]}}
    brk_doc = {
        "genesis": GENESIS_MAIN,
        "h_c": h_c,
        "issuer": {"name": iss_name, "registration": iss_reg},
        "log_id": lid,
        "name_input": {"txid": u_self_tx, "vout": 0},
        "role": "log_seal",
        "type": "seallink-credential-break/1",
    }
    op0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk_doc).hex(), h_c=h_c).hex()
    fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(pol1)), name=iss_name.encode(), rand=b"\x07" * 20, value=sl.jcs_encode(nval)).hex()
    ch["names"][iss_name] = {
        "registration": iss_reg,
        "updates": [
            {"confirmed_height": 748000, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE", "output_script_hex": fu_spk, "owner_policy": pol1, "txid": u0_tx, "vout": 0},
            _name_upd(iss_name, pol1, nval, txid=u1_tx, height=748200, prev_txid=u0_tx, prev_pol=pol1),
            _name_upd(iss_name, pol2, nval, txid=u_brk_tx, height=h_seg, prev_txid=u1_tx, prev_pol=pol1, sighash=[0x02]),
            _name_upd(iss_name, pol2, nval, txid=u_self_tx, height=h_seg + 2, prev_txid=u_brk_tx, prev_pol=pol2),
            _name_upd(iss_name, pol2, nval, txid=u_0b_tx, height=max(h_c, h_seg) + 5, prev_txid=u_self_tx, prev_pol=pol2, opreturn_hex=op0b),
        ],
    }

    cp1_tx = _h32(f"{label}-cp1")
    ch["txs"][gen_tx] = {
        "confirmed_height": log_root_height - 5,
        "outputs": {"0": {"script_pubkey_hex": seal_spk, "spent_by_txid": cp1_tx, "value_sat": 10000}},
    }
    cp1_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": gen_op,
        "issuer": iss_rpin,
        "log_id": lid,
        "network": "main",
        "next_log_policy": seal_pol,
        "next_log_vout": 1,
        "prev_log_outpoint": gen_op,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp1_env = sl.sign_envelope(cp1_p, [k_role["sk"]])
    cp1_op = sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex()
    ch["txs"][cp1_tx] = {
        "confirmed_height": h_cp,
        "inputs": [rm.make_policy_input(gen_tx, 0, seal_pol)],
        "opreturn_hex": cp1_op,
        "outputs": {
            "0": {"script_pubkey_hex": cp1_op, "value_sat": 0},
            "1": {"script_pubkey_hex": seal_spk, "value_sat": 9000},
        },
    }
    bd22._populate_blocks(ch)
    tea = {
        "checkpoint_state_id": sl.checkpoint_state_id(cp1_p),
        "checkpoint_txid": cp1_tx,
        "checkpoints_root": cp1_p["checkpoints_root"],
        "denials_root": cp1_p["denials_root"],
        "genesis_seal_outpoint": gen_op,
        "issuer_name": iss_name,
        "issuer_registration": iss_reg,
        "log_id": lid,
        "log_root_height": h_cp,
        "next_log_policy": seal_pol,
        "next_log_vout": 1,
        "root_log_id": lid,
        "seq": 1,
        "terminal": False,
    }
    return {
        "chain": ch, "checkpoint": cp1_env, "checkpoint_txid": cp1_tx,
        "genesis_seal": {"script_policy": seal_pol, "txid": gen_tx, "vout": 0},
        "tea": tea, "log_id": lid, "iss_name": iss_name, "iss_reg": iss_reg,
        "pol1": pol1, "pol2": pol2, "k_role": k_role, "seal_pol": seal_pol,
    }


def _attach_0x0c_recovery(
    rb: dict[str, Any],
    tag: str,
    *,
    target_reg: dict[str, Any],
    h_r: int = 749600,
) -> tuple[str, str]:
    """Spend active recovery_seal with a confirmed 78-byte 0x0c recovery frame targeting target_reg."""
    ch = rb["chain"]
    nr = rb["origin_bundle"]["origin"]["payload"]["name_recovery"]
    rec_seal = nr["recovery_seal"]
    rec_pol = rec_seal["script_policy"]
    oid = sl.object_id(rb["origin_bundle"]["origin"]["payload"])
    rec_txid = _h32(f"{tag}-0c-rec-tx")
    rec_cid = _h32(f"{tag}-0c-rec-cid")
    # 78-byte 0x0c recovery frame: action=0x0c, commitment=rec_cid, reg_txid=target_reg["txid"], reg_vout=target_reg["vout"]
    op0c = sl.encode_opreturn(0x0C, rec_cid, reg_txid_hex=target_reg["txid"], reg_vout=int(target_reg["vout"])).hex()
    ch["txs"][rec_seal["txid"]]["outputs"]["0"]["spent_by_txid"] = rec_txid
    ch["txs"][rec_txid] = {
        "confirmed_height": h_r,
        "inputs": [rm.make_policy_input(rec_seal["txid"], 0, rec_pol)],
        "opreturn_hex": op0c,
        "outputs": {
            "0": {"script_pubkey_hex": op0c, "value_sat": 0},
            "1": {"script_pubkey_hex": _spk_hex(rec_pol), "value_sat": 9000},
        },
    }
    return rec_txid, oid


def add_draft24_conformance_cases(add_raw: Callable[..., None]) -> None:
    def add(
        cid: str,
        rules: list[str],
        runner: str,
        inputs: dict[str, Any],
        expected_verdict: str,
        expected_refusal: str | None,
        note: str,
        *,
        module: str | None = None,
        allow_malformed_chain: bool = False,
    ) -> None:
        ch_i = inputs.get("chain")
        if isinstance(ch_i, dict):
            rm.normalize_chain_fixture(ch_i, strip_bare_opreturn=not allow_malformed_chain)
        for st_i in inputs.get("steps") or []:
            if isinstance(st_i, dict) and isinstance(st_i.get("chain"), dict):
                rm.normalize_chain_fixture(st_i["chain"], strip_bare_opreturn=not allow_malformed_chain)
        add_raw(
            cid,
            rules,
            runner,
            inputs,
            expected_verdict,
            expected_refusal,
            note,
            module=module,
            allow_malformed_chain=allow_malformed_chain,
        )

    # =========================================================================
    # SECTION 1: D24-FIX-01 (FORK #1a / BLK-1 / CAA-1 Trap #1) — Host Bindings
    # =========================================================================
    at_1 = _mk_agent_tool_fx("d24-f01-dir", include_resource_path=True)
    add(
        "d24-fix01-agent-tool-omit-raw-input-refuse",
        ["SL-GRNT-006"], "invocation",
        {"bundle": at_1["bundle"], "chain": copy.deepcopy(at_1["chain"]), "executed_resource_path": "/workspace/tests", "executor_cfg": at_1["executor_cfg"], "invocation": at_1["invocation"], "journal": {"journal_id": sl.sha256(b"d24-f01-j1").hex()}},
        "REFUSE", "INVOKE_CONSTRAINT_FAILED",
        "D24-FIX-01 (FORK #1a): Direct agent/tool invocation omitting mandatory raw_input_hex MUST refuse INVOKE_CONSTRAINT_FAILED.",
    )
    add(
        "d24-fix01-agent-tool-omit-resource-path-refuse",
        ["SL-GRNT-006"], "invocation",
        {"bundle": at_1["bundle"], "chain": copy.deepcopy(at_1["chain"]), "executor_cfg": at_1["executor_cfg"], "invocation": at_1["invocation"], "journal": {"journal_id": sl.sha256(b"d24-f01-j2").hex()}, "raw_input_hex": at_1["raw_input_hex"]},
        "REFUSE", "INVOKE_CONSTRAINT_FAILED",
        "D24-FIX-01 (FORK #1a): Direct agent/tool invocation carrying arguments.resource_path while omitting executed_resource_path MUST refuse INVOKE_CONSTRAINT_FAILED.",
    )
    at_2 = _mk_agent_tool_fx("d24-f01-norp", include_resource_path=False)
    add(
        "d24-fix01-agent-tool-no-resource-path-admit",
        ["SL-GRNT-006"], "invocation",
        {"bundle": at_2["bundle"], "chain": at_2["chain"], "executor_cfg": at_2["executor_cfg"], "invocation": at_2["invocation"], "journal": {"journal_id": sl.sha256(b"d24-f01-j3").hex()}, "raw_input_hex": at_2["raw_input_hex"]},
        "ADMIT", None,
        "D24-FIX-01 (FORK #1a): Direct agent/tool invocation omitting optional arguments.resource_path and executed_resource_path with matching raw_input_hex MUST admit.",
    )
    bt_1 = _mk_bearer_agent_tool_step("d24-f01-br", include_resource_path=True)
    add(
        "d24-fix01-bearer-agent-tool-omit-raw-input-refuse",
        ["SL-GRNT-006", "SL-GRNT-012"], "session_lifecycle",
        {
            "executor_cfg": bt_1["executor_cfg"],
            "journal": {"journal_id": sl.sha256(b"d24-f01-brj1").hex()},
            "steps": [
                {"bundle": bt_1["bundle"], "chain": copy.deepcopy(bt_1["chain"]), "expect_bearer_token": True, "kind": "session_open", "label": "open", "session_open": bt_1["session_open"], "want_verdict": "ADMIT"},
                {
                    "action": "agent/tool", "arguments": bt_1["args"], "chain": copy.deepcopy(bt_1["chain"]),
                    "executed_resource_path": "/workspace/tests", "grant_env": bt_1["grant_env"],
                    "kind": "bearer_session", "label": "omit-raw-input", "slot_binding": bt_1["slot_binding"],
                    "target": "station:id/station-a:slot1", "token": "__FROM_OPEN__", "want_refusal": "INVOKE_CONSTRAINT_FAILED", "want_verdict": "REFUSE",
                },
            ],
        },
        "ADMIT", None,
        "D24-FIX-01 (FORK #1a): Bearer-session agent/tool omitting mandatory raw_input_hex MUST refuse INVOKE_CONSTRAINT_FAILED.",
        module="bearer-sessions",
    )
    add(
        "d24-fix01-bearer-agent-tool-omit-resource-path-refuse",
        ["SL-GRNT-006", "SL-GRNT-012"], "session_lifecycle",
        {
            "executor_cfg": bt_1["executor_cfg"],
            "journal": {"journal_id": sl.sha256(b"d24-f01-brj2").hex()},
            "steps": [
                {"bundle": bt_1["bundle"], "chain": copy.deepcopy(bt_1["chain"]), "expect_bearer_token": True, "kind": "session_open", "label": "open", "session_open": bt_1["session_open"], "want_verdict": "ADMIT"},
                {
                    "action": "agent/tool", "arguments": bt_1["args"], "chain": copy.deepcopy(bt_1["chain"]),
                    "grant_env": bt_1["grant_env"], "kind": "bearer_session", "label": "omit-resource-path",
                    "raw_input_hex": bt_1["raw_input_hex"], "slot_binding": bt_1["slot_binding"],
                    "target": "station:id/station-a:slot1", "token": "__FROM_OPEN__", "want_refusal": "INVOKE_CONSTRAINT_FAILED", "want_verdict": "REFUSE",
                },
            ],
        },
        "ADMIT", None,
        "D24-FIX-01 (FORK #1a): Bearer-session agent/tool carrying arguments.resource_path while omitting executed_resource_path MUST refuse INVOKE_CONSTRAINT_FAILED.",
        module="bearer-sessions",
    )

    # =========================================================================
    # SECTION 2: D24-FIX-02 / D24-FIX-04..07 / M-13 / M-14 — Logs, TEA, Fraud & log_root_height
    # =========================================================================
    log4_tea = bd22._mk_4cp_log("d24-f02-tea", "notary", None)
    tea_at_cp3 = _mk_tea_from_log4(log4_tea, 2)
    add(
        "d24-fix02-tea-head-below-tea-seq-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": copy.deepcopy(log4_tea["chain"]), "checkpoint": log4_tea["cps"][1], "checkpoint_txid": log4_tea["cp_txs"][1], "trusted_epoch_anchor": tea_at_cp3},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D24-FIX-02 (FORK #1b): Standalone head_checkpoint with seq < TEA.seq MUST refuse CHAIN_FRAME_INVALID.",
    )

    tea_at_cp2 = _mk_tea_from_log4(log4_tea, 1)
    ch_f23 = copy.deepcopy(log4_tea["chain"])
    cp4_bad_p = copy.deepcopy(log4_tea["cps"][3]["payload"])
    cp4_bad_p["prev_checkpoint_id"] = _flip_hex64(cp4_bad_p["prev_checkpoint_id"])
    cp4_bad_env = sl.sign_envelope(cp4_bad_p, [log4_tea["iss_role"]["sk"]])
    cp4_bad_op = sl.encode_opreturn(0x14, sl.content_addr(cp4_bad_env)).hex()
    ch_f23["txs"][log4_tea["cp_txs"][3]]["opreturn_hex"] = cp4_bad_op
    ch_f23["txs"][log4_tea["cp_txs"][3]]["outputs"]["0"]["script_pubkey_hex"] = cp4_bad_op
    add(
        "d24-fix02-tea-plus2-broken-prev-id-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": ch_f23, "checkpoint": cp4_bad_env, "checkpoint_txid": log4_tea["cp_txs"][3], "trusted_epoch_anchor": tea_at_cp2},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D24-FIX-02 / D25-FIX-05 (C-07): head_checkpoint at TEA.seq + 2 omitting required head_inclusion_proof & head_consistency_proof MUST refuse CHAIN_FRAME_INVALID.",
    )

    # (2c) D24-FIX-02 (M-14): Isolated Credential, Release, & Gatekeeper (artifact_ticket) TEA positives + Gatekeeper TEA bad-anchor negative!
    _cr_tea_tmp = bd22._mk_4cp_log("d24-f02-cred", "cred", None)
    cr_tea_env = sl.sign_envelope(
        {
            "claims": {"tier": "gold"}, "credential_kind": "membership", "genesis": GENESIS_MAIN,
            "issued_at": 1795219400,
            "issuer": {"name": _cr_tea_tmp["iss_name"], "owner_policy": _cr_tea_tmp["iss_pol"], "registration": _cr_tea_tmp["iss_reg"], "role_policy": {"m": 1, "pks": [_cr_tea_tmp["iss_role"]["xonly"]]}},
            "lifecycle": "log_tracked", "log_id": _cr_tea_tmp["log_id"], "network": "main",
            "not_before_height": 749000, "subject": {"key": _kp("d24-ct-subj")["xonly"], "mode": "key"},
            "type": "seallink-credential/1",
        },
        [_cr_tea_tmp["iss_role"]["sk"]],
    )
    log_ct = bd22._mk_4cp_log("d24-f02-cred", "cred", cr_tea_env)
    cr_tea_id = sl.object_id(cr_tea_env["payload"])
    tea_ct = _mk_tea_from_log4(log_ct, 1)
    lctx_ct = {
        "batch_proof": log_ct["batch_proof"],
        "checkpoint": log_ct["cps"][0], "checkpoint_txid": log_ct["cp_txs"][0],
        "checkpoints_proof": log_ct["inc_1_in_4"],
        "head_checkpoint": log_ct["cps"][3], "head_checkpoint_txid": log_ct["cp_txs"][3],
        "head_consistency_proof": log_ct["cons_2_to_4"],
        "head_inclusion_proof": log_ct["inc_2_in_4"],
        "smt_proof": sl.smt_prove({}, f"cred:{cr_tea_id}|*"),
    }
    add(
        "d24-fix02-credential-tea-historical-cp1-admit",
        ["SL-CONT-011"], "credential",
        {"chain": copy.deepcopy(log_ct["chain"]), "credential": cr_tea_env, "log_ctx": lctx_ct, "trusted_epoch_anchor": tea_ct},
        "ADMIT", None,
        "D24-FIX-02 (M-14 / CAA-1 Trap #2): Isolated credential verification with historical LogCtx.checkpoint (seq=1 <= TEA.seq=2) MUST admit.",
    )

    art_rt = {"digest": _h32("d24-rt-art"), "scheme": "sha256"}
    tid_rt = sl.artifact_target_id(art_rt)
    _rel_tea_tmp = bd22._mk_4cp_log("d24-f02-rel", "release", None)
    rel_tea_env = sl.sign_envelope(
        {
            "artifact_identity": art_rt, "genesis": GENESIS_MAIN,
            "issuer": {"name": _rel_tea_tmp["iss_name"], "owner_policy": _rel_tea_tmp["iss_pol"], "registration": _rel_tea_tmp["iss_reg"], "role_policy": {"m": 1, "pks": [_rel_tea_tmp["iss_role"]["xonly"]]}},
            "lifecycle": "log_tracked", "log_id": _rel_tea_tmp["log_id"], "network": "main",
            "product_id": "org.example/app", "release_seq": 1, "released_at": 1795219400,
            "target_sha256": tid_rt, "type": "seallink-release/1", "version_str": "1.0.0",
        },
        [_rel_tea_tmp["iss_role"]["sk"]],
    )
    log_rt = bd22._mk_4cp_log("d24-f02-rel", "release", rel_tea_env)
    rel_tea_id = sl.object_id(rel_tea_env["payload"])
    tea_rt = _mk_tea_from_log4(log_rt, 1)
    lctx_rt = {
        "batch_proof": log_rt["batch_proof"],
        "checkpoint": log_rt["cps"][0], "checkpoint_txid": log_rt["cp_txs"][0],
        "checkpoints_proof": log_rt["inc_1_in_4"],
        "head_checkpoint": log_rt["cps"][3], "head_checkpoint_txid": log_rt["cp_txs"][3],
        "head_consistency_proof": log_rt["cons_2_to_4"],
        "head_inclusion_proof": log_rt["inc_2_in_4"],
        "smt_proof": sl.smt_prove({}, f"rel:{rel_tea_id}|*"),
    }
    add(
        "d24-fix02-release-tea-historical-cp1-admit",
        ["SL-CONT-011"], "release",
        {"chain": copy.deepcopy(log_rt["chain"]), "log_ctx": lctx_rt, "release": rel_tea_env, "trusted_epoch_anchor": tea_rt},
        "ADMIT", None,
        "D24-FIX-02 (M-14 / CAA-1 Trap #2): Isolated release verification with historical LogCtx.checkpoint (seq=1 <= TEA.seq=2) MUST admit.",
        module="artifact-notarization",
    )

    _na_gk_tmp = bd22._mk_4cp_log("d24-f02-gkna", "notary", None)
    na_gk_env = sl.sign_envelope(
        {
            "act_kind": "artifact-notarization", "attested_at": 1795219400,
            "details": {"artifact_identity": art_rt, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
            "genesis": GENESIS_MAIN, "lifecycle": "log_tracked", "log_id": _na_gk_tmp["log_id"], "network": "main",
            "notary": {"name": _na_gk_tmp["iss_name"], "owner_policy": _na_gk_tmp["iss_pol"], "registration": _na_gk_tmp["iss_reg"], "role_policy": {"m": 1, "pks": [_na_gk_tmp["iss_role"]["xonly"]]}},
            "target_sha256": tid_rt, "tip_hash": _h32("d24-gk-tip"), "tip_height": 749900, "type": "seallink-notary/1",
        },
        [_na_gk_tmp["iss_role"]["sk"]],
    )
    log_gk_na = bd22._mk_4cp_log("d24-f02-gkna", "notary", na_gk_env, base_chain=log_rt["chain"])
    na_gk_id = sl.object_id(na_gk_env["payload"])
    lctx_gk_na = {
        "batch_proof": log_gk_na["batch_proof"],
        "checkpoint": log_gk_na["cps"][0], "checkpoint_txid": log_gk_na["cp_txs"][0],
        "checkpoints_proof": log_gk_na["inc_1_in_4"],
        "head_checkpoint": log_gk_na["cps"][3], "head_checkpoint_txid": log_gk_na["cp_txs"][3],
        "head_consistency_proof": log_gk_na["cons_2_to_4"],
        "head_inclusion_proof": log_gk_na["inc_2_in_4"],
        "smt_proof": sl.smt_prove({}, f"act:{na_gk_id}|*"),
    }
    gk_pol_ok = {
        "allow_reinstatement": False, "mode": "hardened", "quorum_m": 1,
        "release_floor": {"org.example/app": 1}, "require_release": True,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [{"log_id": log_gk_na["log_id"], "notary_pin": {"name": log_gk_na["iss_name"], "registration": log_gk_na["iss_reg"]}}],
        "trusted_release_issuers": [{
            "allowed_product_prefixes": ["org.example/"],
            "issuer_pin": {"name": log_rt["iss_name"], "registration": log_rt["iss_reg"]},
            "log_id": log_rt["log_id"],
            "trusted_epoch_anchor": tea_rt,
        }],
    }
    gk_tkt_ok = {
        "absent_notary_proofs": [], "artifact_identity": art_rt, "genesis": GENESIS_MAIN, "network": "main",
        "notarizations": [{
            "act_smt_proof": sl.smt_prove({}, f"act:{na_gk_id}|*"),
            "batch_proof": log_gk_na["batch_proof"],
            "checkpoint": log_gk_na["cps"][0], "checkpoint_txid": log_gk_na["cp_txs"][0],
            "checkpoints_proof": log_gk_na["inc_1_in_4"],
            "head_checkpoint": log_gk_na["cps"][3], "head_checkpoint_txid": log_gk_na["cp_txs"][3],
            "notary_act": na_gk_env, "target_smt_proof": sl.smt_prove({}, f"target:{tid_rt}|*"),
        }],
        "release": rel_tea_env,
        "release_batch_proof": log_rt["batch_proof"],
        "release_checkpoint": log_rt["cps"][0], "release_checkpoint_txid": log_rt["cp_txs"][0],
        "release_checkpoints_proof": log_rt["inc_1_in_4"],
        "release_head_checkpoint": log_rt["cps"][3], "release_head_checkpoint_txid": log_rt["cp_txs"][3],
        "release_head_consistency_proof": log_rt["cons_2_to_4"],
        "release_head_inclusion_proof": log_rt["inc_2_in_4"],
        "release_smt_proof": sl.smt_prove({}, f"rel:{rel_tea_id}|*"),
        "target_sha256": tid_rt, "type": "seallink-ticket/1",
    }
    add(
        "d24-fix02-gatekeeper-tea-admit",
        ["SL-ARTF-004", "SL-CONT-011"], "artifact_ticket",
        {"chain": copy.deepcopy(log_gk_na["chain"]), "policy": gk_pol_ok, "ticket": gk_tkt_ok},
        "ADMIT", None,
        "D24-FIX-02 (M-14): Isolated Gatekeeper verification with valid release TrustedEpochAnchor (historical cp1 under TEA cp2) MUST admit.",
        module="artifact-notarization",
    )
    gk_pol_bad_tea = copy.deepcopy(gk_pol_ok)
    gk_pol_bad_tea["trusted_release_issuers"][0]["trusted_epoch_anchor"]["checkpoints_root"] = _flip_hex64(tea_rt["checkpoints_root"])
    add(
        "d24-fix02-gatekeeper-tea-bad-anchor-refuse",
        ["SL-ARTF-004", "SL-CONT-011"], "artifact_ticket",
        {"chain": copy.deepcopy(log_gk_na["chain"]), "policy": gk_pol_bad_tea, "ticket": gk_tkt_ok},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D24-FIX-02 (M-14): Isolated Gatekeeper verification with mismatched TEA checkpoints_root MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # (2d) D24-FIX-04 (FORK #2 / BLK-3 / F-01 / M-14): Mode 4 permanent-EOL P2A spend refusal, seq1 illegal vout1, handover replay & mismatch, fraud TEA strict stop!
    eco_eol = bd11._build_log_ecosystem("d24-m4-eol", role="notary", with_4_checkpoints=False)
    ch_eol = copy.deepcopy(eco_eol["chain_at_cp1"])
    cp1_eol_p = copy.deepcopy(eco_eol["cp1_env"]["payload"])
    cp1_eol_p["terminal"] = True
    cp1_eol_p.pop("next_log_policy", None)
    cp1_eol_p.pop("next_log_vout", None)
    cp1_eol_env = sl.sign_envelope(cp1_eol_p, [eco_eol["iss_role"]["sk"]])
    cp1_eol_op = sl.encode_opreturn(0x14, sl.content_addr(cp1_eol_env)).hex()
    zomb_tx = _h32("d24-m4-eol-zombie")
    zomb_raw = b'{"fake":"zombie-p2a-spend"}'
    zomb_op = sl.encode_opreturn(0x14, sl.sha256(zomb_raw).hex()).hex()
    ch_eol["txs"][eco_eol["cp1_tx"]]["opreturn_hex"] = cp1_eol_op
    ch_eol["txs"][eco_eol["cp1_tx"]]["outputs"] = {
        "0": {"script_pubkey_hex": cp1_eol_op, "value_sat": 0},
        "1": {"script_pubkey_hex": P2A_SPK_HEX, "spent_by_txid": zomb_tx, "value_sat": 240},
    }
    ch_eol["txs"][zomb_tx] = {
        "confirmed_height": 749920,
        "inputs": [{"prev_txid": eco_eol["cp1_tx"], "prev_vout": 1, "prevout_script_pubkey_hex": P2A_SPK_HEX, "script_sig_hex": "", "witness": []}],
        "opreturn_hex": zomb_op,
        "outputs": {"0": {"script_pubkey_hex": zomb_op, "value_sat": 0}},
    }
    bd22._populate_blocks(ch_eol)
    add(
        "d24-fix04-mode4-perm-eol-p2a-spend-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_eol, "expect_zero_closures": True, "expect_zero_writes": True,
            "fraud": {
                "cp_next_raw_hex": zomb_raw.hex(), "cp_next_txid": zomb_tx, "cp_prev": cp1_eol_env, "cp_prev_txid": eco_eol["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_eol["gen_op"], "log_id": eco_eol["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": sl.sha256(b"d24-m4-eol-j").hex()},
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D24-FIX-04 (F-01 / BLK-3): Anyone-can-spend P2A spend of permanent-EOL terminal vout 1 MUST NOT forge Mode 4 LOG_COMPROMISED (refuses CHAIN_FRAME_INVALID with 0 closures).",
    )

    ch_s1v1 = copy.deepcopy(eco_eol["chain_at_cp1"])
    ch_s1v1["txs"][eco_eol["cp1_tx"]]["outputs"]["1"]["script_pubkey_hex"] = _spk_hex({"kind": "key", "pk": _kp("d24-m4-s1-wrong")["comp"]})
    add(
        "d24-fix04-mode4-seq1-illegal-vout1-admit",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_s1v1,
            "fraud": {
                "cp_next": eco_eol["cp1_env"], "cp_next_txid": eco_eol["cp1_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_eol["gen_op"], "log_id": eco_eol["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": sl.sha256(b"d24-m4-s1-j").hex()},
        },
        "ADMIT", None,
        "D24-FIX-04 (M-14): Mode 4 structured seq==1 checkpoint with vout 1 scriptPubKey != next_log_policy convicts LOG_COMPROMISED.",
    )

    # Handover L0 -> L1 -> L2 for Mode 4 replay, structured handover mismatch, fraud TEA strict stop, & D24-FIX-05!
    ho6 = bd22._mk_6epoch_log_chain("d24-f05-ho")
    ep0, ep1, ep2 = ho6["epochs"][0], ho6["epochs"][1], ho6["epochs"][2]
    ch_ho3 = copy.deepcopy(ho6["chain"])
    ep2_head_p = copy.deepcopy(ep2["cp_env"]["payload"])
    ep2_head_p["terminal"] = False
    ep2_head_p["next_log_policy"] = ho6["seal_pol"]
    ep2_head_p["next_log_vout"] = 1
    ep2_head_p.pop("handover_next_policy", None)
    ep2_head_p.pop("handover_next_vout", None)
    ep2_head_env = sl.sign_envelope(ep2_head_p, [ho6["iss_role"]["sk"]])
    ep2_head_op = sl.encode_opreturn(0x14, sl.content_addr(ep2_head_env)).hex()
    ch_ho3["txs"][ep2["cp_tx"]]["opreturn_hex"] = ep2_head_op
    ch_ho3["txs"][ep2["cp_tx"]]["outputs"]["0"]["script_pubkey_hex"] = ep2_head_op
    ch_ho3["txs"][ep2["cp_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
    for ep_drop in ho6["epochs"][3:]:
        ch_ho3["txs"].pop(ep_drop["cp_tx"], None)

    add(
        "d24-fix04-mode4-ho-keyholder-replay-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": copy.deepcopy(ch_ho3), "expect_zero_closures": True,
            "fraud": {
                "cp_next": ep1["cp_env"], "cp_next_txid": ep1["cp_tx"],
                "cp_prev": ep0["cp_env"], "cp_prev_txid": ep0["cp_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ep0["gen_op"], "log_id": ep0["log_id"],
                "network": "main", "role": "notary", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": sl.sha256(b"d24-m4-horep-j").hex()},
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D24-FIX-04 (F-01 / FORK #2): Replaying legitimate successor handover L1 against terminal handover L0 MUST refuse CHAIN_FRAME_INVALID.",
    )
    # Mode 4 structured handover mismatch: L1 claims valid L0 predecessor_log_id, but WRONG predecessor_terminal_denials_root -> ADMIT LOG_COMPROMISED!
    ch_ho_bad = copy.deepcopy(ch_ho3)
    bad_ep1_p = copy.deepcopy(ep1["cp_env"]["payload"])
    bad_ep1_p["predecessor_terminal_denials_root"] = _flip_hex64(sl.SMT_EMPTY_ROOT)
    bad_ep1_p["log_id"] = sl.compute_log_id("main", GENESIS_MAIN, "notary", ho6["iss_name"], ho6["iss_reg"], ep1["gen_op"], predecessor_log_id=ep0["log_id"], predecessor_terminal_denials_root=bad_ep1_p["predecessor_terminal_denials_root"])
    bad_ep1_env = sl.sign_envelope(bad_ep1_p, [ho6["iss_role"]["sk"]])
    bad_ep1_op = sl.encode_opreturn(0x14, sl.content_addr(bad_ep1_env)).hex()
    ch_ho_bad["txs"][ep1["cp_tx"]]["opreturn_hex"] = bad_ep1_op
    ch_ho_bad["txs"][ep1["cp_tx"]]["outputs"]["0"]["script_pubkey_hex"] = bad_ep1_op
    add(
        "d24-fix04-mode4-structured-ho-mismatch-admit",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": ch_ho_bad,
            "fraud": {
                "cp_next_raw_hex": sl.jcs_encode(bad_ep1_env).hex(), "cp_next_txid": ep1["cp_tx"],
                "cp_prev": ep0["cp_env"], "cp_prev_txid": ep0["cp_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ep1["gen_op"], "log_id": ep1["log_id"],
                "network": "main", "predecessor_log_id": ep0["log_id"], "role": "notary", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": sl.sha256(b"d24-m4-hobad-j").hex()},
        },
        "ADMIT", None,
        "D24-FIX-04 (FORK #2): Mode 4 handover cp_next carrying mismatched predecessor_terminal_denials_root convicts L1 LOG_COMPROMISED -> ADMIT.",
    )
    # Fraud-path TEA strict stop (M-14): trailing predecessor_chain below TEA on verify_log_fraud -> CHAIN_FRAME_INVALID!
    tea_ho_ep1_term = {
        "ancestor_log_ids": [ep0["log_id"]],
        "checkpoint_state_id": ep1["sid"], "checkpoint_txid": ep1["cp_tx"],
        "checkpoints_root": ep1["cp_env"]["payload"]["checkpoints_root"],
        "denials_root": ep1["cp_env"]["payload"]["denials_root"],
        "genesis_seal_outpoint": ep1["gen_op"],
        "handover_next_policy": ho6["seal_pol"], "handover_next_vout": 1,
        "issuer_name": ho6["iss_name"], "issuer_registration": ho6["iss_reg"],
        "log_id": ep1["log_id"], "log_root_height": ep0["h"],
        "predecessor_log_id": ep0["log_id"], "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "root_log_id": ep0["log_id"], "seq": 1, "terminal": True,
    }
    # predecessor_chain is newest-first: [L1_term, L0_term]!
    pred_chain_ho3 = [
        {"checkpoint": ep1["cp_env"], "checkpoint_txid": ep1["cp_tx"]},
        {"checkpoint": ep0["cp_env"], "checkpoint_txid": ep0["cp_tx"]},
    ]
    add(
        "d24-fix04-fraud-path-tea-strict-stop-refuse",
        ["SL-CONT-013"], "log_fraud",
        {
            "chain": copy.deepcopy(ch_ho3), "expect_zero_closures": True,
            "fraud": {
                "cp_next": ep2_head_env, "cp_next_txid": ep2["cp_tx"],
                "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": ep2["gen_op"], "log_id": ep2["log_id"],
                "network": "main", "predecessor_chain": pred_chain_ho3, "predecessor_log_id": ep1["log_id"],
                "role": "notary", "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": sl.sha256(b"d24-m4-tea-j").hex()},
            "trusted_epoch_anchor": tea_ho_ep1_term,
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D24-FIX-04 (M-14): Fraud proof presenting trailing predecessor_chain entries below terminal TEA MUST refuse CHAIN_FRAME_INVALID with 0 closures.",
    )

    # (2e) D24-FIX-05 (F-02 / H-10 / M-14): Warm O(1) persisted handover interior-ancestor 0x0b(log_seal) freeze & LOG_COMPROMISED + cold deeper-ancestor freeze!
    ch_ho3_frz = copy.deepcopy(ch_ho3)
    iss_u_last = ch_ho3_frz["names"][ho6["iss_name"]]["updates"][-1]
    brk_ho_doc = {
        "genesis": GENESIS_MAIN, "h_c": ep1["h"],
        "issuer": {"name": ho6["iss_name"], "registration": ho6["iss_reg"]},
        "log_id": ep1["log_id"], "name_input": {"txid": iss_u_last["txid"], "vout": 0},
        "role": "log_seal", "type": "seallink-credential-break/1",
    }
    op0b_ho = sl.encode_opreturn(0x0B, sl.signing_digest(brk_ho_doc).hex(), h_c=ep1["h"]).hex()
    ch_ho3_frz["names"][ho6["iss_name"]]["updates"].append(
        _name_upd(ho6["iss_name"], ho6["iss_pol"], {"link": {"notary": ho6["iss_role"]["xonly"]}}, txid=_h32("d24-f05-0b"), height=ep2["h"] + 5, prev_txid=iss_u_last["txid"], prev_pol=ho6["iss_pol"], opreturn_hex=op0b_ho)
    )
    add(
        "d24-fix05-warm-ho-interior-ancestor-0x0b-freeze-refuse",
        ["SL-CONT-011"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": sl.sha256(b"d24-f05-j1").hex()},
            "steps": [
                {
                    "chain": copy.deepcopy(ch_ho3), "checkpoint": ep2_head_env, "checkpoint_txid": ep2["cp_tx"],
                    "kind": "log_checkpoint", "label": "warm-persist-L0-L1-L2",
                    "predecessor_chain": pred_chain_ho3, "want_refusal": None, "want_verdict": "ADMIT",
                },
                {
                    "chain": copy.deepcopy(ch_ho3_frz), "checkpoint": ep2_head_env, "checkpoint_txid": ep2["cp_tx"],
                    "kind": "log_checkpoint", "label": "warm-O1-interior-L1-0x0b-freeze",
                    "want_refusal": "CRED_ISSUER_CLOSED", "want_verdict": "REFUSE",
                },
            ],
        },
        "ADMIT", None,
        "D24-FIX-05 (F-02 / H-10): Warm O(1) persisted terminal handover MUST still detect 0x0b(log_seal) freeze on interior ancestor L1 -> CRED_ISSUER_CLOSED.",
    )
    add(
        "d24-fix05-warm-ho-interior-ancestor-compromised-refuse",
        ["SL-CONT-011", "SL-CONT-012"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": sl.sha256(b"d24-f05-j2").hex()},
            "steps": [
                {
                    "chain": copy.deepcopy(ch_ho3), "checkpoint": ep2_head_env, "checkpoint_txid": ep2["cp_tx"],
                    "kind": "log_checkpoint", "label": "warm-persist-L0-L1-L2",
                    "predecessor_chain": pred_chain_ho3, "want_refusal": None, "want_verdict": "ADMIT",
                },
                {
                    "cause": "LOG_COMPROMISED", "kind": "record_closure", "label": "close-interior-L1",
                    "observed_at": ch_ho3["now"], "observed_height": ch_ho3["tip_height"],
                    "subject": {"log_id": ep1["log_id"], "role": "notary", "subject_kind": "log"},
                },
                {
                    "chain": copy.deepcopy(ch_ho3), "checkpoint": ep2_head_env, "checkpoint_txid": ep2["cp_tx"],
                    "kind": "log_checkpoint", "label": "warm-O1-interior-L1-compromised",
                    "want_refusal": "LOG_COMPROMISED", "want_verdict": "REFUSE",
                },
            ],
        },
        "ADMIT", None,
        "D24-FIX-05 (F-02 / H-10): Warm O(1) persisted terminal handover MUST propagate LOG_COMPROMISED closure recorded on interior ancestor L1 -> LOG_COMPROMISED.",
    )
    add(
        "d24-fix05-cold-deeper-ancestor-0x0b-freeze-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": ch_ho3_frz, "checkpoint": ep2_head_env, "checkpoint_txid": ep2["cp_tx"], "predecessor_chain": pred_chain_ho3},
        "REFUSE", "CRED_ISSUER_CLOSED",
        "D24-FIX-05 (M-14): Cold 3-epoch handover walk L0->L1->L2 with 0x0b(log_seal) on interior ancestor L1 MUST refuse CRED_ISSUER_CLOSED.",
    )

    # (2f) D24-FIX-07 (F-05, F-11, F-13): Pre-theft log survives post-break 0x0b(log_seal) on BOTH cold AND TEA paths, while post-break log freezes!
    pre_log = _mk_pre_theft_log_fixture("d24-f07-pre", log_root_height=749000, h_seg=749200, h_c=749250, h_cp=749000)
    add(
        "d24-fix07-pre-theft-log-survives-post-break-0x0b-cold-admit",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": copy.deepcopy(pre_log["chain"]), "checkpoint": pre_log["checkpoint"], "checkpoint_txid": pre_log["checkpoint_txid"], "genesis_seal": pre_log["genesis_seal"]},
        "ADMIT", None,
        "D24-FIX-07 (F-05): Pre-theft log (log_root_height=749000 < h_seg=749200 <= h_c=749250) MUST survive post-custody-break 0x0b(log_seal) on cold walk -> ADMIT.",
    )
    add(
        "d24-fix07-pre-theft-log-survives-post-break-0x0b-tea-admit",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": copy.deepcopy(pre_log["chain"]), "checkpoint": pre_log["checkpoint"], "checkpoint_txid": pre_log["checkpoint_txid"], "trusted_epoch_anchor": pre_log["tea"]},
        "ADMIT", None,
        "D24-FIX-07 (F-05): Pre-theft log (log_root_height=749000 < h_seg=749200) MUST survive post-custody-break 0x0b(log_seal) via TEA.log_root_height -> ADMIT.",
    )
    post_log = _mk_pre_theft_log_fixture("d24-f07-post", log_root_height=749210, h_seg=749200, h_c=749210, h_cp=749210)
    add(
        "d24-fix07-post-break-log-0x0b-freezes-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": post_log["chain"], "checkpoint": post_log["checkpoint"], "checkpoint_txid": post_log["checkpoint_txid"], "genesis_seal": post_log["genesis_seal"], "require_custody_chain": False},
        "REFUSE", "CRED_ISSUER_CLOSED",
        "D24-FIX-07 / D26-FIX-05 (D26-FORK-8(2)): Opt-in require_custody_chain=false post-custody-break log (log_root_height=749210 >= h_seg=749200) MUST be frozen by post-break 0x0b(log_seal) -> CRED_ISSUER_CLOSED.",
    )

    ch_f11 = copy.deepcopy(pre_log["chain"])
    k_f11_own3 = _kp("d24-f11-own3")
    pol_f11_3 = {"kind": "key", "pk": k_f11_own3["comp"]}
    u_f11 = ch_f11["names"][pre_log["iss_name"]]["updates"]
    u_brk2_tx, u_self2_tx, u_0b_f11_tx = _h32("d24-f11-ubrk2"), _h32("d24-f11-uself2"), _h32("d24-f11-u0b")
    nval_f11 = {"link": {"notary": pre_log["k_role"]["xonly"]}}
    brk_f11_doc = {
        "genesis": GENESIS_MAIN, "h_c": 749250,
        "issuer": {"name": pre_log["iss_name"], "registration": pre_log["iss_reg"]},
        "log_id": pre_log["log_id"], "name_input": {"txid": u_self2_tx, "vout": 0},
        "role": "log_seal", "type": "seallink-credential-break/1",
    }
    op0b_f11 = sl.encode_opreturn(0x0B, sl.signing_digest(brk_f11_doc).hex(), h_c=749250).hex()
    u_f11[-1] = _name_upd(pre_log["iss_name"], pol_f11_3, nval_f11, txid=u_brk2_tx, height=749220, prev_txid=u_f11[-2]["txid"], prev_pol=pre_log["pol2"], sighash=[0x02])
    u_f11.append(_name_upd(pre_log["iss_name"], pol_f11_3, nval_f11, txid=u_self2_tx, height=749222, prev_txid=u_brk2_tx, prev_pol=pol_f11_3))
    u_f11.append(_name_upd(pre_log["iss_name"], pol_f11_3, nval_f11, txid=u_0b_f11_tx, height=749255, prev_txid=u_self2_tx, prev_pol=pol_f11_3, opreturn_hex=op0b_f11))
    add(
        "d24-fix07-f11-two-custody-breaks-earliest-hseg-admit",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": ch_f11, "checkpoint": pre_log["checkpoint"], "checkpoint_txid": pre_log["checkpoint_txid"], "genesis_seal": pre_log["genesis_seal"]},
        "ADMIT", None,
        "D24-FIX-07 (F-11): Across two custody breaks (749200 and 749220), per-segment latest h_seg (749220) shields pre-theft log (749000) -> ADMIT.",
    )

    pre_f13 = _mk_pre_theft_log_fixture("d24-f13-hc", log_root_height=749000, h_seg=749200, h_c=747999, h_cp=749000)
    add(
        "d24-fix07-f13-0x0b-hc-lt-regh-post-break-inert-admit",
        ["SL-CONT-011"], "log_checkpoint",
        {"chain": pre_f13["chain"], "checkpoint": pre_f13["checkpoint"], "checkpoint_txid": pre_f13["checkpoint_txid"], "genesis_seal": pre_f13["genesis_seal"]},
        "ADMIT", None,
        "D24-FIX-07 (F-13): Post-break 0x0b(log_seal) with h_c < registration height stays strictly inert -> ADMIT.",
    )

    # (2g) M-13 Catch-up binding: wrong consistency_proof.first, wrong inclusion leaf_index/tree_size, & reorg_prev_checkpoint!
    log4_m13 = bd22._mk_4cp_log("d24-m13-cu", "notary", None)
    j_m13_seed = {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": log4_m13["lh_cp2"]}], "journal_id": sl.sha256(b"d24-m13-j").hex()}
    bad_cons_first = copy.deepcopy(log4_m13["cons_2_to_4"])
    bad_cons_first["first"] = 2
    add(
        "d24-fix11-m13-catchup-consistency-wrong-first-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {
            "chain": copy.deepcopy(log4_m13["chain"]), "checkpoint": log4_m13["cps"][3], "checkpoint_txid": log4_m13["cp_txs"][3],
            "head_consistency_proof": bad_cons_first, "head_inclusion_proof": log4_m13["inc_2_in_4"], "journal": copy.deepcopy(j_m13_seed),
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D24-FIX-11 (M-13): Catch-up head_consistency_proof with mismatched first size (2 != 1) MUST refuse CHAIN_FRAME_INVALID.",
    )
    bad_inc_leaf = copy.deepcopy(log4_m13["inc_2_in_4"])
    bad_inc_leaf["leaf_index"] = 0
    add(
        "d24-fix11-m13-catchup-inclusion-wrong-leaf-index-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {
            "chain": copy.deepcopy(log4_m13["chain"]), "checkpoint": log4_m13["cps"][3], "checkpoint_txid": log4_m13["cp_txs"][3],
            "head_consistency_proof": log4_m13["cons_2_to_4"], "head_inclusion_proof": bad_inc_leaf, "journal": copy.deepcopy(j_m13_seed),
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D24-FIX-11 (M-13): Catch-up head_inclusion_proof with mismatched leaf_index MUST refuse CHAIN_FRAME_INVALID.",
    )
    bad_inc_ts = copy.deepcopy(log4_m13["inc_2_in_4"])
    bad_inc_ts["tree_size"] = 4
    add(
        "d24-fix11-m13-catchup-inclusion-wrong-tree-size-refuse",
        ["SL-CONT-011"], "log_checkpoint",
        {
            "chain": copy.deepcopy(log4_m13["chain"]), "checkpoint": log4_m13["cps"][3], "checkpoint_txid": log4_m13["cp_txs"][3],
            "head_consistency_proof": log4_m13["cons_2_to_4"], "head_inclusion_proof": bad_inc_ts, "journal": copy.deepcopy(j_m13_seed),
        },
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D24-FIX-11 (M-13): Catch-up head_inclusion_proof with mismatched tree_size MUST refuse CHAIN_FRAME_INVALID.",
    )
    lh_reorg_orph = {**copy.deepcopy(log4_m13["lh_cp2"]), "block_hash": _h32("d24-m13-orphaned-blk")}
    add(
        "d24-fix11-m13-reorg-prev-checkpoint-admit",
        ["SL-CONT-011"], "log_checkpoint",
        {
            "chain": copy.deepcopy(log4_m13["chain"]), "checkpoint": log4_m13["cps"][3], "checkpoint_txid": log4_m13["cp_txs"][3],
            "head_consistency_proof": log4_m13["cons_2_to_4"], "head_inclusion_proof": log4_m13["inc_2_in_4"],
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [{"kind": "log-head", "body": lh_reorg_orph}], "journal_id": sl.sha256(b"d24-m13-jr").hex()},
            "reorg_prev_checkpoint": log4_m13["cps"][1], "reorg_prev_checkpoint_txid": log4_m13["cp_txs"][1],
            "reorg_prev_checkpoints_proof": log4_m13["inc_2_in_4"],
            "reorg_prev_consistency_proof": log4_m13["cons_2_to_4"],
        },
        "ADMIT", None,
        "D24-FIX-11 (M-13): Reorged persisted log-head re-authenticated via reorg_prev_checkpoint + reorg_prev_checkpoint_txid + proofs MUST admit cleanly.",
    )

    # =========================================================================
    # SECTION 3: D24-FIX-08, D24-FIX-09, D24-FIX-10, D24-FIX-14 — Origin, Recovery, Tier-2, Consensus
    # =========================================================================
    # (3a) D24-FIX-08 (F-18): 16 aborted/cancelled 0x13+0x10 cycles exhaust cap=16 -> 17th consented 0x13 with Step 3 is strictly INERT (B_1 stays active)!
    rb_f18 = bd11._build_autonomous_origin_rebind_fixture("d24-f18-cap16", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    ch_f18 = rb_f18["chain"]
    b1_u18 = ch_f18["names"]["id/alice-v1"]["updates"]
    b1_u18.pop()
    ch_f18["txs"].pop(rb_f18["_t_rebind_txid"], None)
    ch_f18["txs"].pop(rb_f18["_t_offer_txid"], None)
    b2_u18 = ch_f18["names"]["id/alice-v2"]["updates"]
    b2_u18.pop()
    ch_f18["txs"][rb_f18["_b2"]["registration"]["txid"]]["outputs"]["0"].pop("spent_by_txid", None)
    b2_pol18, b1_pol18 = rb_f18["_b2_pol"], rb_f18["_b1_pol"]
    b2_reg18 = rb_f18["_b2"]["registration"]
    oid_18 = sl.object_id(rb_f18["origin_bundle"]["origin"]["payload"])
    prev_b1_u, prev_b2_u = b1_u18[-1], b2_u18[-1]
    for cyc in range(17):
        h_off_c = 749410 + cyc * 10
        h_13_c, h_10_c = h_off_c + 2, h_off_c + 4
        toff_tx, t13_tx, t10_tx = _h32(f"d24-f18-off-{cyc}"), _h32(f"d24-f18-13-{cyc}"), _h32(f"d24-f18-10-{cyc}")
        u_off_c = _name_upd("id/alice-v2", b2_pol18, {}, txid=toff_tx, height=h_off_c, prev_txid=prev_b2_u["txid"], prev_pol=b2_pol18)
        b2_u18.append(u_off_c)
        ch_f18["txs"][toff_tx] = {
            "confirmed_height": h_off_c, "version": 0x7100,
            "inputs": [{**rm.make_policy_input(prev_b2_u["txid"], 0, b2_pol18), "prevout_script_pubkey_hex": prev_b2_u["output_script_hex"]}],
            "outputs": {
                "0": {"script_pubkey_hex": u_off_c["output_script_hex"], "value_sat": 1000000},
                "1": {"script_pubkey_hex": _spk_hex(b2_pol18), "spent_by_txid": t13_tx, "value_sat": 10000},
            },
        }
        prev_b2_u = u_off_c
        b2_c_id = _h32(f"d24-f18-b2id-{cyc}")
        op13_c = sl.encode_opreturn(0x13, b2_c_id, b2_reg_txid_hex=b2_reg18["txid"], b2_reg_vout=0, delay_blocks=144).hex()
        u_13_c = _name_upd("id/alice-v1", b1_pol18, {}, txid=t13_tx, height=h_13_c, prev_txid=prev_b1_u["txid"], prev_pol=b1_pol18, prev_vout=prev_b1_u["vout"], vout=1, opreturn_hex=op13_c)
        b1_u18.append(u_13_c)
        ch_f18["txs"][t13_tx] = {
            "confirmed_height": h_13_c, "version": 0x7100, "opreturn_hex": op13_c,
            "inputs": [
                {**rm.make_policy_input(prev_b1_u["txid"], prev_b1_u["vout"], b1_pol18), "prevout_script_pubkey_hex": prev_b1_u["output_script_hex"]},
                rm.make_policy_input(toff_tx, 1, b2_pol18),
            ],
            "outputs": {"0": {"script_pubkey_hex": op13_c, "value_sat": 0}, "1": {"script_pubkey_hex": u_13_c["output_script_hex"], "value_sat": 1000000}},
        }
        prev_b1_u = u_13_c
        if cyc < 16:
            op10_c = sl.encode_opreturn(0x10, b2_c_id).hex()
            u_10_c = _name_upd("id/alice-v1", b1_pol18, {}, txid=t10_tx, height=h_10_c, prev_txid=t13_tx, prev_pol=b1_pol18, prev_vout=1, opreturn_hex=op10_c)
            b1_u18.append(u_10_c)
            prev_b1_u = u_10_c
        else:
            # 17th attempt publishes Step-3 link.origin on B_2 at h_13_c + 144 (749716) with tip_h=749900; MUST stay inert (cap=16)!
            u_act_17 = _name_upd("id/alice-v2", b2_pol18, {"link": {"origin": oid_18}}, txid=_h32("d24-f18-act17"), height=h_13_c + 144, prev_txid=prev_b2_u["txid"], prev_pol=b2_pol18)
            b2_u18.append(u_act_17)
    rb_f18["origin_bundle"]["voluntary_rebind_bindings"] = []
    add(
        "d24-fix08-f18-17th-rebind-past-cap16-inert-admit",
        ["SL-ORIG-017"], "origin_status",
        {"chain": ch_f18, "expect_active_name": "id/alice-v1", "origin_bundle": rb_f18["origin_bundle"], "trusted_origin_issuer_pins": rb_f18["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D24-FIX-08 (F-18): After 16 cancelled 0x13+0x10 attempts on B_1, a 17th consented 0x13 (even with Step-3 link.origin) MUST remain strictly inert, preserving B_1.",
    )

    # (3b) D24-FIX-08 (F-14): Compact max_history_steps cap fails closed NAME_HISTORY_UNAVAILABLE rather than dropping pre-theft 0x0b!
    fx_f14 = rm._base_invocation_fixture()
    ch_f14 = copy.deepcopy(fx_f14["chain"])
    k_14_o1, k_14_o2, k_14_r = _kp("d24-f14-o1"), _kp("d24-f14-o2"), _kp("d24-f14-r")
    p14_1, p14_2 = {"kind": "key", "pk": k_14_o1["comp"]}, {"kind": "key", "pk": k_14_o2["comp"]}
    nm_14, reg_14 = "id/d24-f14-spam", {"txid": _h32("d24-f14-reg"), "vout": 0}
    nv_14 = {"link": {"grant": k_14_r["xonly"]}}
    u0_14, u_0b_14, u_brk_14 = reg_14["txid"], _h32("d24-f14-0b"), _h32("d24-f14-brk")
    op0b_14 = bd13._mk_0b_opret(nm_14, reg_14, "grant", {"m": 1, "pks": [k_14_r["xonly"]]}, u0_14, 748100)
    fu_14 = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(p14_1)), name=nm_14.encode(), rand=b"\x07" * 20, value=sl.jcs_encode(nv_14)).hex()
    upds_14 = [
        {"confirmed_height": 748000, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE", "output_script_hex": fu_14, "owner_policy": p14_1, "txid": u0_14, "vout": 0},
        _name_upd(nm_14, p14_1, nv_14, txid=u_0b_14, height=748100, prev_txid=u0_14, prev_pol=p14_1, opreturn_hex=op0b_14),
        _name_upd(nm_14, p14_2, nv_14, txid=u_brk_14, height=748200, prev_txid=u_0b_14, prev_pol=p14_1, sighash=[0x02]),
    ]
    prev_14 = u_brk_14
    for sp_i in range(6):
        sp_tx = _h32(f"d24-f14-sp-{sp_i}")
        upds_14.append(_name_upd(nm_14, p14_2, nv_14, txid=sp_tx, height=748300 + sp_i * 10, prev_txid=prev_14, prev_pol=p14_2))
        prev_14 = sp_tx
    ch_f14["names"][nm_14] = {"registration": reg_14, "updates": upds_14}
    add(
        "d24-fix08-f14-compact-history-cap-post-theft-spam-refuse",
        ["SL-IDEN-002"], "name_resolve",
        {"chain": copy.deepcopy(ch_f14), "expected_owner_policy": p14_2, "expected_registration": reg_14, "max_history_steps": 5, "name": nm_14, "require_history": True},
        "REFUSE", "NAME_HISTORY_UNAVAILABLE",
        "D24-FIX-08 (F-14): Compact history exceeding max_history_steps fails closed NAME_HISTORY_UNAVAILABLE rather than silently dropping pre-theft 0x0b records.",
    )
    add(
        "d24-fix10-f14-at-height-before-hseg-survives-spam-admit",
        ["SL-IDEN-002"], "name_resolve",
        {"at_height": 748150, "chain": ch_f14, "expected_owner_policy": p14_1, "expected_registration": reg_14, "max_history_steps": 5, "name": nm_14, "require_history": True},
        "ADMIT", None,
        "D24-FIX-10 (F-14): Historical lookup at at_height=748150 (< h_seg=748200) stops at at_height/h_seg and survives post-theft spam exceeding max_history_steps -> ADMIT.",
    )

    # (3c) D24-FIX-08 (F-15): Non-owner-authored 0x10 (sighash=[0x02]) during pending 0x13 MUST remain inert!
    rb_f15 = bd11._build_autonomous_origin_rebind_fixture("d24-f15-0x10", h_offer=749450, h_13=749500, h_act=749644, tip_h=749700)
    b1_u15 = rb_f15["chain"]["names"]["id/alice-v1"]["updates"]
    b2_id15 = sl.object_id(rb_f15["_b2"])
    b1_u15.append(_name_upd(
        "id/alice-v1", rb_f15["_b1_pol"], {}, txid=_h32("d24-f15-bad10"), height=749550,
        prev_txid=b1_u15[-1]["txid"], prev_pol=rb_f15["_b1_pol"], prev_vout=b1_u15[-1]["vout"], sighash=[0x02],
        opreturn_hex=sl.encode_opreturn(0x10, b2_id15).hex(),
    ))
    add(
        "d24-fix08-f15-0x10-non-owner-authored-inert-admit",
        ["SL-ORIG-017"], "origin_status",
        {"chain": rb_f15["chain"], "expect_active_name": "id/alice-v2", "origin_bundle": rb_f15["origin_bundle"], "trusted_origin_issuer_pins": rb_f15["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D24-FIX-08 (F-15): Non-owner-authored 0x10 cancel (sighash=[0x02]) during pending voluntary rebind MUST stay inert (B_2 still activates).",
    )

    # (3d) D24-FIX-08 (M-8): ALL 6 exact SPEC-04 §6 / §6.1 branches (a, b, c, d on 0x0c recovery targets; e, f on 0x13)!
    # M-8 (a): 0x0c recovery target self-funded FIRSTUPDATE missing link.origin -> aborted_rec_invalid, B_1 stays active!
    rb_m8a = bd11._build_autonomous_origin_rebind_fixture("d24-m8a", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    rb_m8a["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_m8a["chain"]["txs"].pop(rb_m8a["_t_rebind_txid"], None)
    rb_m8a["chain"]["txs"].pop(rb_m8a["_t_offer_txid"], None)
    rb_m8a["chain"]["names"].pop("id/alice-v2", None)
    rb_m8a["chain"]["txs"].pop(rb_m8a["_b2"]["registration"]["txid"], None)
    rb_m8a["origin_bundle"]["voluntary_rebind_bindings"] = []
    rec_a_pol = {"kind": "key", "pk": _kp("d24-m8a-rp")["comp"]}
    rec_a_reg = {"txid": _h32("d24-m8a-treg"), "vout": 0}
    rec_a_fu = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(rec_a_pol)), name=b"id/alice-rec-a", rand=b"\x07" * 20, value=b"{}").hex()
    rb_m8a["chain"]["names"]["id/alice-rec-a"] = {
        "registration": rec_a_reg,
        "updates": [{"confirmed_height": 749550, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE", "output_script_hex": rec_a_fu, "owner_policy": rec_a_pol, "txid": rec_a_reg["txid"], "vout": 0}],
    }
    _attach_0x0c_recovery(rb_m8a, "d24-m8a", target_reg=rec_a_reg, h_r=749600)
    add(
        "d24-fix08-m8-a-0x0c-selffunded-target-missing-link-origin-admit",
        ["SL-ORIG-014"], "origin_status",
        {"chain": rb_m8a["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_m8a["origin_bundle"], "trusted_origin_issuer_pins": rb_m8a["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D24-FIX-08 (M-8a / SPEC-04:209-210): 0x0c recovery targeting a self-funded FIRSTUPDATE missing link.origin aborts (aborted_rec_invalid), preserving B_1.",
    )
    # M-8 (b): 0x0c recovery target FIRSTUPDATE built with non-minimal push (0x4c) -> aborted_rec_invalid, B_1 stays active!
    rb_m8b = bd11._build_autonomous_origin_rebind_fixture("d24-m8b", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    rb_m8b["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_m8b["chain"]["txs"].pop(rb_m8b["_t_rebind_txid"], None)
    rb_m8b["chain"]["txs"].pop(rb_m8b["_t_offer_txid"], None)
    rb_m8b["chain"]["names"].pop("id/alice-v2", None)
    rb_m8b["chain"]["txs"].pop(rb_m8b["_b2"]["registration"]["txid"], None)
    rb_m8b["origin_bundle"]["voluntary_rebind_bindings"] = []
    rec_b_pol = {"kind": "key", "pk": _kp("d24-m8b-rp")["comp"]}
    rec_b_reg = {"txid": _h32("d24-m8b-treg"), "vout": 0}
    nm_b_bytes = b"id/alice-rec-b"
    rec_b_fu_nonmin = (b"\x52" + bytes([len(nm_b_bytes)]) + nm_b_bytes + b"\x14" + (b"\x07" * 20) + b"\x4c\x02{}" + b"\x6d\x75" + bytes.fromhex(_spk_hex(rec_b_pol))).hex()
    rb_m8b["chain"]["names"]["id/alice-rec-b"] = {
        "registration": rec_b_reg,
        "updates": [{"confirmed_height": 749550, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE", "output_script_hex": rec_b_fu_nonmin, "owner_policy": rec_b_pol, "txid": rec_b_reg["txid"], "vout": 0}],
    }
    _attach_0x0c_recovery(rb_m8b, "d24-m8b", target_reg=rec_b_reg, h_r=749600)
    add(
        "d24-fix08-m8-b-0x0c-target-nonminimal-push-admit",
        ["SL-ORIG-014"], "origin_status",
        {"chain": rb_m8b["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_m8b["origin_bundle"], "trusted_origin_issuer_pins": rb_m8b["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D24-FIX-08 (M-8b / SPEC-04:210): 0x0c recovery targeting a FIRSTUPDATE with non-minimal push aborts (aborted_rec_invalid), preserving B_1.",
    )
    # M-8 (c): 0x0c recovery target positively absent (absent_txids) -> aborted_rec_invalid, B_1 stays active!
    rb_m8c = bd11._build_autonomous_origin_rebind_fixture("d24-m8c", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    rb_m8c["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_m8c["chain"]["txs"].pop(rb_m8c["_t_rebind_txid"], None)
    rb_m8c["chain"]["txs"].pop(rb_m8c["_t_offer_txid"], None)
    rb_m8c["chain"]["names"].pop("id/alice-v2", None)
    rb_m8c["chain"]["txs"].pop(rb_m8c["_b2"]["registration"]["txid"], None)
    rb_m8c["origin_bundle"]["voluntary_rebind_bindings"] = []
    rec_c_reg = {"txid": _h32("d24-m8c-abs"), "vout": 0}
    rb_m8c["chain"]["absent_txids"] = [rec_c_reg["txid"]]
    _attach_0x0c_recovery(rb_m8c, "d24-m8c", target_reg=rec_c_reg, h_r=749600)
    add(
        "d24-fix08-m8-c-0x0c-target-absent-txid-admit",
        ["SL-ORIG-014"], "origin_status",
        {"chain": rb_m8c["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_m8c["origin_bundle"], "trusted_origin_issuer_pins": rb_m8c["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D24-FIX-08 (M-8c / SPEC-04:210): 0x0c recovery targeting a positively absent txid aborts (aborted_rec_invalid), preserving B_1.",
    )
    # M-8 (d): 0x0c recovery target duplicate of previously seen B_1 registration -> aborted_rec_invalid, B_1 stays active!
    rb_m8d = bd11._build_autonomous_origin_rebind_fixture("d24-m8d", h_offer=749450, h_13=749500, h_act=None, tip_h=749900)
    rb_m8d["chain"]["names"]["id/alice-v1"]["updates"].pop()
    rb_m8d["chain"]["txs"].pop(rb_m8d["_t_rebind_txid"], None)
    rb_m8d["chain"]["txs"].pop(rb_m8d["_t_offer_txid"], None)
    rb_m8d["chain"]["names"].pop("id/alice-v2", None)
    rb_m8d["chain"]["txs"].pop(rb_m8d["_b2"]["registration"]["txid"], None)
    rb_m8d["origin_bundle"]["voluntary_rebind_bindings"] = []
    b1_reg_m8d = rb_m8d["origin_bundle"]["name_binding"]["registration"]
    _attach_0x0c_recovery(rb_m8d, "d24-m8d", target_reg=b1_reg_m8d, h_r=749600)
    add(
        "d24-fix08-m8-d-0x0c-target-duplicate-seen-reg-admit",
        ["SL-ORIG-014"], "origin_status",
        {"chain": rb_m8d["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_m8d["origin_bundle"], "trusted_origin_issuer_pins": rb_m8d["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D24-FIX-08 (M-8d / SPEC-04:209): 0x0c recovery targeting B_1's registration already in seen_binding_regs aborts (aborted_rec_invalid), preserving B_1.",
    )
    # M-8 (e): 0x13 with delay_blocks=144 < name_recovery.delay_blocks=288 -> rejected/inert, preserving B_1!
    rb_m8e = bd11._build_autonomous_origin_rebind_fixture("d24-m8e", delay_blocks=144, rec_delay_blocks=288, h_offer=749450, h_13=749500, h_act=749644, tip_h=749850)
    add(
        "d24-fix08-m8-e-0x13-delay-below-nr-delay-inert-admit",
        ["SL-ORIG-017"], "origin_status",
        {"chain": rb_m8e["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_m8e["origin_bundle"], "trusted_origin_issuer_pins": rb_m8e["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D24-FIX-08 (M-8e / SPEC-04:243): 0x13 with delay_blocks (144) < name_recovery.delay_blocks (288) MUST stay inert/rejected, preserving B_1.",
    )
    # M-8 (f): 0x13 targeting b2_reg FIRSTUPDATE with non-UTF-8 name bytes -> inert!
    rb_m8f = bd11._build_autonomous_origin_rebind_fixture("d24-m8f", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    b2_rtx6 = rb_m8f["_b2"]["registration"]["txid"]
    bad_utf8_nm = b"id/\xff\xfe"
    nn_6_tx = _h32("d24-m8f-nn")
    nn_6_spk = sl.encode_name_output("NAME_NEW", bytes.fromhex(_spk_hex(rb_m8f["_b2_pol"])), hash20=sl.hash160(b"\x07" * 20 + bad_utf8_nm)).hex()
    fu_6_spk = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(_spk_hex(rb_m8f["_b2_pol"])), name=bad_utf8_nm, rand=b"\x07" * 20, value=b"{}").hex()
    rb_m8f["chain"]["names"].pop("id/alice-v2")
    rb_m8f["chain"]["txs"].pop(rb_m8f["_t_offer_txid"], None)
    rb_m8f["chain"]["txs"][nn_6_tx] = {"confirmed_height": 749388, "version": 0x7100, "outputs": {"0": {"script_pubkey_hex": nn_6_spk, "spent_by_txid": b2_rtx6, "value_sat": 1000000}}}
    rb_m8f["chain"]["txs"][b2_rtx6] = {
        "confirmed_height": 749400, "version": 0x7100,
        "inputs": [{**rm.make_policy_input(nn_6_tx, 0, rb_m8f["_b2_pol"]), "prevout_script_pubkey_hex": nn_6_spk}],
        "outputs": {"0": {"script_pubkey_hex": fu_6_spk, "value_sat": 1000000}, "1": {"script_pubkey_hex": _spk_hex(rb_m8f["_b2_pol"]), "spent_by_txid": rb_m8f["_t_rebind_txid"], "value_sat": 10000}},
    }
    rb_m8f["chain"]["txs"][rb_m8f["_t_rebind_txid"]]["inputs"] = [
        i for i in rb_m8f["chain"]["txs"][rb_m8f["_t_rebind_txid"]]["inputs"] if i.get("prev_txid") != rb_m8f["_t_offer_txid"]
    ] + [rm.make_policy_input(b2_rtx6, 1, rb_m8f["_b2_pol"])]
    add(
        "d24-fix08-m8-f-0x13-non-utf8-b2-name-inert-admit",
        ["SL-ORIG-017"], "origin_status",
        {"chain": rb_m8f["chain"], "expect_active_name": "id/alice-v1", "origin_bundle": rb_m8f["origin_bundle"], "trusted_origin_issuer_pins": rb_m8f["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "D24-FIX-08 (M-8f / SPEC-04:245): 0x13 targeting a b2_reg FIRSTUPDATE with non-UTF-8 name bytes MUST stay inert, preserving B_1.",
    )

    # (3e) D24-FIX-10 (H-9): Tier-2 LegacyFirstUpdateProof with stripped SegWit witness -> TICKET_PROOF_INVALID!
    k_t2_1 = _kp("d24-f19-k1")
    pol_t2_1 = {"kind": "key", "pk": k_t2_1["comp"]}
    hdr_rt0 = bd13._mine_regtest_hdr(1, b"\x00" * 32, bytes.fromhex(GENESIS_REGTEST)[::-1], 1795219900)
    pr_f19_sw, hdr_f19 = bd11._build_synthetic_spv_proof(
        "d24-f19", pol_t2_1, [k_t2_1["sk"]], "id/d24-f19-t2", "{}",
        block_height=1, op_kind="NAME_FIRSTUPDATE",
        prev_block_hash_le=sl.sha256(sl.sha256(hdr_rt0)), block_time=1795220000,
    )
    # Re-serialize the exact same SegWit FIRSTUPDATE tx WITHOUT witness (identical txid!) and wrap as legacy_firstupdate!
    p_sw_tx = sl.parse_raw_tx(bytes.fromhex(pr_f19_sw["tx_hex"]))
    fu_raw_stripped = p_sw_tx["non_witness_bytes"]
    pr_f19_leg = {k: v for k, v in pr_f19_sw.items() if k not in ("wtxid_branch", "wtxid_coinbase_branch")}
    pr_f19_leg["proof_kind"] = "legacy_firstupdate"
    pr_f19_leg["tx_hex"] = fu_raw_stripped.hex()
    fu_txid_be = p_sw_tx["txid"]
    pg_f19 = {
        **bd13._mk_t2_page(
            "id/d24-f19-t2", [pr_f19_leg], registration={"txid": fu_txid_be, "vout": 0},
            headers=[{"header_hex": hdr_rt0.hex(), "height": 0}, {"header_hex": hdr_f19.hex(), "height": 1}],
            has_more=False,
        ),
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d24-fix10-f19-tier2-legacy-fu-witness-strip-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"current_time": 1795220120, "expected_owner_policy": pol_t2_1, "page": pg_f19, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D24-FIX-10 (H-9): Stripping SegWit witness from NAME_FIRSTUPDATE spending SegWit NAME_NEW MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # (3f) D24-FIX-14 (F-40): Future tip_first_sight > now + clock_skew -> CHAIN_CLOCK_ERROR; m-of-n owner vs dormant {"p": H} -> NAME_VALUE_INVALID!
    fx_f40 = rm._base_invocation_fixture()
    ch_f40_clk = copy.deepcopy(fx_f40["chain"])
    ch_f40_clk["tip_first_sight"] = ch_f40_clk["now"] + 601
    add(
        "d24-fix14-f40-future-tip-first-sight-refuse",
        ["SL-LDGR-003"], "invocation",
        {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_f40["bundle"], "chain": ch_f40_clk, "executor_cfg": fx_f40["executor_cfg"], "invocation": fx_f40["invocation"], "journal": {"journal_id": sl.sha256(b"d24-f40-j").hex()}},
        "REFUSE", "CHAIN_CLOCK_ERROR",
        "D24-FIX-14 (F-40): Future tip_first_sight > now + clock_skew MUST refuse CHAIN_CLOCK_ERROR.",
    )
    ch_f40_mofn = copy.deepcopy(fx_f40["chain"])
    k_m1, k_m2, k_m3 = _kp("d24-mofn-1"), _kp("d24-mofn-2"), _kp("d24-mofn-3")
    mofn_pol = {"kind": "multisig", "m": 2, "pks": sorted([k_m1["comp"], k_m2["comp"], k_m3["comp"]])}
    mofn_h = sl.sha256(sl.jcs_encode({"m": 2, "pks": sorted([k_m1["xonly"], k_m2["xonly"], k_m3["xonly"]])})).hex()
    mofn_reg = {"txid": _h32("d24-mofn-reg"), "vout": 0}
    ch_f40_mofn["names"]["id/d24-mofn"] = sv.make_name_history(
        "id/d24-mofn", mofn_reg, mofn_pol, {"link": {"grant": {"p": mofn_h}}}, first_height=748000, update_height=749000, firstupdate_self_funded=True,
    )
    add(
        "d24-fix14-f40-mofn-owner-dormant-hash-conflict-refuse",
        ["SL-IDEN-003"], "name_resolve",
        {"chain": ch_f40_mofn, "expected_owner_policy": mofn_pol, "expected_registration": mofn_reg, "name": "id/d24-mofn"},
        "REFUSE", "NAME_VALUE_INVALID",
        "D24-FIX-14 (F-40): m-of-n owner_policy colliding with dormant link.<role> = {'p': H_policy(owner_policy)} MUST refuse NAME_VALUE_INVALID.",
    )

    # =========================================================================
    # SECTION 4: D24-FIX-11 (F-06, F-24, F-25, F-26, M-22, M-23) — Contracts, Notary, Release, Gatekeeper
    # =========================================================================
    of_c = rm._base_origin_fixture()
    fx_c = rm._base_invocation_fixture()
    ch_c = copy.deepcopy(fx_c["chain"])
    now_c = ch_c["now"]
    al_gr_c = fx_c["_keys"]["alice_gr"]
    al_pin_c = {"name": "id/alice", "owner_policy": fx_c["_alice_owner_pol"], "registration": fx_c["_alice_reg"]}
    k_pb_o, k_pb_g = _kp("d24-c-pbo"), _kp("d24-c-pbg")
    pb_pol = {"kind": "key", "pk": k_pb_o["comp"]}
    pb_reg = {"txid": _h32("d24-c-pbreg"), "vout": 0}
    pb_pin = {"name": "id/d24-bob", "owner_policy": pb_pol, "registration": pb_reg}
    ch_c["names"]["id/d24-bob"] = sv.make_name_history("id/d24-bob", pb_reg, pb_pol, {"link": {"grant": k_pb_g["xonly"]}}, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    c_stx = _h32("d24-c-seal")
    c_spol = {"kind": "key", "pk": _kp("d24-c-sk")["comp"]}
    ch_c["txs"][c_stx] = {"confirmed_height": 749800, "outputs": {"0": {"script_pubkey_hex": _spk_hex(c_spol), "value_sat": 10000}}}

    def _mk_contract(parties_list: list[dict[str, Any]]) -> dict[str, Any]:
        c_obj = copy.deepcopy(of_c["contract"])
        c_obj["parties"] = parties_list
        c_obj["seal"] = {"script_policy": c_spol, "txid": c_stx, "vout": 0}
        return c_obj

    # (4a) F-06: 2-party contract where Party A is named and Party B is key-only sharing the same key -> CONTRACT_TERMS_MISMATCH!
    c_f06 = _mk_contract([
        {"name_pin": al_pin_c, "party_id": "party-a", "role": "seller", "signing_policy": {"m": 1, "pks": [al_gr_c["xonly"]]}},
        {"party_id": "party-b", "role": "buyer", "signing_policy": {"m": 1, "pks": [al_gr_c["xonly"]]}},
    ])
    c_f06_id = sl.object_id(c_f06)
    a_f06_1 = sl.sign_envelope({"expires_at": now_c + 3600, "genesis": GENESIS_MAIN, "issued_at": now_c - 30, "network": "main", "nonce": _h32("d24-f06-n1"), "party_id": "party-a", "party_name": "id/alice", "party_role": "seller", "target_id": c_f06_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [al_gr_c["sk"]])
    a_f06_2 = sl.sign_envelope({"expires_at": now_c + 3600, "genesis": GENESIS_MAIN, "issued_at": now_c - 30, "network": "main", "nonce": _h32("d24-f06-n2"), "party_id": "party-b", "party_role": "buyer", "target_id": c_f06_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [al_gr_c["sk"]])
    ch_f06 = copy.deepcopy(ch_c)
    aa_f06 = rm.attach_assent_anchors(ch_f06, {}, [a_f06_1, a_f06_2], anchor_height=749900, tag="d24-f06")
    add(
        "d24-fix11-f06-single-key-named-keyonly-self-contract-refuse",
        ["SL-CONT-002"], "contract_assents",
        {"assent_anchors": aa_f06, "assents": [a_f06_1, a_f06_2], "chain": ch_f06, "contract": c_f06},
        "REFUSE", "CONTRACT_TERMS_MISMATCH",
        "D24-FIX-11 (F-06): 2-party contract where named party and key-only party share the exact same key MUST refuse CONTRACT_TERMS_MISMATCH.",
    )

    # (4b) F-24: anchor_time without anchor_height -> CHAIN_FRAME_INVALID!
    c_f24 = _mk_contract([
        {"name_pin": al_pin_c, "party_id": "party-a", "role": "seller", "signing_policy": {"m": 1, "pks": [al_gr_c["xonly"]]}},
        {"name_pin": pb_pin, "party_id": "party-b", "role": "buyer", "signing_policy": {"m": 1, "pks": [k_pb_g["xonly"]]}},
    ])
    c_f24_id = sl.object_id(c_f24)
    a_f24_1 = sl.sign_envelope({"expires_at": now_c + 3600, "genesis": GENESIS_MAIN, "issued_at": now_c - 30, "network": "main", "nonce": _h32("d24-f24-n1"), "party_id": "party-a", "party_name": "id/alice", "party_role": "seller", "target_id": c_f24_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [al_gr_c["sk"]])
    a_f24_2 = sl.sign_envelope({"expires_at": now_c + 3600, "genesis": GENESIS_MAIN, "issued_at": now_c - 30, "network": "main", "nonce": _h32("d24-f24-n2"), "party_id": "party-b", "party_name": "id/d24-bob", "party_role": "buyer", "target_id": c_f24_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k_pb_g["sk"]])
    ch_f24 = copy.deepcopy(ch_c)
    aa_f24 = rm.attach_assent_anchors(ch_f24, {}, [a_f24_1, a_f24_2], anchor_height=749900, tag="d24-f24")
    add(
        "d24-fix11-f24-anchor-time-without-height-refuse",
        ["SL-CONT-003"], "contract_assents",
        {"anchor_time": now_c - 30, "assent_anchors": aa_f24, "assents": [a_f24_1, a_f24_2], "chain": copy.deepcopy(ch_f24), "contract": c_f24},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "D24-FIX-11 (F-24): Supplying anchor_time without anchor_height on verify_contract_assents MUST fail closed CHAIN_FRAME_INVALID.",
    )

    # (4c) F-26 (product_id '..' WIRE_MEMBER) & D24-B05 (forged Tier-2 block_header_hex -> TICKET_PROOF_INVALID)!
    rel_dot_env = sl.sign_envelope(
        {**rel_tea_env["payload"], "product_id": "org.example/sandbox/../kernel"},
        [log_rt["iss_role"]["sk"]],
    )
    add(
        "d24-fix11-f26-release-product-id-dot-traversal-refuse",
        ["SL-ARTF-003", "SL-WIRE-005"], "release",
        {"chain": copy.deepcopy(log_rt["chain"]), "release": rel_dot_env},
        "REFUSE", "WIRE_MEMBER",
        "D24-FIX-11 (F-26 / log.schema.json): Release product_id containing '..' path traversal segment MUST refuse WIRE_MEMBER at Step 8.",
        module="artifact-notarization",
    )
    # D24-B05 (FORK #4) / D25-FIX-16 (D-02): Tier-2 updates[0].block_header_hex != headers[1].header_hex with IDENTICAL real Merkle root (purely isolates header binding)!
    pr_b05_bad = copy.deepcopy(pr_f19_sw)
    hdr_b05_fake = bd13._mine_regtest_hdr(1, sl.sha256(sl.sha256(hdr_rt0)), hdr_f19[36:68], 1795220002)
    pr_b05_bad["block_header_hex"] = hdr_b05_fake.hex()
    pg_b05 = {
        **bd13._mk_t2_page(
            "id/d24-f19-t2", [pr_b05_bad], registration={"txid": fu_txid_be, "vout": 0},
            headers=[{"header_hex": hdr_rt0.hex(), "height": 0}, {"header_hex": hdr_f19.hex(), "height": 1}],
            has_more=False,
        ),
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d24-fix10-b05-tier2-forged-block-header-hex-refuse",
        ["SL-ARTF-005"], "tier2_name_history",
        {"current_time": 1795220120, "expected_owner_policy": pol_t2_1, "page": pg_b05, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "REFUSE", "TICKET_PROOF_INVALID",
        "D24-FIX-10 (D24-B05 / FORK #4): Tier-2 update proof whose block_header_hex != headers[H].header_hex MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # (4d) F-26 / M-22 / M-23: Gatekeeper dot-segment prefix, duplicate (issuer_pin, prefix), custody_broken issuer!
    gk_pol_dot = copy.deepcopy(gk_pol_ok)
    gk_pol_dot["trusted_release_issuers"][0]["allowed_product_prefixes"] = ["org.example/../"]
    add(
        "d24-fix11-f26-gatekeeper-dot-prefix-refuse",
        ["SL-ARTF-004"], "artifact_ticket",
        {"chain": copy.deepcopy(log_gk_na["chain"]), "policy": gk_pol_dot, "ticket": gk_tkt_ok},
        "REFUSE", "WIRE_MEMBER",
        "D24-FIX-11 (F-26) & D26-FIX-16 (H-XM-15): Gatekeeper policy allowed_product_prefixes containing dot-segment ('..') is rejected at schema validation -> WIRE_MEMBER.",
        module="artifact-notarization",
    )
    gk_pol_dup = copy.deepcopy(gk_pol_ok)
    gk_pol_dup["trusted_release_issuers"].append(copy.deepcopy(gk_pol_ok["trusted_release_issuers"][0]))
    add(
        "d24-fix11-m22-gatekeeper-dup-prefix-refuse",
        ["SL-ARTF-004"], "artifact_ticket",
        {"chain": copy.deepcopy(log_gk_na["chain"]), "policy": gk_pol_dup, "ticket": gk_tkt_ok},
        "REFUSE", "ARTIFACT_POLICY_DENIED",
        "D24-FIX-11 (M-22): Gatekeeper policy with duplicate (issuer_pin, prefix) MUST refuse ARTIFACT_POLICY_DENIED.",
        module="artifact-notarization",
    )
    ch_gk_brk = copy.deepcopy(log_gk_na["chain"])
    ch_gk_brk["names"][log_rt["iss_name"]]["updates"][-1]["prev_input"]["sighash_bytes"] = [0x02]
    add(
        "d24-fix11-m23-gatekeeper-custody-broken-issuer-refuse",
        ["SL-ARTF-004"], "artifact_ticket",
        {"chain": ch_gk_brk, "policy": gk_pol_ok, "ticket": gk_tkt_ok},
        "REFUSE", "ARTIFACT_POLICY_DENIED",
        "D24-FIX-11 (M-23): Gatekeeper release issuer whose name history has broken custody (non-SIGHASH_ALL) MUST refuse ARTIFACT_POLICY_DENIED.",
        module="artifact-notarization",
    )

    # (4e) D24-FIX-11 (F-25 root-first ppath[0] contract anchor & NEW-S4-01 verify_verdict risk_class=2 tip_age=4000s)!
    fx_f25 = rm._delegation_fx()
    now25 = fx_f25["chain"]["now"]
    c25_cap = copy.deepcopy(fx_f25["bundle"]["grants"][0]["payload"]["capabilities"][0])
    c25_salt = _h32("d24-f25-salt")
    c25_cl = {"machine_terms": {"capabilities": [c25_cap]}, "text": "Delegated root contract terms"}
    cfx25 = rm._contract_fx()
    c25_obj = copy.deepcopy(cfx25["bundle"]["contract"])
    c25_obj.pop("config_sha256", None)
    c25_obj["clause_commitments"] = [sl.clause_commit(c25_salt, c25_cl)]
    c25_obj["machine_clause_indices"] = [0]
    c25_id = sl.object_id(c25_obj)
    # Assents expire at 1795219984: parent 0x01 at height 749998 (block_time 1795219983 < 1795219984 VALID), child 0x01 at 749999 (block_time 1795219984 >= 1795219984 EXPIRED)!
    a25_1 = sl.sign_envelope({**cfx25["bundle"]["contract_assents"][0]["payload"], "expires_at": 1795219984, "issued_at": 1795219010, "nonce": _h32("d24-f25-a1"), "target_id": c25_id}, [fx_f25["_keys"]["alice_gr"]["sk"]])
    a25_2 = sl.sign_envelope({**cfx25["bundle"]["contract_assents"][1]["payload"], "expires_at": 1795219984, "issued_at": 1795219010, "nonce": _h32("d24-f25-a2"), "target_id": c25_id}, [fx_f25["_keys"]["agent_req"]["sk"]])
    fx_f25["chain"]["txs"][c25_obj["seal"]["txid"]] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex(c25_obj["seal"]["script_policy"]), "value_sat": 10000}}}
    fx_f25["bundle"]["contract"] = c25_obj
    fx_f25["bundle"]["contract_assents"] = [a25_1, a25_2]
    fx_f25["bundle"]["disclosed_clauses"] = {"0": {"clause": c25_cl, "salt_hex": c25_salt}}
    rm.attach_assent_anchors(fx_f25["chain"], fx_f25["bundle"], [a25_1, a25_2], anchor_height=749500, tag="d24-f25")
    p25_p = copy.deepcopy(fx_f25["bundle"]["grants"][0]["payload"])
    p25_p["contract_id"] = c25_id
    p25_env = sl.sign_envelope(p25_p, [fx_f25["_keys"]["alice_gr"]["sk"]])
    p25_id = sl.object_id(p25_p)
    c25_p = copy.deepcopy(fx_f25["bundle"]["grants"][1]["payload"])
    c25_p["parent"]["grant_id"] = p25_id
    c25_p["contract_id"] = c25_id
    c25_env = sl.sign_envelope(c25_p, [fx_f25["_del_k"]["sk"]])
    c25_id_g = sl.object_id(c25_p)
    p25_itx = fx_f25["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    c25_itx = fx_f25["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    p25_op = sl.encode_opreturn(0x01, _issuance_digest(p25_env)).hex()
    c25_op = sl.encode_opreturn(0x01, _issuance_digest(c25_env)).hex()
    fx_f25["chain"]["txs"][p25_itx]["opreturn_hex"] = p25_op
    fx_f25["chain"]["txs"][c25_itx]["opreturn_hex"] = c25_op
    fx_f25["bundle"]["grants"] = [p25_env, c25_env]
    inv25_p = copy.deepcopy(fx_f25["invocation"]["payload"])
    inv25_p["proof_path"] = [{"grant_id": p25_id, "issuance_txid": p25_itx}, {"grant_id": c25_id_g, "issuance_txid": c25_itx}]
    inv25_p["nonce"] = _h32("d24-f25-invn")
    raw25 = b'{"cmd":"pytest","args":["-q"]}'
    inv25_p["arguments"] = {"input_sha256": sl.sha256(raw25).hex(), "max_output_bytes": "65536", "tool_name": "pytest"}
    add(
        "d24-fix11-f25-depth2-root-first-contract-anchor-admit",
        ["SL-CONT-003", "SL-GRNT-003"], "invocation",
        {
            "bundle": fx_f25["bundle"], "chain": fx_f25["chain"], "executor_cfg": fx_f25["executor_cfg"],
            "invocation": sl.sign_envelope(inv25_p, [fx_f25["_keys"]["agent_req"]["sk"]]),
            "journal": {"journal_id": sl.sha256(b"d24-f25-j").hex()}, "raw_input_hex": raw25.hex(),
        },
        "ADMIT", None,
        "D24-FIX-11 (F-25): Depth-2 delegated contract grant without 0x07 uses root-first ppath[0] 0x01 block_time (valid before assent expiry) rather than ppath[-1] -> ADMIT.",
    )
    fx_s401 = rm._contract_fx()
    k_s401_mod = _kp("d24-s401-mod")
    c_s401 = copy.deepcopy(fx_s401["bundle"]["contract"])
    c_s401["moderation"] = {"moderator_key": k_s401_mod["xonly"], "moderator_kind": "agent", "rules_sha256": _h32("d24-s401-r")}
    v_s401 = sl.sign_envelope(
        {
            "contract_id": sl.object_id(c_s401), "genesis": GENESIS_MAIN, "grant_id": _h32("d24-s401-g"), "network": "main",
            "ordinal": 1, "request_salted_sha256": _h32("d24-s401-rq"), "response_salted_sha256": _h32("d24-s401-rs"),
            "rules_sha256": _h32("d24-s401-r"), "tip_height": 750000, "type": "seallink-verdict/1", "violated_rule": "rule-1",
        },
        [k_s401_mod["sk"]],
    )
    ch_s401 = copy.deepcopy(fx_s401["chain"])
    ch_s401["tip_header_time"] = ch_s401["now"] - 4000
    ch_s401["tip_first_sight"] = ch_s401["now"] - 4000
    ch_s401["tip_median_time_past"] = ch_s401["now"] - 4200
    add(
        "d24-fix11-new-s4-01-verdict-tip-age-4000s-admit",
        ["SL-CONT-006", "SL-LDGR-003"], "verdict",
        {"chain": ch_s401, "contract": c_s401, "verdict": v_s401},
        "ADMIT", None,
        "D24-FIX-11 (NEW-S4-01): verify_verdict operates at risk_class=2 (5400s staleness ceiling) so tip_age=4000s MUST admit.",
    )

    # =========================================================================
    # SECTION 5: D24-FIX-12 & D24-FIX-13 — Grants, Sessions, Migration, Federation, Profiles, M-7, F-08, F-10
    # =========================================================================
    fx_d2 = rm._delegation_fx()
    cp_d2 = copy.deepcopy(fx_d2["bundle"]["grants"][1]["payload"])
    cp_d2["capabilities"][0].pop("where", None)
    c_d2_env = sl.sign_envelope(cp_d2, [fx_d2["_del_k"]["sk"]])
    c_d2_id = sl.object_id(cp_d2)
    c_d2_itx = fx_d2["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    fx_d2["chain"]["txs"][c_d2_itx]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(c_d2_env)).hex()
    fx_d2["bundle"]["grants"][1] = c_d2_env
    inv_d2_p = copy.deepcopy(fx_d2["invocation"]["payload"])
    inv_d2_p["proof_path"][1]["grant_id"] = c_d2_id
    fx_d2["invocation"] = sl.sign_envelope(inv_d2_p, [fx_d2["_keys"]["agent_req"]["sk"]])
    add(
        "d24-fix12-f27-child-widening-omit-where-refuse",
        ["SL-GRNT-003", "SL-WIRE-017"], "invocation",
        {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_d2["bundle"], "chain": fx_d2["chain"], "executor_cfg": fx_d2["executor_cfg"], "invocation": fx_d2["invocation"], "journal": {"journal_id": sl.sha256(b"d24-f27-j").hex()}},
        "REFUSE", "GRANT_CHILD_WIDER",
        "D24-FIX-12 (F-27): Delegated child grant dropping parent's where.folder constraint MUST refuse GRANT_CHILD_WIDER.",
    )

    # (5b) F-31 / M-10: Session close +3600 exemption, close clock skew, extend +3601 ceiling, & session.quotas cap!
    fx_s31 = rm._base_invocation_fixture()
    now31 = fx_s31["chain"]["now"]
    gp31 = copy.deepcopy(fx_s31["bundle"]["grants"][0]["payload"])
    gp31["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mail/read", "unit": "count", "window": "term"}]
    rm._reanchor_grant(fx_s31, gp31)
    g31_env = fx_s31["bundle"]["grants"][0]
    g31_id = sl.object_id(gp31)
    g31_itx = fx_s31["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    so_31 = sl.sign_envelope(
        {
            "executor": fx_s31["invocation"]["payload"]["executor"], "exp": now31 + 1200, "genesis": GENESIS_MAIN,
            "iat": now31, "network": "main", "nonce": _h32("d24-s31-o"), "op": "open",
            "proof_path": [{"grant_id": g31_id, "issuance_txid": g31_itx}],
            "quotas": [{"kind": "seallink/count", "max": "1", "resource": "mail/read", "unit": "count", "window": "term"}],
            "slot_binding": "slot-s31", "type": "seallink-session-open/1",
        },
        [fx_s31["_keys"]["agent_req"]["sk"]],
    )
    sid_31 = sl.object_id(so_31["payload"])
    ch_s31_post = copy.deepcopy(fx_s31["chain"])
    ch_s31_post["now"] = now31 + 1300
    ch_s31_post["tip_header_time"] = ch_s31_post["now"] - 10
    ch_s31_post["tip_first_sight"] = ch_s31_post["now"] - 5
    ch_s31_post["tip_median_time_past"] = ch_s31_post["now"] - 100
    ch_s31_post["clock_watermark"] = ch_s31_post["now"] - 1000
    ch_s31_post["credible_utc_interval"] = [ch_s31_post["now"] - 50, ch_s31_post["now"] + 50]
    sc_31_ok = sl.sign_envelope(
        {
            "executor": fx_s31["invocation"]["payload"]["executor"], "exp": ch_s31_post["now"] + 7200, "genesis": GENESIS_MAIN,
            "iat": ch_s31_post["now"] - 5, "network": "main", "nonce": _h32("d24-s31-cok"), "op": "close",
            "proof_path": [{"grant_id": g31_id, "issuance_txid": g31_itx}],
            "quotas": [], "session_id": sid_31, "slot_binding": "slot-s31", "type": "seallink-session-open/1",
        },
        [fx_s31["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d24-fix12-m10-session-close-after-expiry-plus3600-admit",
        ["SL-GRNT-012"], "session_lifecycle",
        {
            "executor_cfg": fx_s31["executor_cfg"], "journal": {"journal_id": sl.sha256(b"d24-s31-j1").hex()},
            "steps": [
                {"bundle": fx_s31["bundle"], "chain": copy.deepcopy(fx_s31["chain"]), "kind": "session_open", "label": "open", "session_open": so_31, "want_verdict": "ADMIT"},
                {"bundle": fx_s31["bundle"], "chain": ch_s31_post, "kind": "session_open", "label": "close-post-expiry", "session_open": sc_31_ok, "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT", None,
        "D24-FIX-12 (M-10) / D25-FIX-08 (E-09): op='close' on an expired session with exp = now + 7200 (> now + 3600) genuinely exercises the +3600 exemption and MUST admit.",
        module="bearer-sessions",
    )
    sc_31_skew = sl.sign_envelope(
        {
            "executor": fx_s31["invocation"]["payload"]["executor"], "exp": now31 + 1000, "genesis": GENESIS_MAIN,
            "iat": now31 + 700, "network": "main", "nonce": _h32("d24-s31-csk"), "op": "close",
            "proof_path": [{"grant_id": g31_id, "issuance_txid": g31_itx}],
            "quotas": [], "session_id": sid_31, "slot_binding": "slot-s31", "type": "seallink-session-open/1",
        },
        [fx_s31["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d24-fix12-m10-session-close-clock-skew-refuse",
        ["SL-GRNT-012"], "session_lifecycle",
        {
            "executor_cfg": fx_s31["executor_cfg"], "journal": {"journal_id": sl.sha256(b"d24-s31-j2").hex()},
            "steps": [
                {"bundle": fx_s31["bundle"], "chain": copy.deepcopy(fx_s31["chain"]), "kind": "session_open", "label": "open", "session_open": so_31, "want_verdict": "ADMIT"},
                {"bundle": fx_s31["bundle"], "chain": copy.deepcopy(fx_s31["chain"]), "expect_zero_writes": True, "kind": "session_open", "label": "close-future-skew", "session_open": sc_31_skew, "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D24-FIX-12 (M-10): op='close' with iat > now + clock_skew MUST refuse SESSION_INVALID with 0 journal writes.",
        module="bearer-sessions",
    )
    se_31_hi = sl.sign_envelope(
        {
            "executor": fx_s31["invocation"]["payload"]["executor"], "exp": now31 + 3601, "genesis": GENESIS_MAIN,
            "iat": now31, "network": "main", "nonce": _h32("d24-s31-ehi"), "op": "extend",
            "proof_path": [{"grant_id": g31_id, "issuance_txid": g31_itx}],
            "quotas": copy.deepcopy(so_31["payload"]["quotas"]), "session_id": sid_31, "slot_binding": "slot-s31", "type": "seallink-session-open/1",
        },
        [fx_s31["_keys"]["agent_req"]["sk"]],
    )
    add(
        "d24-fix12-m10-session-extend-plus3601-ceiling-refuse",
        ["SL-GRNT-012"], "session_lifecycle",
        {
            "executor_cfg": fx_s31["executor_cfg"], "journal": {"journal_id": sl.sha256(b"d24-s31-j3").hex()},
            "steps": [
                {"bundle": fx_s31["bundle"], "chain": copy.deepcopy(fx_s31["chain"]), "kind": "session_open", "label": "open", "session_open": so_31, "want_verdict": "ADMIT"},
                {"bundle": fx_s31["bundle"], "chain": copy.deepcopy(fx_s31["chain"]), "expect_zero_writes": True, "kind": "session_open", "label": "extend-3601", "session_open": se_31_hi, "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D24-FIX-12 (M-10): op='extend' requesting exp > now + 3600 MUST refuse SESSION_INVALID.",
        module="bearer-sessions",
    )
    add(
        "d24-fix12-f31-session-quotas-cap-enforced-refuse",
        ["SL-GRNT-012"], "session_lifecycle",
        {
            "executor_cfg": fx_s31["executor_cfg"], "journal": {"journal_id": sl.sha256(b"d24-s31-j4").hex()},
            "steps": [
                {"bundle": fx_s31["bundle"], "chain": copy.deepcopy(fx_s31["chain"]), "expect_bearer_token": True, "kind": "session_open", "label": "open-cap1", "session_open": so_31, "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m1"}, "chain": copy.deepcopy(fx_s31["chain"]), "grant_env": g31_env, "kind": "bearer_session", "label": "use-1-ok", "slot_binding": "slot-s31", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m2"}, "chain": copy.deepcopy(fx_s31["chain"]), "grant_env": g31_env, "kind": "bearer_session", "label": "use-2-cap-exceeded", "slot_binding": "slot-s31", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D24-FIX-12 (F-31): Session-scoped quota cap (max=1 < grant max=5) MUST refuse second bearer use with QUOTA_EXCEEDED.",
        module="bearer-sessions",
    )

    # (5c) F-32 / M-12: Migration fencing_statement_id mismatch, ADS colon, .pk8 key, watermark label isolation!
    def _mk_mig_d24(tag: str, *, label_m: str = "work", src_pos: int = 10, fence_id_override: str | None = None, items_ov: list[dict[str, Any]] | None = None, mode_m: str = "activate") -> dict[str, Any]:
        fx_m = rm._base_invocation_fixture()
        now_m = fx_m["chain"]["now"]
        src_own, dst_own = _kp(f"d24m-so-{tag}"), _kp(f"d24m-do-{tag}")
        src_pol, dst_pol = {"kind": "key", "pk": src_own["comp"]}, {"kind": "key", "pk": dst_own["comp"]}
        src_reg, dst_reg = {"txid": _h32(f"d24m-sr-{tag}"), "vout": 0}, {"txid": _h32(f"d24m-dr-{tag}"), "vout": 0}
        src_rk, dst_rk = _kp(f"d24m-srk-{tag}"), _kp(f"d24m-drk-{tag}")
        src_pin = {"name": f"id/d24ms-{tag}", "owner_policy": src_pol, "registration": src_reg}
        dst_pin = {"name": f"id/d24md-{tag}", "owner_policy": dst_pol, "registration": dst_reg}
        h_pin = {"name": "id/alice", "owner_policy": fx_m["_alice_owner_pol"], "registration": fx_m["_alice_reg"]}
        src_man = {"network": "main", "owner": src_pin["name"], "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://src.example.org", "receipt_key": src_rk["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
        dst_man = {"network": "main", "owner": dst_pin["name"], "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dst.example.org", "receipt_key": dst_rk["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
        al_man = {
            "network": "main", "owner": "id/alice",
            "providers": [
                {"label": "work", "provider": dst_pin, "service_type": "mail"},
                {"label": "backup", "provider": dst_pin, "service_type": "mail"},
            ],
            "seq": 1, "type": "seallink-manifest/1",
        }
        ch_m = copy.deepcopy(fx_m["chain"])
        ch_m["names"][src_pin["name"]] = sv.make_name_history(src_pin["name"], src_reg, src_pol, {"m": {"h": sl.content_addr(src_man), "s": 1}}, first_height=748000, update_height=749000)
        ch_m["names"][dst_pin["name"]] = sv.make_name_history(dst_pin["name"], dst_reg, dst_pol, {"m": {"h": sl.content_addr(dst_man), "s": 1}}, first_height=748000, update_height=749000)
        ch_m["names"]["id/alice"] = sv.make_name_history("id/alice", fx_m["_alice_reg"], fx_m["_alice_owner_pol"], {"link": {"grant": fx_m["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(al_man), "s": 1}}, first_height=748000, update_height=749000)
        mid = _h32(f"d24m-id-{tag}-{label_m}")
        inv_items = items_ov if items_ov is not None else [{"media_type": "message/rfc822", "path": "mail/m1.eml", "sha256": _h32(f"d24m-i1-{tag}"), "size_bytes": "12"}]
        inv_obj = {"holder_name": "id/alice", "items": inv_items, "label": label_m, "migration_id": mid, "service_type": "mail"}
        inv_sha = sl.sha256(sl.jcs_encode(inv_obj)).hex()
        jc_m = _h32(f"d24m-jc-{tag}-{label_m}")
        mp = {"dest_executor": dst_pin, "genesis": GENESIS_MAIN, "holder": h_pin, "inventory_sha256": inv_sha, "issued_at": now_m - 10, "journal_commitment": jc_m, "journal_pos": src_pos, "label": label_m, "migration_id": mid, "network": "main", "outstanding_exposure": [], "service_type": "mail", "source_executor": src_pin, "type": "seallink-migration/1"}
        menv = sl.sign_envelope(mp, [src_rk["sk"]])
        f_stmt = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": src_pin, "network": "main", "not_after": now_m + 600, "not_before": now_m - 10, "seq": 1, "statement_kind": "migration-fence", "subject": {"dest_executor": dst_pin, "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "predecessor_grant_seals": [], "source_journal_commitment": jc_m, "source_journal_pos": src_pos}, "type": "seallink-statement/1"}, [src_rk["sk"]])
        h_assent = sl.sign_envelope({"expires_at": now_m + 600, "genesis": GENESIS_MAIN, "issued_at": now_m - 10, "network": "main", "nonce": _h32(f"d24m-ha-{tag}-{label_m}"), "party_id": "holder-1", "party_name": "id/alice", "party_role": "holder", "target_id": sl.object_id(mp), "target_type": "seallink-migration/1", "type": "seallink-assent/1"}, [fx_m["_keys"]["alice_gr"]["sk"]])
        acc_stmt = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": dst_pin, "network": "main", "not_after": now_m + 600, "not_before": now_m - 10, "seq": 1, "statement_kind": "migration-accept", "subject": {"fencing_statement_id": fence_id_override or sl.object_id(f_stmt["payload"]), "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "source_executor": src_pin}, "type": "seallink-statement/1"}, [dst_rk["sk"]])
        return {
            "chain": ch_m, "dest_accept_stmt": acc_stmt,
            "export_bundle": {"fencing_statement": f_stmt, "inventory": inv_obj, "source_journal_commitment": jc_m, "source_journal_pos": src_pos},
            "holder_assent": h_assent, "journal": {"journal_id": sl.sha256(f"d24m-j-{tag}".encode()).hex()},
            "local_executor_pin": dst_pin, "manifests": {sl.content_addr(src_man): src_man, sl.content_addr(dst_man): dst_man, sl.content_addr(al_man): al_man},
            "migration": menv, "mode": mode_m,
        }

    add(
        "d24-fix12-f32-migration-accept-fencing-id-mismatch-refuse",
        ["SL-SERV-003"], "migration",
        _mk_mig_d24("badfid", fence_id_override=_h32("d24-wrong-fence-id")),
        "REFUSE", "SERVICE_MIGRATION_INVALID",
        "D24-FIX-12 (F-32 / CAA-1 Trap #5): migration-accept with mismatched fencing_statement_id MUST refuse SERVICE_MIGRATION_INVALID.",
        module="service-migration",
    )
    add(
        "d24-fix12-f32-migration-ntfs-ads-colon-refuse",
        ["SL-SERV-003"], "migration",
        _mk_mig_d24("ads", items_ov=[{"media_type": "text/plain", "path": "docs/key.txt:Zone.Identifier", "sha256": _h32("d24-ads"), "size_bytes": "16"}], mode_m="stage"),
        "REFUSE", "SERVICE_MIGRATION_INVALID",
        "D24-FIX-12 (F-32): Export item path containing NTFS alternate data stream colon (':') MUST refuse SERVICE_MIGRATION_INVALID.",
        module="service-migration",
    )
    add(
        "d24-fix12-f32-migration-pk8-key-file-refuse",
        ["SL-SERV-003"], "migration",
        _mk_mig_d24("pk8", items_ov=[{"media_type": "application/octet-stream", "path": "backup/signer.pk8", "sha256": _h32("d24-pk8"), "size_bytes": "16"}], mode_m="stage"),
        "REFUSE", "SERVICE_MIGRATION_INVALID",
        "D24-FIX-12 (F-32): Export item path carrying forbidden .pk8 key material MUST refuse SERVICE_MIGRATION_INVALID.",
        module="service-migration",
    )
    m_lbl_a = _mk_mig_d24("lbl", label_m="work", src_pos=10)
    m_lbl_b = _mk_mig_d24("lbl", label_m="backup", src_pos=3)
    add(
        "d24-fix12-m12-watermark-label-distinct-admit",
        ["SL-SERV-003"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": sl.sha256(b"d24-mig-jlbl").hex()},
            "steps": [
                {
                    "chain": m_lbl_a["chain"], "dest_accept_stmt": m_lbl_a["dest_accept_stmt"], "export_bundle": m_lbl_a["export_bundle"],
                    "holder_assent": m_lbl_a["holder_assent"], "kind": "migration", "label": "activate-work-pos10",
                    "local_executor_pin": m_lbl_a["local_executor_pin"], "manifests": m_lbl_a["manifests"],
                    "migration": m_lbl_a["migration"], "mode": "activate", "want_verdict": "ADMIT",
                },
                {
                    "chain": m_lbl_b["chain"], "dest_accept_stmt": m_lbl_b["dest_accept_stmt"], "export_bundle": m_lbl_b["export_bundle"],
                    "holder_assent": m_lbl_b["holder_assent"], "kind": "migration", "label": "activate-backup-pos3",
                    "local_executor_pin": m_lbl_b["local_executor_pin"], "manifests": m_lbl_b["manifests"],
                    "migration": m_lbl_b["migration"], "mode": "activate", "want_verdict": "ADMIT",
                },
            ],
        },
        "ADMIT", None,
        "D24-FIX-12 (M-12): Migration watermark is scoped by label — activating label='backup' at pos=3 after label='work' at pos=10 MUST admit.",
        module="service-migration",
    )

    # (5d) F-33: Federation executor.key mismatch & max_screening_cap enforcement!
    def _mk_fed_d24(tag: str, *, exec_key_override: str | None = None, quota_max: str = "10", max_scr_cap: int | None = 5) -> dict[str, Any]:
        fx_f = rm._base_invocation_fixture()
        pb_own = _kp(f"d24f-pb-own-{tag}")
        pb_pol = {"kind": "key", "pk": pb_own["comp"]}
        pb_reg = {"txid": _h32(f"d24f-pb-reg-{tag}"), "vout": 0}
        fx_f["chain"]["names"]["id/peer-b"] = sv.make_name_history("id/peer-b", pb_reg, pb_pol, {"link": {"grant": _kp(f"d24f-pb-gr-{tag}")["xonly"]}}, first_height=748000, update_height=749000)
        gp_f = copy.deepcopy(fx_f["bundle"]["grants"][0]["payload"])
        gp_f["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": quota_max, "resource": "mail/read", "unit": "count", "window": "term"}]
        gp_f["recipient"] = {"mode": "name", "name": "id/peer-b", "owner_policy": pb_pol, "registration": pb_reg}
        if exec_key_override is not None:
            gp_f["executor"]["key"] = exec_key_override
        g_f = sl.sign_envelope(gp_f, [fx_f["_keys"]["alice_gr"]["sk"]])
        itx_f = fx_f["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
        fx_f["chain"]["txs"][itx_f]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_f)).hex()
        pol_f: dict[str, Any] = {
            "local_executor": {"key": fx_f["_keys"]["host_rcpt"]["xonly"], "name": gp_f["executor"]["name"]},
            "local_executor_name": gp_f["executor"]["name"],
            "trust_root_pin": {"name": "id/alice", "owner_policy": fx_f["_alice_owner_pol"], "registration": fx_f["_alice_reg"]},
            "trusted_peers": ["id/peer-b"],
        }
        if max_scr_cap is not None:
            pol_f["max_screening_cap"] = max_scr_cap
        return {
            "chain": fx_f["chain"], "grant": g_f, "journal": {"journal_id": sl.sha256(f"d24f-j-{tag}".encode()).hex()},
            "peer_ctx": {"issuance_txid": itx_f, "peer_id": "id/peer-b", "phase": "screening"},
            "policy": pol_f,
        }

    add(
        "d24-fix12-f33-federation-executor-key-mismatch-refuse",
        ["SL-SERV-004"], "federation",
        _mk_fed_d24("exkey", exec_key_override=_kp("d24f-wrong-ex")["xonly"], quota_max="5"),
        "REFUSE", "GRANT_EXECUTOR_MISMATCH",
        "D24-FIX-12 (F-33): Federated screening grant whose executor.key != policy.local_executor.key MUST refuse GRANT_EXECUTOR_MISMATCH.",
        module="federated-screening",
    )
    add(
        "d24-fix12-f33-federation-max-screening-cap-refuse",
        ["SL-SERV-004"], "federation",
        _mk_fed_d24("cap", quota_max="10", max_scr_cap=5),
        "REFUSE", "FEDERATION_POLICY_DENIED",
        "D24-FIX-12 (F-33): Phase-1 federated screening grant quota max (10) exceeding policy.max_screening_cap (5) MUST refuse FEDERATION_POLICY_DENIED.",
        module="federated-screening",
    )

    # (5e) F-34: window_only agent/brief grant (require_seal=False, max span 12 blocks) with not_before_height - r_height > K (432) -> CHAIN_RECENCY_INVALID AND not_after_height > name_expiry -> GRANT_WINDOW_CLOSED!
    def _mk_brief_wo_fx(tag: str, nbh: int, nah: int, *, tip_h: int = 750010, alice_upd_h: int | None = None) -> dict[str, Any]:
        fx_b = rm._base_invocation_fixture()
        fx_b["executor_cfg"]["name"] = "id/station-a"
        fx_b["executor_cfg"].pop("pin", None)
        fx_b["executor_cfg"]["station_slot_bindings"] = {
            "station:id/station-a:slot1": [{"name": "id/alice", "owner_policy": fx_b["_alice_owner_pol"], "registration": fx_b["_alice_reg"]}]
        }
        if alice_upd_h is not None:
            al_ub = fx_b["chain"]["names"]["id/alice"]["updates"]
            al_ub[0]["confirmed_height"] = alice_upd_h - 5
            al_ub[-1]["confirmed_height"] = alice_upd_h
        if tip_h != fx_b["chain"]["tip_height"]:
            rm.sync_chain_tip(fx_b["chain"], height=tip_h)
        raw_br = b"brief-payload"
        br_sha = sl.sha256(raw_br).hex()
        gp_b = copy.deepcopy(fx_b["bundle"]["grants"][0]["payload"])
        gp_b["executor"] = {"key": fx_b["_keys"]["host_rcpt"]["xonly"], "name": "id/station-a"}
        gp_b["capabilities"] = [{
            "action": "agent/brief",
            "quotas": [{"kind": "seallink/count", "max": "5", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"}],
            "target": "station:id/station-a:slot1",
        }]
        gp_b["revocation"] = {"mode": "window_only"}
        gp_b["not_before_height"] = nbh
        gp_b["not_after_height"] = nah
        g_b = sl.sign_envelope(gp_b, [fx_b["_keys"]["alice_gr"]["sk"]])
        fx_b["bundle"]["grants"] = [g_b]
        inv_b = copy.deepcopy(fx_b["invocation"]["payload"])
        inv_b["action"] = "agent/brief"
        inv_b["executor"] = gp_b["executor"]
        inv_b["target"] = "station:id/station-a:slot1"
        inv_b["arguments"] = {"brief_sha256": br_sha, "max_duration_sec": "60", "task_id": f"task-{tag}"}
        inv_b["proof_path"] = [{"grant_id": sl.object_id(gp_b)}]
        inv_b["nonce"] = _h32(f"d24-f34-{tag}")
        return {
            "allow_window_only": True, "bundle": fx_b["bundle"], "chain": fx_b["chain"],
            "executor_cfg": fx_b["executor_cfg"],
            "invocation": sl.sign_envelope(inv_b, [fx_b["_keys"]["agent_req"]["sk"]]),
            "journal": {"journal_id": sl.sha256(f"d24-f34-j-{tag}".encode()).hex()},
            "raw_brief_hex": raw_br.hex(),
        }

    add(
        "d24-fix12-f34-window-only-nbh-gt-k-refuse",
        ["SL-GRNT-004"], "invocation",
        _mk_brief_wo_fx("nbhk", 750433, 750445, tip_h=750435),
        "REFUSE", "CHAIN_RECENCY_INVALID",
        "D24-FIX-12 (F-34): window_only agent/brief grant with not_before_height - recent_height (434) > K (432) inside active window MUST refuse CHAIN_RECENCY_INVALID.",
    )
    add(
        "d24-fix12-f34-window-only-nah-gt-expiry-refuse",
        ["SL-GRNT-004"], "invocation",
        _mk_brief_wo_fx("nahexp", 750010, 750020, tip_h=750010, alice_upd_h=714015),
        "REFUSE", "GRANT_WINDOW_CLOSED",
        "D24-FIX-12 (F-34 / SL-GRNT-004): window_only agent/brief grant with not_after_height (750020) > issuer name expiry (750015) MUST refuse GRANT_WINDOW_CLOSED.",
    )

    # (5f) F-38: Mempool OP_NAME_UPDATE changing trailing_script_pubkey with SIGHASH_ALL|ANYONECANPAY (0x81) -> NAME_OWNER_MISMATCH!
    fx_f38 = rm._base_invocation_fixture()
    ch_f38 = copy.deepcopy(fx_f38["chain"])
    k_f38_new = _kp("d24-f38-new")
    pol_f38_new = {"kind": "key", "pk": k_f38_new["comp"]}
    al_u_last38 = ch_f38["names"]["id/alice"]["updates"][-1]
    mp_tx38 = _h32("d24-f38-mp")
    mp_spk38 = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(_spk_hex(pol_f38_new)), name=b"id/alice", value=b"{}").hex()
    ch_f38["names"]["id/alice"]["mempool_updates"] = [{
        "op": "NAME_UPDATE", "output_script_hex": mp_spk38, "owner_policy": pol_f38_new,
        "prev_input": {"sighash_bytes": [0x81], "txid": al_u_last38["txid"], "vout": 0, "witness_policy": fx_f38["_alice_owner_pol"]},
        "txid": mp_tx38, "vout": 0,
    }]
    add(
        "d24-fix12-f38-mempool-update-0x81-spk-change-refuse",
        ["SL-IDEN-002"], "invocation",
        {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_f38["bundle"], "chain": ch_f38, "executor_cfg": fx_f38["executor_cfg"], "invocation": fx_f38["invocation"], "journal": {"journal_id": sl.sha256(b"d24-f38-j").hex()}},
        "REFUSE", "NAME_OWNER_MISMATCH",
        "D24-FIX-12 (F-38): Consensus-valid mempool OP_NAME_UPDATE changing trailing_script_pubkey with 0x81 MUST refuse NAME_OWNER_MISMATCH.",
    )

    # (5g) F-42 (12a, 12b, 12d) & M-11: agent/session halt omitted max_wall_sec, checkpoint metered, mail/read folder mismatch, multi-cap quota backtrack, blocks:10 rollover!
    fx_f42a = rm._contract_fx()
    cfg42_h = fx_f42a["bundle"]["contract"]["config_sha256"]
    fx_f42a["executor_cfg"]["runtime_config_sha256"] = cfg42_h
    c42_cap = {
        "action": "agent/session",
        "quotas": [
            {"kind": "seallink/duration", "max": "100", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": "term"},
            {"kind": "seallink/count", "max": "2", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"},
        ],
        "target": "station:id/station-a:slot1",
    }
    cl42_obj = {"machine_terms": {"capabilities": [c42_cap]}, "text": "Agent session budget"}
    cl42_salt = _h32("d24-f42-salt")
    cl42_com = sl.clause_commit(cl42_salt, cl42_obj)
    c42_obj = copy.deepcopy(fx_f42a["bundle"]["contract"])
    c42_obj["config_sha256"] = cfg42_h
    c42_obj["clause_commitments"] = [cl42_com]
    c42_obj["machine_clause_indices"] = [0]
    c42_id = sl.object_id(c42_obj)
    c42_a1 = sl.sign_envelope({**fx_f42a["bundle"]["contract_assents"][0]["payload"], "nonce": _h32("d24-c42-a1"), "target_id": c42_id}, [fx_f42a["_keys"]["alice_gr"]["sk"]])
    c42_a2 = sl.sign_envelope({**fx_f42a["bundle"]["contract_assents"][1]["payload"], "nonce": _h32("d24-c42-a2"), "target_id": c42_id}, [fx_f42a["_keys"]["agent_req"]["sk"]])
    fx_f42a["bundle"]["contract"] = c42_obj
    fx_f42a["bundle"]["contract_assents"] = [c42_a1, c42_a2]
    fx_f42a["bundle"]["disclosed_clauses"] = {"0": {"clause": cl42_obj, "salt_hex": cl42_salt}}
    rm.attach_assent_anchors(fx_f42a["chain"], fx_f42a["bundle"], [c42_a1, c42_a2], anchor_height=749500, tag="d24-c42")
    gp42a = copy.deepcopy(fx_f42a["bundle"]["grants"][0]["payload"])
    gp42a["capabilities"] = [c42_cap]
    gp42a["contract_id"] = c42_id
    rm._reanchor_grant(fx_f42a, gp42a)
    inv_b42 = fx_f42a["invocation"]["payload"]
    inv42_start = sl.sign_envelope({**inv_b42, "action": "agent/session", "arguments": {"config_sha256": cfg42_h, "max_wall_sec": "100", "op": "start", "session_slot": "slot1"}, "nonce": _h32("d24-f42-n1"), "target": "station:id/station-a:slot1"}, [fx_f42a["_keys"]["agent_req"]["sk"]])
    inv42_halt = sl.sign_envelope({**inv_b42, "action": "agent/session", "arguments": {"config_sha256": cfg42_h, "op": "halt", "session_slot": "slot1"}, "nonce": _h32("d24-f42-n2"), "target": "station:id/station-a:slot1"}, [fx_f42a["_keys"]["agent_req"]["sk"]])
    inv42_ckpt = sl.sign_envelope({**inv_b42, "action": "agent/session", "arguments": {"config_sha256": cfg42_h, "op": "checkpoint", "session_slot": "slot1"}, "nonce": _h32("d24-f42-n3"), "target": "station:id/station-a:slot1"}, [fx_f42a["_keys"]["agent_req"]["sk"]])
    add(
        "d24-fix12-f42-12a-m11-session-halt-and-checkpoint-metered",
        ["SL-GRNT-006"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": sl.sha256(b"d24-f42-j1").hex()},
            "steps": [
                {"bundle": fx_f42a["bundle"], "chain": copy.deepcopy(fx_f42a["chain"]), "executor_cfg": fx_f42a["executor_cfg"], "invocation": inv42_start, "kind": "invocation", "label": "start-100s-admit", "want_verdict": "ADMIT"},
                {"bundle": fx_f42a["bundle"], "chain": copy.deepcopy(fx_f42a["chain"]), "executor_cfg": fx_f42a["executor_cfg"], "invocation": inv42_halt, "kind": "invocation", "label": "halt-omitted-wall-admit", "want_verdict": "ADMIT"},
                {"bundle": fx_f42a["bundle"], "chain": copy.deepcopy(fx_f42a["chain"]), "executor_cfg": fx_f42a["executor_cfg"], "invocation": inv42_ckpt, "kind": "invocation", "label": "checkpoint-metered-quota-exceeded", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT", None,
        "D24-FIX-12 (F-42 12a & M-11): agent/session start debits seallink/duration, halt with omitted max_wall_sec admits cleanly (0s), and checkpoint is metered against quota.",
    )
    fx_f42b = rm._base_invocation_fixture()
    add(
        "d24-fix12-f42-12b-mail-read-folder-mismatch-refuse",
        ["SL-GRNT-006"], "invocation",
        {"actual_message_meta": {"folder": "receipts"}, "bundle": fx_f42b["bundle"], "chain": fx_f42b["chain"], "executor_cfg": fx_f42b["executor_cfg"], "invocation": fx_f42b["invocation"], "journal": {"journal_id": sl.sha256(b"d24-f42b-j").hex()}},
        "REFUSE", "INVOKE_CONSTRAINT_FAILED",
        "D24-FIX-12 (F-42 12b): mail/read forged arguments.folder='Invoices' against actual_message_meta.folder='receipts' MUST refuse INVOKE_CONSTRAINT_FAILED.",
    )
    fx_f42d = rm._base_invocation_fixture()
    gp42d = copy.deepcopy(fx_f42d["bundle"]["grants"][0]["payload"])
    gp42d["capabilities"] = [
        {"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "1", "resource": "mail/read", "unit": "count", "window": "term"}], "target": "mailbox:id/alice:work"},
        {"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "2", "resource": "mail/read", "unit": "count", "window": "blocks:144"}], "target": "mailbox:id/alice:work"},
    ]
    rm._reanchor_grant(fx_f42d, gp42d)
    inv_b42d = fx_f42d["invocation"]["payload"]
    inv42_mc1 = sl.sign_envelope({**inv_b42d, "nonce": _h32("d24-mc1")}, [fx_f42d["_keys"]["agent_req"]["sk"]])
    inv42_mc2 = sl.sign_envelope({**inv_b42d, "nonce": _h32("d24-mc2")}, [fx_f42d["_keys"]["agent_req"]["sk"]])
    add(
        "d24-fix12-f42-12d-multicap-quota-backtrack-admit",
        ["SL-GRNT-006"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": sl.sha256(b"d24-f42-jmc").hex()},
            "steps": [
                {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_f42d["bundle"], "chain": copy.deepcopy(fx_f42d["chain"]), "executor_cfg": fx_f42d["executor_cfg"], "invocation": inv42_mc1, "kind": "invocation", "label": "call1-uses-cap0", "want_verdict": "ADMIT"},
                {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_f42d["bundle"], "chain": copy.deepcopy(fx_f42d["chain"]), "executor_cfg": fx_f42d["executor_cfg"], "invocation": inv42_mc2, "kind": "invocation", "label": "call2-backtracks-cap1", "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT", None,
        "D24-FIX-12 (F-42 12d): Multi-capability matching MUST backtrack on quota-only failure in cap[0] to admit via cap[1].",
    )
    fx_m11b = rm._base_invocation_fixture()
    gp_m11b = copy.deepcopy(fx_m11b["bundle"]["grants"][0]["payload"])
    gp_m11b["not_before_height"] = 750010
    gp_m11b["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "1", "resource": "mail/read", "unit": "count", "window": "blocks:10"}]
    rm._reanchor_grant(fx_m11b, gp_m11b)
    inv_b_m11 = fx_m11b["invocation"]["payload"]
    ch_m11_b0 = copy.deepcopy(fx_m11b["chain"])
    ch_m11_b0_end = copy.deepcopy(fx_m11b["chain"])
    rm.sync_chain_tip(ch_m11_b0_end, height=750019)
    ch_m11_b1 = copy.deepcopy(fx_m11b["chain"])
    rm.sync_chain_tip(ch_m11_b1, height=750020)
    add(
        "d24-fix12-m11-blocks-window-bucket-rollover-admit",
        ["SL-GRNT-006"], "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": sl.sha256(b"d24-m11-blk").hex()},
            "steps": [
                {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_m11b["bundle"], "chain": ch_m11_b0, "executor_cfg": fx_m11b["executor_cfg"], "invocation": sl.sign_envelope({**inv_b_m11, "nonce": _h32("d24-m11-b1")}, [fx_m11b["_keys"]["agent_req"]["sk"]]), "kind": "invocation", "label": "h750010-bucket-admit", "want_verdict": "ADMIT"},
                {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_m11b["bundle"], "chain": ch_m11_b0_end, "executor_cfg": fx_m11b["executor_cfg"], "invocation": sl.sign_envelope({**inv_b_m11, "nonce": _h32("d24-m11-b2")}, [fx_m11b["_keys"]["agent_req"]["sk"]]), "kind": "invocation", "label": "h750019-same-bucket-refuse", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
                {"actual_message_meta": {"folder": "Invoices"}, "bundle": fx_m11b["bundle"], "chain": ch_m11_b1, "executor_cfg": fx_m11b["executor_cfg"], "invocation": sl.sign_envelope({**inv_b_m11, "nonce": _h32("d24-m11-b3")}, [fx_m11b["_keys"]["agent_req"]["sk"]]), "kind": "invocation", "label": "h750020-next-bucket-admit", "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT", None,
        "D24-FIX-12 (M-11): blocks:10 quota window enforces ceiling within bucket [750010..750019] and rolls over cleanly at tip_height=750020.",
    )

    # (5h) M-7: 5 REAL discriminating pre-auth zero-write vectors (wire-valid unauthorized signer + spent seal/0x0b trigger + expect_zero_writes + expect_zero_closures)!
    k_m7_evil = _kp("d24-m7-evil")
    ch_m7 = copy.deepcopy(ch_f24)
    m7_spend = _h32("d24-m7-spend")
    ch_m7["txs"][c_stx]["outputs"]["0"]["spent_by_txid"] = m7_spend
    ch_m7["txs"][m7_spend] = {"confirmed_height": 749950, "inputs": [rm.make_policy_input(c_stx, 0, c_spol)], "outputs": {"0": {"script_pubkey_hex": _spk_hex(c_spol), "value_sat": 9000}}}
    a_m7_unauth = sl.sign_envelope({**a_f24_1["payload"], "nonce": _h32("d24-m7-na")}, [k_m7_evil["sk"]])
    add(
        "d24-fix12-m7-preauth-zero-write-assent-refuse",
        ["SL-GRNT-008", "SL-CONT-003"], "assent",
        {
            "assent": a_m7_unauth, "chain": copy.deepcopy(ch_m7), "contract": c_f24,
            "expect_zero_closures": True, "expect_zero_writes": True,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": sl.sha256(b"d24-m7-ja").hex()},
        },
        "REFUSE", "WIRE_SIGNATURE",
        "D24-FIX-12 (M-7): Discriminating pre-auth zero-write assent test (wire-valid unauthorized key + spent seal -> 0 closures, 0 writes).",
    )
    add(
        "d24-fix12-m7-preauth-zero-write-contract-assents-refuse",
        ["SL-GRNT-008", "SL-CONT-003"], "contract_assents",
        {
            "assent_anchors": aa_f24, "assents": [a_m7_unauth, a_f24_2], "chain": copy.deepcopy(ch_m7), "contract": c_f24,
            "expect_zero_closures": True, "expect_zero_writes": True,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": sl.sha256(b"d24-m7-jca").hex()},
        },
        "REFUSE", "CONTRACT_ASSENT_INVALID",
        "D24-FIX-12 (M-7): Discriminating pre-auth zero-write contract_assents test (wire-valid unauthorized key + spent seal -> 0 closures, 0 writes).",
    )
    ch_m7_ir = copy.deepcopy(fx_c["chain"])
    al_u_ir = ch_m7_ir["names"]["id/alice"]["updates"][-1]
    op0b_ir = bd13._mk_0b_opret("id/alice", fx_c["_alice_reg"], "grant", {"m": 1, "pks": [al_gr_c["xonly"]]}, al_u_ir["txid"], 749500)
    ch_m7_ir["names"]["id/alice"]["updates"].append(_name_upd("id/alice", fx_c["_alice_owner_pol"], {"link": {"grant": al_gr_c["xonly"]}}, txid=_h32("d24-m7-ir0b"), height=749600, prev_txid=al_u_ir["txid"], prev_pol=fx_c["_alice_owner_pol"], opreturn_hex=op0b_ir))
    add(
        "d24-fix12-m7-preauth-zero-write-issuer-role-refuse",
        ["SL-GRNT-008", "SL-IDEN-003"], "issuer_role",
        {
            "anchor_height": 749900, "chain": ch_m7_ir, "envelope": a_m7_unauth, "expect_zero_closures": True, "expect_zero_writes": True,
            "issuer_pin": al_pin_c,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": sl.sha256(b"d24-m7-jir").hex()},
            "role": "grant",
        },
        "REFUSE", "WIRE_SIGNATURE",
        "D24-FIX-12 (M-7) / D25-FIX-14 (H20): Discriminating pre-auth zero-write issuer_role test (wire-valid unauthorized key + on-chain 0x0b(grant) -> refuses WIRE_SIGNATURE strictly before 0x0b closure checks with 0 closures, 0 writes).",
    )
    cred_m7_unauth = sl.sign_envelope(
        {
            "claims": {"tier": "gold"}, "credential_kind": "membership", "genesis": GENESIS_MAIN, "issued_at": now_c - 20,
            "issuer": {"name": log_ct["iss_name"], "owner_policy": log_ct["iss_pol"], "registration": log_ct["iss_reg"], "role_policy": {"m": 1, "pks": [log_ct["iss_role"]["xonly"]]}},
            "lifecycle": "revocable", "network": "main", "not_before_height": 749000,
            "revocation_seal": {"script_policy": c_spol, "txid": c_stx, "vout": 0},
            "subject": {"key": _kp("d24-m7-cs")["xonly"], "mode": "key"}, "type": "seallink-credential/1",
        },
        [k_m7_evil["sk"]],
    )
    ch_m7_cr = copy.deepcopy(log_ct["chain"])
    ch_m7_cr["txs"][c_stx] = copy.deepcopy(ch_m7["txs"][c_stx])
    ch_m7_cr["txs"][m7_spend] = copy.deepcopy(ch_m7["txs"][m7_spend])
    cr_m7_atx = _h32("d24-m7-cr-atx")
    ch_m7_cr["txs"][cr_m7_atx] = {"confirmed_height": 749900, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cred_m7_unauth)).hex(), "outputs": {}}
    add(
        "d24-fix12-m7-preauth-zero-write-credential-refuse",
        ["SL-GRNT-008", "SL-CONT-009"], "credential",
        {
            "anchor_txid": cr_m7_atx, "chain": ch_m7_cr, "credential": cred_m7_unauth, "expect_zero_closures": True, "expect_zero_writes": True,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": sl.sha256(b"d24-m7-jc").hex()},
        },
        "REFUSE", "WIRE_SIGNATURE",
        "D24-FIX-12 (M-7): Discriminating pre-auth zero-write credential test (wire-valid unauthorized key + spent seal -> 0 closures, 0 writes).",
    )
    not_m7_unauth = sl.sign_envelope(
        {
            "act_kind": "artifact-notarization", "attested_at": now_c - 20,
            "details": {"artifact_identity": art_rt, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
            "genesis": GENESIS_MAIN, "lifecycle": "revocable", "network": "main",
            "notary": {"name": log_gk_na["iss_name"], "owner_policy": log_gk_na["iss_pol"], "registration": log_gk_na["iss_reg"], "role_policy": {"m": 1, "pks": [log_gk_na["iss_role"]["xonly"]]}},
            "notary_seal": {"script_policy": c_spol, "txid": c_stx, "vout": 0},
            "target_sha256": tid_rt, "tip_hash": _h32("d24-m7-ntip"), "tip_height": 749900, "type": "seallink-notary/1",
        },
        [k_m7_evil["sk"]],
    )
    ch_m7_na = copy.deepcopy(log_gk_na["chain"])
    ch_m7_na["txs"][c_stx] = copy.deepcopy(ch_m7["txs"][c_stx])
    ch_m7_na["txs"][m7_spend] = copy.deepcopy(ch_m7["txs"][m7_spend])
    na_m7_atx = _h32("d24-m7-na-atx")
    ch_m7_na["txs"][na_m7_atx] = {"confirmed_height": 749900, "opreturn_hex": sl.encode_opreturn(0x04, sl.content_addr(not_m7_unauth)).hex(), "outputs": {}}
    add(
        "d24-fix12-m7-preauth-zero-write-notary-act-refuse",
        ["SL-GRNT-008", "SL-CONT-008"], "notary_act",
        {
            "anchor_txid": na_m7_atx, "chain": ch_m7_na, "expect_zero_closures": True, "expect_zero_writes": True,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": sl.sha256(b"d24-m7-jn").hex()},
            "notary": not_m7_unauth,
        },
        "REFUSE", "WIRE_SIGNATURE",
        "D24-FIX-12 (M-7): Discriminating pre-auth zero-write notary_act test (wire-valid unauthorized key + spent seal -> 0 closures, 0 writes).",
    )

    # (5i) L-6: policy-apply 3b statement_id mismatch!
    fx_l6 = rm._base_invocation_fixture()
    ch_l6 = copy.deepcopy(fx_l6["chain"])
    now_l6 = ch_l6["now"]
    k_l6_d, k_l6_s = _kp("d24-l6-d"), _kp("d24-l6-s")
    l6_stx = _h32("d24-l6-stx")
    ch_l6["txs"][l6_stx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk_hex({"kind": "key", "pk": k_l6_s["comp"]})}}}
    l6_dh, l6_dp = rm.make_salted_device_set("id/alice", [{"alg": "bip340", "ceiling": 2, "key": k_l6_d["xonly"], "label": "devl6", "owner": "id/alice", "presence": "declared", "seal": {"script_policy": {"kind": "key", "pk": k_l6_s["comp"]}, "txid": l6_stx, "vout": 0}}])
    l6_man = rm.bind_sets_manifest(ch_l6, "id/alice", fx_l6["_alice_owner_pol"], fx_l6["_alice_reg"], device_head=l6_dh, extra_link={"grant": fx_l6["_keys"]["alice_gr"]["xonly"]})
    l6_pin = {"name": "id/alice", "owner_policy": fx_l6["_alice_owner_pol"], "registration": fx_l6["_alice_reg"]}
    cfg_l6 = '{"rate_limit":10}'
    cfg_sha_l6 = sl.sha256(cfg_l6.encode("utf-8")).hex()
    st_l6 = sl.sign_envelope(
        {
            "body_sha256": cfg_sha_l6, "genesis": GENESIS_MAIN, "issuer": l6_pin, "network": "main",
            "not_after": now_l6 + 600, "not_before": now_l6 - 10, "seq": 1, "statement_kind": "config-section",
            "subject": {"host_id": "id/station-a", "section": "org.seallink.host/policy"}, "type": "seallink-statement/1",
        },
        [fx_l6["_keys"]["alice_gr"]["sk"]],
    )
    cmd_l6_bad = sl.sign_envelope(
        {
            "arguments": {"config_sha256": cfg_sha_l6, "statement_id": _flip_hex64(sl.object_id(st_l6["payload"]))},
            "command": "policy-apply", "exp": now_l6 + 300, "genesis": GENESIS_MAIN, "iat": now_l6, "level": 2,
            "network": "main", "nonce": _h32("d24-l6-n"), "owner": "id/alice",
            "target_executor": "id/station-a", "type": "seallink-owner-command/1",
        },
        [k_l6_d["sk"]],
    )
    add(
        "d24-fix12-l6-policy-apply-statement-id-mismatch-refuse",
        ["SL-IDEN-011"], "owner_command",
        {
            "chain": ch_l6, "command": cmd_l6_bad, "device_proof": l6_dp[0], "expected_config_bytes": cfg_l6,
            "expected_target_executor": "id/station-a", "is_foreign_service": False,
            "journal": {"journal_id": sl.sha256(b"d24-l6-j1").hex()}, "owner_manifest": l6_man,
            "paired_statement": st_l6, "trust_root_pin": l6_pin,
        },
        "REFUSE", "MANIFEST_MISMATCH",
        "D24-FIX-12 (L-6): policy-apply owner command whose statement_id != object_id(paired_statement) MUST refuse MANIFEST_MISMATCH.",
    )

    # (5j) D24-FIX-13 (F-08 & F-10 [CAA-1 Trap #7]):
    add(
        "d24-fix13-f08-init-verifier-bad-fido2-origin-refuse",
        ["SL-WIRE-007"], "init_verifier",
        {"allowed_fido2_origins": ["https://evil.example"], "enabled_modules": ["core", "webauthn-fido2"]},
        "REFUSE", "ORIGIN_UNVERIFIED",
        "D24-FIX-13 (F-08): Tier1Verifier initialized with non-native https:// entry in allowed_fido2_origins MUST fail closed.",
    )
    add(
        "d24-fix13-f08-init-verifier-ios-fido2-origin-admit",
        ["SL-WIRE-007"], "init_verifier",
        {"allowed_fido2_origins": ["ios:bundle-id:org.seallink.app"], "enabled_modules": ["core", "webauthn-fido2"]},
        "ADMIT", None,
        "D24-FIX-13 (F-08): Tier1Verifier initialized with valid ios:bundle-id: entry in allowed_fido2_origins MUST admit.",
    )
    fx_f10 = rm._base_invocation_fixture()
    k_10_o, k_10_g, k_10_n = _kp("d24-f10-o"), _kp("d24-f10-g"), _kp("d24-f10-n")
    pol_10_o = {"kind": "key", "pk": k_10_o["comp"]}
    ch_f10_bad = copy.deepcopy(fx_f10["chain"])
    nm_10_bad, reg_10_bad = "id/d24-f10-offc", {"txid": _h32("d24-f10-offc-reg"), "vout": 0}
    ch_f10_bad["names"][nm_10_bad] = sv.make_name_history(
        nm_10_bad, reg_10_bad, pol_10_o,
        {"link": {"grant": k_10_g["xonly"]}, "nostr": {"names": {"_": k_10_n["xonly"], "bob": "0" * 64}}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
    )
    add(
        "d24-fix13-f10-nostr-other-offcurve-refuse",
        ["SL-IDEN-003"], "name_resolve",
        {"chain": ch_f10_bad, "expected_owner_policy": pol_10_o, "expected_registration": reg_10_bad, "name": nm_10_bad},
        "REFUSE", "NAME_VALUE_INVALID",
        "D24-FIX-13 (F-10 / CAA-1 Trap #7): nostr.names.<other> carrying an off-curve xonly pubkey MUST refuse NAME_VALUE_INVALID.",
    )
    ch_f10_ok = copy.deepcopy(fx_f10["chain"])
    nm_10_ok, reg_10_ok = "id/d24-f10-emp", {"txid": _h32("d24-f10-emp-reg"), "vout": 0}
    ch_f10_ok["names"][nm_10_ok] = sv.make_name_history(
        nm_10_ok, reg_10_ok, pol_10_o,
        {"link": {"grant": k_10_g["xonly"]}, "nostr": {"names": {"_": k_10_n["xonly"], "employee": k_10_g["xonly"]}}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
    )
    add(
        "d24-fix13-f10-nostr-other-shares-role-key-refuse",
        ["SL-IDEN-003"], "name_resolve",
        {"chain": ch_f10_ok, "expected_owner_policy": pol_10_o, "expected_registration": reg_10_ok, "name": nm_10_ok},
        "REFUSE", "NAME_VALUE_INVALID",
        "D26-FIX-04 (H-S1-05, superseding D24-FIX-13): SL-IDEN-003 key disjointness applies to ALL nostr.names.* and nostr.relays keys (nostr.names.<other> sharing role key MUST refuse NAME_VALUE_INVALID).",
    )
