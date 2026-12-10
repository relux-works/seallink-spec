"""Fixture builders for X2 PoCs: mirrors tools/build_security_suite.py add() normalization and the draft.25
builder helpers (_mk_session_op_fx / _sign_sess_inv from tools/build_draft25_suite.py:799-830)."""
from __future__ import annotations

import copy
from typing import Any

import x2lib as X


def mk_case(cid: str, runner: str, inputs: dict[str, Any], ev: str = "ADMIT", er: str | None = None, module: str = "core") -> dict[str, Any]:
    bss, sv, sl, rm = X.mods()
    clean = rm._strip_private(copy.deepcopy(inputs))
    is_admit = str(ev).startswith("ADMIT") or str(ev) == "UNCERTAIN"
    want_up = is_admit or (er not in ("CHAIN_TX_CONSTRUCTION", "GRANT_ROW_INVALID", "SEAL_UNAVAILABLE"))
    if isinstance(clean.get("chain"), dict):
        rm.normalize_chain_fixture(clean["chain"], wire_context=clean, upgrade_witness_w=want_up, strip_bare_opreturn=is_admit)
    for lk in ("steps", "pre_restart_steps", "post_restart_steps"):
        for st in clean.get(lk, []) or []:
            if isinstance(st, dict) and isinstance(st.get("chain"), dict):
                sv_ = str(st.get("want_verdict") or "ADMIT")
                pos = is_admit and (sv_.startswith("ADMIT") or sv_ == "UNCERTAIN")
                rm.normalize_chain_fixture(st["chain"], wire_context=st, upgrade_witness_w=pos or (st.get("want_refusal") not in ("CHAIN_TX_CONSTRUCTION", "GRANT_ROW_INVALID", "SEAL_UNAVAILABLE")), strip_bare_opreturn=pos)
    return {"id": cid, "rules": [], "runner": runner, "inputs": clean, "expected_verdict": ev, "expected_refusal": er, "module": module, "note": "X2 PoC"}


def mk_session_op_fx(tag: str, quotas: list[dict[str, Any]]) -> dict[str, Any]:
    """Verbatim logic of build_draft25_suite._add_section2_..._mk_session_op_fx (agent/session contract fixture)."""
    bss, sv, sl, rm = X.mods()
    _h32 = rm._h32
    fx_s = rm._contract_fx()
    cfg_h = fx_s["bundle"]["contract"]["config_sha256"]
    fx_s["executor_cfg"]["runtime_config_sha256"] = cfg_h
    cap = {"action": "agent/session", "quotas": quotas, "target": "station:id/station-a:slot1"}
    cl_obj = {"machine_terms": {"capabilities": [cap]}, "text": f"Session terms {tag}"}
    cl_salt = _h32(f"{tag}-salt")
    c_obj = copy.deepcopy(fx_s["bundle"]["contract"])
    c_obj["config_sha256"] = cfg_h
    c_obj["clause_commitments"] = [sl.clause_commit(cl_salt, cl_obj)]
    c_obj["machine_clause_indices"] = [0]
    c_id = sl.object_id(c_obj)
    a1 = sl.sign_envelope({**fx_s["bundle"]["contract_assents"][0]["payload"], "nonce": _h32(f"{tag}-a1"), "target_id": c_id}, [fx_s["_keys"]["alice_gr"]["sk"]])
    a2 = sl.sign_envelope({**fx_s["bundle"]["contract_assents"][1]["payload"], "nonce": _h32(f"{tag}-a2"), "target_id": c_id}, [fx_s["_keys"]["agent_req"]["sk"]])
    fx_s["bundle"]["contract"] = c_obj
    fx_s["bundle"]["contract_assents"] = [a1, a2]
    fx_s["bundle"]["disclosed_clauses"] = {"0": {"clause": cl_obj, "salt_hex": cl_salt}}
    rm.attach_assent_anchors(fx_s["chain"], fx_s["bundle"], [a1, a2], anchor_height=749500, tag=tag)
    gp = copy.deepcopy(fx_s["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = [cap]
    gp["contract_id"] = c_id
    rm._reanchor_grant(fx_s, gp)
    fx_s["_cfg_h"] = cfg_h
    return fx_s


def sign_sess_inv(fx_s: dict[str, Any], op: str, nonce_lbl: str, *, wall: str | None = None, cfg_ov: str | None = None) -> dict[str, Any]:
    bss, sv, sl, rm = X.mods()
    args: dict[str, Any] = {"config_sha256": cfg_ov or fx_s["_cfg_h"], "op": op, "session_slot": "slot1"}
    if wall is not None:
        args["max_wall_sec"] = wall
    return sl.sign_envelope(
        {**fx_s["invocation"]["payload"], "action": "agent/session", "arguments": args, "nonce": rm._h32(nonce_lbl), "target": "station:id/station-a:slot1"},
        [fx_s["_keys"]["agent_req"]["sk"]],
    )


def inv_step(fx: dict[str, Any], inv: dict[str, Any], label: str, want: str = "ADMIT", refusal: str | None = None) -> dict[str, Any]:
    st = {"bundle": fx["bundle"], "chain": copy.deepcopy(fx["chain"]), "executor_cfg": fx["executor_cfg"], "invocation": inv, "kind": "invocation", "label": label, "want_verdict": want}
    if refusal:
        st["want_refusal"] = refusal
    return st


def bearer_mail_read_case(tag: str, caps: list[dict[str, Any]], sess_quotas: list[dict[str, Any]], uses: list[tuple[str, str, str | None]], *, action: str = "mail/read") -> dict[str, Any]:
    """session_lifecycle case: open a bearer session (quotas=sess_quotas) on a grant with `caps`, then one bearer use per
    (folder, want_verdict, want_refusal) in `uses` (mirrors build_draft25_suite.py:910-940, the F-31(b) vector)."""
    bss, sv, sl, rm = X.mods()
    _h32 = rm._h32
    fx = rm._base_invocation_fixture()
    now = fx["chain"]["now"]
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = caps
    rm._reanchor_grant(fx, gp)
    g_env = fx["bundle"]["grants"][0]
    g_id = sl.object_id(gp)
    g_itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    so = sl.sign_envelope({
        "executor": fx["invocation"]["payload"]["executor"], "exp": now + 1200, "genesis": rm.GENESIS_MAIN,
        "iat": now, "network": "main", "nonce": _h32(f"{tag}-o"), "op": "open",
        "proof_path": [{"grant_id": g_id, "issuance_txid": g_itx}], "quotas": sess_quotas,
        "slot_binding": f"slot-{tag}", "type": "seallink-session-open/1"}, [fx["_keys"]["agent_req"]["sk"]])
    steps = [{"bundle": fx["bundle"], "chain": copy.deepcopy(fx["chain"]), "expect_bearer_token": True, "kind": "session_open", "label": "open", "session_open": so, "want_verdict": "ADMIT"}]
    for i, (folder, wv, wr) in enumerate(uses):
        st = {"action": action, "actual_message_meta": {"folder": folder}, "arguments": {"folder": folder, "message_id": f"m{i}"},
              "chain": copy.deepcopy(fx["chain"]), "grant_env": g_env, "kind": "bearer_session", "label": f"use-{i}", "slot_binding": f"slot-{tag}",
              "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_verdict": wv}
        if action == "mail/list":
            st["arguments"] = {"folder": folder}
        if wr:
            st["want_refusal"] = wr
        steps.append(st)
    return mk_case(f"x2-{tag}", "session_lifecycle", {"executor_cfg": fx["executor_cfg"], "journal": {"journal_id": _h32(f"{tag}-j")}, "steps": steps}, module="bearer-sessions")
