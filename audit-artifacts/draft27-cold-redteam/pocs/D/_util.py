"""Shared helpers for surface-D PoCs (draft.27 cold red-team, Phase 2).

Read-only use of the UNMODIFIED reference (tools/). Never edits repository files.
All PoCs in this directory are standalone scripts that `import _util as U`.
"""
from __future__ import annotations

import copy
import os
import sys
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
POCS = os.path.dirname(HERE)
if POCS not in sys.path:
    sys.path.insert(0, POCS)

import _harness as H  # noqa: E402  (adds tools/ to sys.path)
import build_refusal_matrix as rm  # noqa: E402

sv = H.sv
sl = H.sl
bss = H.bss
REPO = H.REPO
GENESIS_MAIN = rm.GENESIS_MAIN
h32 = rm._h32
kp = rm._kp
spk_hex = rm._spk_hex
make_policy_input = rm.make_policy_input


def normalize_inputs(fx: dict[str, Any], *, code: str | None = None) -> dict[str, Any]:
    """Strip private (_keys etc.) and normalize the chain exactly like build_refusal_matrix.add()."""
    inputs = rm._strip_private(copy.deepcopy(fx))
    rm.ensure_guardian_assent_anchors_in_inputs(inputs)
    if isinstance(inputs.get("chain"), dict):
        rm.normalize_chain_fixture(
            inputs["chain"],
            wire_context=inputs,
            upgrade_witness_w=(code != "CHAIN_TX_CONSTRUCTION"),
            strip_bare_opreturn=(code not in ("CHAIN_FRAME_INVALID", "CHAIN_TX_CONSTRUCTION")),
        )
    return inputs


def base_inv_fx() -> dict[str, Any]:
    """Deep copy of the reference's own valid ADMIT invocation fixture (mail/read, concrete executor, key-mode recipient)."""
    return rm._base_invocation_fixture()


def reanchor_grant(fx: dict[str, Any], new_payload: dict[str, Any], signer_sk: bytes | None = None) -> None:
    rm._reanchor_grant(fx, new_payload, signer_sk)


def resign_invocation(fx: dict[str, Any], new_payload: dict[str, Any], signer_sk: bytes | None = None) -> None:
    sk = signer_sk or fx["_keys"]["agent_req"]["sk"]
    fx["invocation"] = sl.sign_envelope(new_payload, [sk])


def verifier(**kw: Any) -> "sv.Tier1Verifier":
    """Tier1Verifier constructed with the same defaults as build_security_suite.execute_security_case."""
    args = dict(
        pinned_network="main",
        pinned_genesis=GENESIS_MAIN,
        operator_min_depth=1,
        allow_window_only=False,
        trusted_origin_issuer_pins=None,
        enforce_schemas=True,
        require_jsonschema=True,
        max_history_steps=16384,
        max_automaton_steps=1024,
        max_total_0x14_steps=16384,
        require_observation_bracket=True,
        enabled_modules=None,
    )
    args.update(kw)
    return sv.Tier1Verifier(**args)


def journal(v: "sv.Tier1Verifier", cfg: dict[str, Any] | None = None, **kw: Any) -> "sv.FencedJournal":
    cfg = cfg if cfg is not None else {"journal_id": h32("poc-d-journal")}
    return sv.FencedJournal.from_dict(cfg, default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules, **kw)


def invoke(v, inputs: dict[str, Any], j, **kw: Any):
    """verify_invocation on normalized inputs with journal object j."""
    args = dict(actual_message_meta=inputs.get("actual_message_meta"))
    for k in ("use_txid", "executed_resource_path", "actual_quota_usage"):
        if k in inputs:
            args[k] = inputs[k]
    args.update(kw)
    return v.verify_invocation(inputs["invocation"], inputs["bundle"], sv.ChainView(inputs["chain"]), j, inputs["executor_cfg"], **args)


def journal_kinds(j) -> list[str]:
    return [e["kind"] for e in j.entries]


Result = H.Result


# ---------------------------------------------------------------------------
# Session / journal helpers shared by the parent's surface-D checks (added after the forks finished).
# ---------------------------------------------------------------------------
STATION_TARGET = "station:id/station-a:slot1"


def mk_session_fx(tag: str, quotas: list, gp_over: dict | None = None) -> dict:
    """Contract-bound agent/session fixture: verbatim logic of tools/build_draft25_suite.py::_mk_session_op_fx."""
    fx_s = rm._contract_fx()
    cfg_h = fx_s["bundle"]["contract"]["config_sha256"]
    fx_s["executor_cfg"]["runtime_config_sha256"] = cfg_h
    cap = {"action": "agent/session", "quotas": quotas, "target": STATION_TARGET}
    cl_obj = {"machine_terms": {"capabilities": [cap]}, "text": f"Session terms {tag}"}
    cl_salt = h32(f"{tag}-salt")
    c_obj = copy.deepcopy(fx_s["bundle"]["contract"])
    c_obj["config_sha256"] = cfg_h
    c_obj["clause_commitments"] = [sl.clause_commit(cl_salt, cl_obj)]
    c_obj["machine_clause_indices"] = [0]
    c_id = sl.object_id(c_obj)
    a1 = sl.sign_envelope({**fx_s["bundle"]["contract_assents"][0]["payload"], "nonce": h32(f"{tag}-a1"), "target_id": c_id}, [fx_s["_keys"]["alice_gr"]["sk"]])
    a2 = sl.sign_envelope({**fx_s["bundle"]["contract_assents"][1]["payload"], "nonce": h32(f"{tag}-a2"), "target_id": c_id}, [fx_s["_keys"]["agent_req"]["sk"]])
    fx_s["bundle"]["contract"] = c_obj
    fx_s["bundle"]["contract_assents"] = [a1, a2]
    fx_s["bundle"]["disclosed_clauses"] = {"0": {"clause": cl_obj, "salt_hex": cl_salt}}
    rm.attach_assent_anchors(fx_s["chain"], fx_s["bundle"], [a1, a2], anchor_height=749500, tag=tag)
    gp = copy.deepcopy(fx_s["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = [cap]
    gp["contract_id"] = c_id
    if gp_over:
        gp.update(gp_over)
    rm._reanchor_grant(fx_s, gp)
    fx_s["_cfg_h"] = cfg_h
    return fx_s


def sess_inv(fx_s: dict, op: str, nonce_lbl: str, *, wall: str | None = None, iat: int | None = None, exp: int | None = None) -> dict:
    args = {"config_sha256": fx_s["_cfg_h"], "op": op, "session_slot": "slot1"}
    if wall is not None:
        args["max_wall_sec"] = wall
    p = {**fx_s["invocation"]["payload"], "action": "agent/session", "arguments": args, "nonce": h32(nonce_lbl), "target": STATION_TARGET}
    if iat is not None:
        p["iat"] = iat
    if exp is not None:
        p["exp"] = exp
    return sl.sign_envelope(p, [fx_s["_keys"]["agent_req"]["sk"]])


def make_receipt(inputs: dict, p1_details: dict, reservation_lines: list, *, outcome: str, recorded_at: int, action: str,
                 settled_all: bool = True) -> dict:
    """Executor-signed seallink-receipt/1 reconciling `reservation_lines` (receipt key = rm._kp('host-receipt'))."""
    sets = []
    for ln in reservation_lines:
        amt = int(ln["amount"])
        settled = amt if (settled_all and outcome == "executed") else 0
        e = {"account": ln["account"], "kind": ln["quota_kind"], "released": str(amt - settled), "reserved": str(amt),
             "resource": ln["resource"], "settled": str(settled), "unit": ln["unit"], "window": ln["window"]}
        if ln["account"] == "row":
            e["row_ordinal"] = ln["row_ordinal"]
        sets.append(e)
    p = {"action": action, "executor_name": inputs["executor_cfg"]["name"], "genesis": GENESIS_MAIN,
         "grant_id": p1_details["grant_id"], "invocation_id": p1_details["invocation_id"], "network": "main",
         "outcome": outcome, "recorded_at": recorded_at, "settlements": sets,
         "tip_hash": inputs["chain"]["tip_hash"], "tip_height": inputs["chain"]["tip_height"], "type": "seallink-receipt/1"}
    if outcome == "refused":
        p["refusal_code"] = "INVOKE_CONSTRAINT_FAILED"
    return sl.sign_envelope(p, [kp("host-receipt")["sk"]])
