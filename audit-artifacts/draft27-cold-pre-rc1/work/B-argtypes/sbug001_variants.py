#!/usr/bin/env python3
"""Shared builder for SBUG-001 (D27-FORK-2) depth-2 invocation variants.

Replicates verbatim the release's own S3 builder `_mk_sbug001_inv` from
tools/build_draft27_suite.py (rows d27-sbug001-*-narrowing-*) but parameterises
the local ActionProfileOverride, the parent/child `where`, the invocation
arguments and the action name, then executes the case through the real
reference harness `build_security_suite.execute_security_case` (which never
reads expected_* fields).

Usage: imported by the B-0x PoC scripts.  Requires WT env var or default path.
"""
from __future__ import annotations

import copy
import json
import os
import sys
from typing import Any

WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-b")
sys.path.insert(0, os.path.join(WT, "tools"))
os.chdir(WT)

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

GENESIS_MAIN = rm.GENESIS_MAIN
_h32 = rm._h32

BASE_OVERRIDE: dict[str, Any] = {
    "allowed_where_predicates": {"folder": ["eq", "prefix"], "page": ["eq", "in", "prefix", "range"]},
    "allows_bearer_session": False,
    "allows_executor_ref": False,
    "arg_types": {"folder": "string", "page": "uint53"},
    "args_schema": {
        "additionalProperties": False,
        "properties": {
            "folder": {"type": "string"},
            "page": {"maximum": 9007199254740991, "minimum": 0, "type": "integer"},
        },
        "type": "object",
    },
    "discloses_data": False,
    "external_mutation": False,
    "guardian_event_class": "routine_read",
    "mechanical": True,
    "quota_consuming": False,
    "require_seal": True,
    "required_quotas": [],
    "risk_class": 2,
    "target_authority": "station_host",
    "target_pattern": "^station:([a-z0-9][a-z0-9./_-]{0,254}):([a-z0-9][a-z0-9._-]{0,63})$",
}


def _iss_digest(grant_env: dict[str, Any]) -> str:
    # identical to tools/build_draft27_suite.py::_iss_digest
    import build_draft27_suite as b27

    return b27._iss_digest(grant_env)


def build_case(
    tag: str,
    parent_where: dict[str, Any],
    child_where: dict[str, Any],
    inv_args: dict[str, Any],
    *,
    override: dict[str, Any] | None = None,
    act_name: str = "org.example/paged-read",
    include_override: bool = True,
    template_where: dict[str, Any] | None = None,
    depth1: bool = False,
) -> dict[str, Any]:
    dfx = rm._delegation_fx()
    tgt_s = dfx["invocation"]["payload"]["target"]
    q_cnt = {"kind": "seallink/count", "max": "5", "resource": tgt_s, "unit": "calls", "window": "term"}
    ap = copy.deepcopy(BASE_OVERRIDE if override is None else override)
    cfg = {**dfx["executor_cfg"], "actions": [act_name]}
    if include_override:
        cfg["action_profiles"] = {act_name: ap}
    dfx["executor_cfg"] = cfg
    tw = parent_where if template_where is None else template_where
    rg_p = copy.deepcopy(dfx["bundle"]["grants"][0]["payload"])
    rg_p["capabilities"] = [{"action": act_name, "quotas": [{**q_cnt, "max": "10"}], "target": tgt_s, "where": copy.deepcopy(parent_where)}]
    rg_p["delegate"]["pools"] = [{**q_cnt, "max": "10"}]
    rg_p["delegate"]["groups"][0]["template"]["capabilities"] = [
        {"action": act_name, "quotas": [copy.deepcopy(q_cnt)], "target": tgt_s, "where": copy.deepcopy(tw)}
    ]
    rg_env = sl.sign_envelope(rg_p, [dfx["_keys"]["alice_gr"]["sk"]])
    rg_id = sl.object_id(rg_p)
    cg_p = copy.deepcopy(dfx["bundle"]["grants"][1]["payload"])
    cg_p["parent"]["grant_id"] = rg_id
    cg_p["capabilities"] = [{"action": act_name, "quotas": [copy.deepcopy(q_cnt)], "target": tgt_s, "where": copy.deepcopy(child_where)}]
    cg_env = sl.sign_envelope(cg_p, [rm._kp("del-key")["sk"]])
    cg_id = sl.object_id(cg_p)
    itx_r = dfx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    itx_c = dfx["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    opr_r = sl.encode_opreturn(0x01, _iss_digest(rg_env)).hex()
    opr_c = sl.encode_opreturn(0x01, _iss_digest(cg_env)).hex()
    dfx["chain"]["txs"][itx_r].pop("opreturn_hex", None)
    dfx["chain"]["txs"][itx_r]["outputs"]["0"] = {"script_pubkey_hex": opr_r, "value_sat": 0}
    dfx["chain"]["txs"][itx_c].pop("opreturn_hex", None)
    dfx["chain"]["txs"][itx_c]["outputs"]["0"] = {"script_pubkey_hex": opr_c, "value_sat": 0}
    inv_p = copy.deepcopy(dfx["invocation"]["payload"])
    inv_p["action"] = act_name
    inv_p["arguments"] = copy.deepcopy(inv_args)
    inv_p["nonce"] = _h32(f"b-argtypes-n-{tag}")
    inv_p["proof_path"] = [{"grant_id": rg_id, "issuance_txid": itx_r}, {"grant_id": cg_id, "issuance_txid": itx_c}]
    if depth1:  # same arguments presented directly under the ROOT (parent) grant
        inv_p["proof_path"] = [{"grant_id": rg_id, "issuance_txid": itx_r}]
    inv_env = sl.sign_envelope(inv_p, [dfx["_keys"]["agent_req"]["sk"]])
    dfx["bundle"]["grants"] = [rg_env, cg_env]
    return {
        "id": f"b-argtypes-{tag}",
        "module": "core",
        "runner": "invocation",
        "inputs": {
            "bundle": dfx["bundle"],
            "chain": dfx["chain"],
            "executor_cfg": dfx["executor_cfg"],
            "invocation": inv_env,
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32(f"b-argtypes-j-{tag}")},
        },
    }


def run(case: dict[str, Any]) -> tuple[str, str | None]:
    return bss.execute_security_case(copy.deepcopy(case))


def reproduce_release_rows() -> dict[str, tuple[str, str | None]]:
    """Sanity: rebuilding the two release rows with this builder reproduces their pinned outcomes."""
    out = {}
    out["uint53-refuse"] = run(build_case("repro-u53", {"page": {"prefix": "1"}}, {"page": {"eq": "10"}}, {"folder": "Invoices", "page": 10}))
    out["string-admit"] = run(build_case("repro-str", {"folder": {"prefix": "Inv"}}, {"folder": {"eq": "Invoices"}}, {"folder": "Invoices", "page": 10}))
    return out


if __name__ == "__main__":
    print(json.dumps(reproduce_release_rows()))
