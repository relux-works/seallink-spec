"""Shared helpers for surface-W Phase-2 PoCs (draft.27 cold red-team).

Read-only reuse of the repository's own fixture builders (tools/build_*.py) to
produce validly signed, schema-valid inputs; every verdict is obtained from the
UNMODIFIED reference verifier through the shared harness (_harness.run).
Nothing in the repository is written.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import sys
from types import SimpleNamespace
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
POCS = os.path.dirname(HERE)
if POCS not in sys.path:
    sys.path.insert(0, POCS)

import _harness as H  # noqa: E402

sl, sv, bss = H.sl, H.sv, H.bss
REPO = H.REPO

import build_refusal_matrix as rm  # noqa: E402  (read-only fixture builders)
import build_draft27_suite as bd27  # noqa: E402  (read-only: _iss_digest)


def strip(o: Any) -> Any:
    return rm._strip_private(o)


def case(runner: str, inputs: dict[str, Any], module: str | None = None, *, normalize: bool = False) -> dict[str, Any]:
    """Wrap inputs as a security case; `normalize` replays the suite builder's fixture plumbing
    (build_security_suite.add: physical chain normalisation + shorthand journal materialisation)."""
    inp = strip(copy.deepcopy(inputs))
    if normalize:
        if isinstance(inp.get("chain"), dict):
            rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=True)
        j_seed = inp.get("journal")
        if isinstance(j_seed, dict) and isinstance(j_seed.get("initial_entries"), list) and j_seed["initial_entries"]:
            if any(isinstance(e, dict) and e.get("type") != "seallink-journal-entry/1" for e in j_seed["initial_entries"]):
                cs = j_seed.get("chain_scope") or ["main", rm.GENESIS_MAIN]
                j_tmp = sv.FencedJournal(j_seed["journal_id"], chain_scope=(str(cs[0]), str(cs[1])))
                for e in j_seed["initial_entries"]:
                    j_tmp.append(e["kind"], e["body"], check_external_witness=False)
                j_seed["initial_entries"] = copy.deepcopy(j_tmp.entries)
    c = {"runner": runner, "inputs": inp}
    if module is not None:
        c["module"] = module
    return c


# ---------------------------------------------------------------------------
# Depth-1 invocation fixture (mail host, alice issuer, agent recipient)
# ---------------------------------------------------------------------------
def depth1_inv(caps: list[dict[str, Any]], action: str, arguments: dict[str, Any], *,
               raw_body: bytes | None = None, meta: dict[str, Any] | None = None,
               nonce_tag: str = "w-d1", local_profiles: dict[str, Any] | None = None) -> dict[str, Any]:
    """Re-signed depth-1 grant with `caps` + re-signed invocation (same recipe as build_draft20_suite 4.12).
    `local_profiles` = executor-LOCAL action_profiles (verifier configuration, never presenter input)."""
    fx = rm._base_invocation_fixture()
    if local_profiles:
        fx["executor_cfg"]["action_profiles"] = copy.deepcopy(local_profiles)
        fx["executor_cfg"]["actions"] = list(fx["executor_cfg"].get("actions", [])) + sorted(local_profiles)
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = copy.deepcopy(caps)
    rm._reanchor_grant(fx, gp)
    ip = copy.deepcopy(fx["invocation"]["payload"])
    ip["action"] = action
    ip["arguments"] = copy.deepcopy(arguments)
    ip["nonce"] = rm._h32(nonce_tag)
    fx["invocation"] = sl.sign_envelope(ip, [fx["_keys"]["agent_req"]["sk"]])
    fx["actual_message_meta"] = {} if meta is None else copy.deepcopy(meta)
    if meta is None:
        fx.pop("actual_message_meta", None)
    if raw_body is not None:
        fx["raw_body_hex"] = raw_body.hex()
    return case("invocation", fx, normalize=True)


# ---------------------------------------------------------------------------
# Depth-2 invocation fixture for a LOCAL (unregistered) action
# (verbatim recipe of build_draft27_suite._mk_sbug001_inv, parameterised)
# ---------------------------------------------------------------------------
PAGED_READ = "org.example/paged-read"


def paged_read_profile(arg_types: dict[str, str] | None = None) -> dict[str, Any]:
    return {
        "allowed_where_predicates": {"folder": ["eq", "prefix"], "page": ["eq", "in", "prefix", "range", "suffix"]},
        "allows_bearer_session": False,
        "allows_executor_ref": False,
        "arg_types": {"folder": "string", "page": "uint53"} if arg_types is None else arg_types,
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


def depth2_local(parent_where: dict[str, Any], child_where: dict[str, Any], arguments: dict[str, Any], *,
                 profile: dict[str, Any] | None = None, tag: str = "w01") -> dict[str, Any]:
    dfx = rm._delegation_fx()
    act_name = PAGED_READ
    tgt_s = dfx["invocation"]["payload"]["target"]
    q_cnt = {"kind": "seallink/count", "max": "5", "resource": tgt_s, "unit": "calls", "window": "term"}
    dfx["executor_cfg"] = {
        **dfx["executor_cfg"],
        "action_profiles": {act_name: profile if profile is not None else paged_read_profile()},
        "actions": [act_name],
    }
    rg_p = copy.deepcopy(dfx["bundle"]["grants"][0]["payload"])
    rg_p["capabilities"] = [{"action": act_name, "quotas": [{**q_cnt, "max": "10"}], "target": tgt_s, "where": copy.deepcopy(parent_where)}]
    rg_p["delegate"]["pools"] = [{**q_cnt, "max": "10"}]
    rg_p["delegate"]["groups"][0]["template"]["capabilities"] = [
        {"action": act_name, "quotas": [copy.deepcopy(q_cnt)], "target": tgt_s, "where": copy.deepcopy(parent_where)}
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
    opr_r = sl.encode_opreturn(0x01, bd27._iss_digest(rg_env)).hex()
    opr_c = sl.encode_opreturn(0x01, bd27._iss_digest(cg_env)).hex()
    dfx["chain"]["txs"][itx_r].pop("opreturn_hex", None)
    dfx["chain"]["txs"][itx_r]["outputs"]["0"] = {"script_pubkey_hex": opr_r, "value_sat": 0}
    dfx["chain"]["txs"][itx_c].pop("opreturn_hex", None)
    dfx["chain"]["txs"][itx_c]["outputs"]["0"] = {"script_pubkey_hex": opr_c, "value_sat": 0}
    inv_p = copy.deepcopy(dfx["invocation"]["payload"])
    inv_p["action"] = act_name
    inv_p["arguments"] = copy.deepcopy(arguments)
    inv_p["nonce"] = rm._h32(f"{tag}-n")
    inv_p["proof_path"] = [{"grant_id": rg_id, "issuance_txid": itx_r}, {"grant_id": cg_id, "issuance_txid": itx_c}]
    inv_env = sl.sign_envelope(inv_p, [dfx["_keys"]["agent_req"]["sk"]])
    dfx["bundle"]["grants"] = [rg_env, cg_env]
    return case("invocation", {
        "bundle": dfx["bundle"],
        "chain": dfx["chain"],
        "executor_cfg": dfx["executor_cfg"],
        "invocation": inv_env,
        "journal": {"chain_scope": ["main", rm.GENESIS_MAIN], "journal_id": rm._h32(f"{tag}-j")},
    })


# ---------------------------------------------------------------------------
# Spec-literal model of registry/constraints.json (machine-readable rules)
# ---------------------------------------------------------------------------
_U64 = re.compile(r"0|[1-9][0-9]{0,19}")


def _is_canonical_uint64_str(s: Any) -> bool:
    return isinstance(s, str) and bool(_U64.fullmatch(s)) and int(s) <= 2**64 - 1


class RegistryModel:
    """Evaluates registry/constraints.json `match_rule` / `narrowing_rule` strings LITERALLY.

    The only transliteration is math notation `2^53-1` -> `(2**53-1)` (Python `^` is XOR).
    No schema-type information is consulted, because the registry rules take none.
    """

    def __init__(self) -> None:
        with open(os.path.join(REPO, "registry", "constraints.json"), encoding="utf-8") as f:
            self.reg = json.load(f)
        self.rules = {p["op"]: p for p in self.reg["predicates"]}

    @staticmethod
    def _tx(expr: str) -> str:
        return expr.replace("2^53-1", "(2**53-1)").replace("2^64-1", "(2**64-1)")

    def _ns(self, **kw: Any) -> dict[str, Any]:
        # Passed as eval *globals* (generator expressions in the registry text only see globals).
        ns = {
            "__builtins__": {},
            "isinstance": isinstance, "str": str, "bool": bool, "int": int, "type": type,
            "all": all, "any": any, "set": set,
            "is_canonical_uint64_str": _is_canonical_uint64_str,
            "SHA256": lambda b: hashlib.sha256(b).digest(),
        }
        ns.update(kw)
        return ns

    @staticmethod
    def _pred(p: dict[str, Any]) -> SimpleNamespace:
        op, val = next(iter(p.items()))
        o = SimpleNamespace(op=op, operand=val)
        if op == "range":
            o.min, o.max = val[0], val[1]
        return o

    def match(self, pred: dict[str, Any], arg: Any) -> bool:
        op, val = next(iter(pred.items()))
        expr = self._tx(self.rules[op]["match_rule"])
        kw: dict[str, Any] = {"arg": arg, "operand": val}
        if op == "range":
            kw.update({"min": val[0], "max": val[1]})
        return bool(eval(expr, self._ns(**kw)))  # noqa: S307 (literal registry text)

    def narrows(self, child: dict[str, Any], parent: dict[str, Any]) -> bool:
        pop = next(iter(parent))
        expr = self._tx(self.rules[pop]["narrowing_rule"])
        return bool(eval(expr, self._ns(child=self._pred(child), parent=self._pred(parent))))  # noqa: S307

    def capability_narrows(self, ccap: dict[str, Any], pcap: dict[str, Any]) -> bool:
        if ccap.get("action") != pcap.get("action") or ccap.get("target") != pcap.get("target"):
            return False
        for k, pp in pcap.get("where", {}).items():
            cp = ccap.get("where", {}).get(k)
            if cp is None or not self.narrows(cp, pp):
                return False
        return True

    def where_matches(self, cap: dict[str, Any], args: dict[str, Any]) -> bool:
        return all(k in args and self.match(p, args[k]) for k, p in cap.get("where", {}).items())


def grants_of(c: dict[str, Any]) -> list[dict[str, Any]]:
    return [g["payload"] for g in c["inputs"]["bundle"]["grants"]]


# ---------------------------------------------------------------------------
# Re-anchoring helpers (fixture plumbing for re-signed grants)
# ---------------------------------------------------------------------------
def issuance_opreturn_hex(grant_env: dict[str, Any]) -> str:
    import build_draft16_suite as bd16  # read-only: _issuance_digest (includes contract_id when present)
    return sl.encode_opreturn(0x01, bd16._issuance_digest(grant_env)).hex()


def set_issuance_opreturn(chain: dict[str, Any], itx: str, grant_env: dict[str, Any]) -> None:
    """Point the issuance tx `itx` at `grant_env` (bare opreturn_hex or materialised OP_RETURN output)."""
    opr = issuance_opreturn_hex(grant_env)
    tx = chain["txs"][itx]
    if "opreturn_hex" in tx:
        tx["opreturn_hex"] = opr
        return
    for o in tx.get("outputs", {}).values():
        if isinstance(o, dict) and str(o.get("script_pubkey_hex", "")).startswith("6a"):
            o["script_pubkey_hex"] = opr
            return
    raise KeyError(f"no OP_RETURN output on issuance tx {itx}")


def local_mailbox_profile(arg_types: dict[str, str] | None = None) -> dict[str, Any]:
    """Executor-local extension action on the base fixture's mailbox target (ActionProfileOverride)."""
    p: dict[str, Any] = {
        "allows_bearer_session": False, "allows_executor_ref": False, "discloses_data": False,
        "external_mutation": False, "guardian_event_class": "routine_read", "mechanical": True,
        "quota_consuming": False, "require_seal": True, "required_quotas": [], "risk_class": 1,
        "target_authority": "mailbox_owner",
        "target_pattern": "^mailbox:([a-z0-9][a-z0-9./_-]{0,254}):([a-z0-9][a-z0-9._-]{0,63})$",
    }
    if arg_types is not None:
        p["arg_types"] = arg_types
    return p
