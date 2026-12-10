"""Shared helpers for slice E (draft.24 cold pre-rc1, white-box) PoCs.

Run every PoC from the repo root with the pinned venv python:
    <venv-python> -P -s -B audit-artifacts/draft24-cold-pre-rc1/work/E-grants-journal-contracts/poc_<slug>.py

Contract (SHARED.md evidence standard): the last line printed is exactly one
`RESULT: CONFIRMED <reason>` or `RESULT: NOT-CONFIRMED <reason>`; exit 0 / 1 / 2.
"""
from __future__ import annotations

import copy
import json
import os
import re
import sys
import traceback
from typing import Any, Callable

REPO = os.getcwd()
if not os.path.isfile(os.path.join(REPO, "spec", "SPEC-06-grants-and-delegation.md")):
    print("RESULT: NOT-CONFIRMED run from the repo root (spec/SPEC-06 not found in cwd)")
    sys.exit(2)
TOOLS = os.path.join(REPO, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

_SC_CACHE: dict[str, Any] | None = None


def read(rel: str) -> str:
    with open(os.path.join(REPO, rel), encoding="utf-8") as fh:
        return fh.read()


def line_of(rel: str, needle: str) -> int:
    """1-based line number of the first line containing `needle` (exact substring); -1 if absent."""
    for i, ln in enumerate(read(rel).splitlines(), 1):
        if needle in ln:
            return i
    return -1


def quote(rel: str, needle: str) -> bool:
    ln = line_of(rel, needle)
    if ln < 0:
        print(f"  [ABSENT] {rel}: {needle!r}")
        return False
    print(f"  {rel}:{ln}: ...{needle}...")
    return True


def security_cases() -> dict[str, Any]:
    global _SC_CACHE
    if _SC_CACHE is None:
        _SC_CACHE = {}
        for _f in ("security-conformance-01-wire-identity-origin.json", "security-conformance-02-logs-contracts-spv.json", "security-conformance-03-grants-sessions-modules.json"):
            d = json.loads(read("vectors/" + _f))
            _SC_CACHE.update({c["id"]: c for c in d["cases"]})
    return _SC_CACHE


def ref_modules():
    """Import the reference once (build_security_suite, build_refusal_matrix, speclint pre-imported per SHARED.md)."""
    import build_security_suite as bss  # noqa: E402
    import build_refusal_matrix as rm  # noqa: E402
    import seallink_ref as sl  # noqa: E402
    import seallink_verifier as sv  # noqa: E402
    try:
        import speclint  # noqa: F401,E402
    except Exception:
        pass
    return bss, rm, sl, sv


def make_case(cid: str, runner: str, inputs: dict[str, Any], expected_verdict: str = "ADMIT",
              expected_refusal: str | None = None, module: str = "core") -> dict[str, Any]:
    """Build a security case exactly like tools/build_security_suite.py add() does (same rm.normalize_chain_fixture
    physical-coherence pass on the top-level chain and on every step chain), so freshly built fixtures are as
    well-formed as the published ones."""
    _, rm, _, _ = ref_modules()
    clean = rm._strip_private(copy.deepcopy(inputs))
    is_admit = str(expected_verdict).startswith("ADMIT") or str(expected_verdict) == "UNCERTAIN"
    want_w = is_admit or (expected_refusal not in ("CHAIN_TX_CONSTRUCTION", "GRANT_ROW_INVALID", "SEAL_UNAVAILABLE"))
    if isinstance(clean.get("chain"), dict):
        rm.normalize_chain_fixture(clean["chain"], wire_context=clean, upgrade_witness_w=want_w,
                                   strip_bare_opreturn=is_admit, preserve_blocks_integrity=False)
    for lk in ("steps", "pre_restart_steps", "post_restart_steps"):
        for st in clean.get(lk, []) or []:
            if isinstance(st, dict) and isinstance(st.get("chain"), dict):
                sv_ = str(st.get("want_verdict") or "ADMIT")
                st_pos = is_admit and (sv_.startswith("ADMIT") or sv_ == "UNCERTAIN")
                rm.normalize_chain_fixture(st["chain"], wire_context=clean, upgrade_witness_w=want_w,
                                           strip_bare_opreturn=st_pos, preserve_blocks_integrity=False)
    return {"id": cid, "runner": runner, "module": module, "rules": [], "note": "", "inputs": clean,
            "expected_verdict": expected_verdict, "expected_refusal": expected_refusal}


def agent_session_fixture(grant_quotas: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Re-create the published d24-fix12-f42-12a fixture (tools/build_draft24_suite.py:1786-1806): contract-bound
    agent/session grant on station:id/station-a:slot1 whose disclosed clause caps duration 100 s and starts 2.
    `grant_quotas` optionally replaces the GRANT capability's quotas (must still narrow the clause)."""
    _, rm, sl, _ = ref_modules()
    h32 = rm._h32
    fx = rm._contract_fx()
    cfg = fx["bundle"]["contract"]["config_sha256"]
    fx["executor_cfg"]["runtime_config_sha256"] = cfg
    clause_cap = {
        "action": "agent/session",
        "quotas": [
            {"kind": "seallink/duration", "max": "100", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": "term"},
            {"kind": "seallink/count", "max": "2", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"},
        ],
        "target": "station:id/station-a:slot1",
    }
    cl_obj = {"machine_terms": {"capabilities": [clause_cap]}, "text": "Agent session budget"}
    cl_salt = h32("d24-f42-salt")
    c_obj = copy.deepcopy(fx["bundle"]["contract"])
    c_obj["config_sha256"] = cfg
    c_obj["clause_commitments"] = [sl.clause_commit(cl_salt, cl_obj)]
    c_obj["machine_clause_indices"] = [0]
    c_id = sl.object_id(c_obj)
    a1 = sl.sign_envelope({**fx["bundle"]["contract_assents"][0]["payload"], "nonce": h32("d24-c42-a1"), "target_id": c_id}, [fx["_keys"]["alice_gr"]["sk"]])
    a2 = sl.sign_envelope({**fx["bundle"]["contract_assents"][1]["payload"], "nonce": h32("d24-c42-a2"), "target_id": c_id}, [fx["_keys"]["agent_req"]["sk"]])
    fx["bundle"]["contract"] = c_obj
    fx["bundle"]["contract_assents"] = [a1, a2]
    fx["bundle"]["disclosed_clauses"] = {"0": {"clause": cl_obj, "salt_hex": cl_salt}}
    rm.attach_assent_anchors(fx["chain"], fx["bundle"], [a1, a2], anchor_height=749500, tag="d24-c42")
    grant_cap = copy.deepcopy(clause_cap)
    if grant_quotas is not None:
        grant_cap["quotas"] = copy.deepcopy(grant_quotas)
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = [grant_cap]
    gp["contract_id"] = c_id
    rm._reanchor_grant(fx, gp)
    fx["_cfg"] = cfg
    fx["_grant_cap"] = grant_cap
    return fx


def agent_session_steps(fx: dict[str, Any], specs: list[tuple[str, dict[str, Any], str, str | None]], tag: str) -> list[dict[str, Any]]:
    """specs = [(label, arguments_without_config_sha256, want_verdict, want_refusal)] -> multi_step_journal invocation steps."""
    _, rm, sl, _ = ref_modules()
    base = fx["invocation"]["payload"]
    out = []
    for i, (lbl, args, wv, wr) in enumerate(specs):
        inv = sl.sign_envelope(
            {**base, "action": "agent/session", "arguments": {"config_sha256": fx["_cfg"], **args},
             "nonce": rm._h32(f"{tag}-n{i}-{lbl}"), "target": "station:id/station-a:slot1"},
            [fx["_keys"]["agent_req"]["sk"]],
        )
        st = {"bundle": fx["bundle"], "chain": copy.deepcopy(fx["chain"]), "executor_cfg": fx["executor_cfg"],
              "invocation": inv, "kind": "invocation", "label": lbl, "want_verdict": wv}
        if wr:
            st["want_refusal"] = wr
        out.append(st)
    return out


def run_case(case: dict[str, Any]) -> tuple[str, str | None]:
    bss, _, _, _ = ref_modules()
    try:
        return bss.execute_security_case(copy.deepcopy(case))
    except Exception as exc:  # pragma: no cover - diagnostic only
        return "EXCEPTION", f"{type(exc).__name__}: {exc}"


def finish(confirmed: bool, reason: str) -> None:
    print(f"RESULT: {'CONFIRMED' if confirmed else 'NOT-CONFIRMED'} {reason}")
    sys.exit(0 if confirmed else 1)


def run(main: Callable[[], None]) -> None:
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        traceback.print_exc()
        print("RESULT: NOT-CONFIRMED error while running the PoC (see traceback)")
        sys.exit(2)
