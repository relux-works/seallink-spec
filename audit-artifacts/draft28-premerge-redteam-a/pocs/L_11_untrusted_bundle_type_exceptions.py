#!/usr/bin/env python3
"""L-11 (S5 journal/invocation entrypoints) -- wrong JSON types in untrusted presentation data escape as Python exceptions.

ID:        L-11
Class:     I (reference implementation; the spec requires a refusal tuple)
Severity:  LOW (availability / determinism only: fail-closed, zero journal writes, no admission)

Claim
-----
SL-ARCH-002 requires every verification to produce a deterministic (verdict, refusal_code, effects) tuple.
The presentation bundle that travels with an invocation or session-open is explicitly untrusted and unsigned
(SPEC-06:65), and the per-use bearer request / migration evidence carry presented manifests.  Several S5
public entrypoints dereference those containers without type checks, so a remote, unauthenticated sender
gets an uncaught Python exception instead of a refusal:
  A. `admit_and_reserve` / `verify_invocation`: `bundle["grants"] = 0` -> TypeError at
     tools/seallink_verifier.py:20014 (`for g in bundle.get("grants", [])`), before any authentication.
     (`bundle["manifests"]` is type-checked at :20042 -> WIRE_JSON, `bundle["grants"]` is not.)
  B. `verify_session_open` (name-mode recipient): `bundle["manifests"] = ["a"]` -> ValueError at :19792
     (`dict(bundle.get("manifests") or {})` inside `_verify_named_recipient_auth`), before the open signature is
     checked.  `admit_and_reserve` validates the same field first; `verify_session_open` does not.
  C. `verify_bearer_session` (and `verify_migration`): `presented_manifests = 7` -> TypeError at :5936
     (`if target_h in presented_manifests`).
In all three the decision overlay is discarded, so no journal entry is written; the cost is a crashed request
handler (or process, if the host does not catch exceptions) and a non-deterministic outcome (other
implementations return a refusal code).  Paired controls show the same code paths return refusal tuples for
other malformed-but-handled values.

Spec anchors
------------
spec/SPEC-00-architecture.md:50          (SL-ARCH-002: every verification yields the deterministic 3-tuple)
spec/SPEC-06-grants-and-delegation.md:65 (untrusted presentation bundle carrying grants[], manifests, ...)
spec/SPEC-06-grants-and-delegation.md:194 (bearer per-use requests are unsigned)

Code anchors
------------
tools/seallink_verifier.py:20012-20016  (admit_and_reserve: dict(bundle); iterate bundle.get("grants"))
tools/seallink_verifier.py:20040-20044  (admit_and_reserve: manifests type check that verify_session_open lacks)
tools/seallink_verifier.py:19792        (_verify_named_recipient_auth: dict(bundle.get("manifests") or {}))
tools/seallink_verifier.py:5936-5939    (resolve_manifest: membership test on presented_manifests)

Minimal fix
-----------
Validate the shape of untrusted containers at each entrypoint before use (bundle is a dict; grants is a list
of objects; manifests is a dict) and map violations to WIRE_JSON / WIRE_MEMBER, or wrap each public
entrypoint so that any unexpected exception becomes a fixed refusal with zero writes.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "L-11"
G = bss.GENESIS_MAIN
CASES = {c["id"]: c for c in json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text(encoding="utf-8"))["cases"]}


def verifier(modules):
    return sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True,
                            enabled_modules=modules)


def outcome(call):
    """Return ('tuple', verdict, code) for a refusal tuple or ('exception', type, message)."""
    try:
        res = call()
    except Exception as exc:  # the defect under test
        return ("exception", type(exc).__name__, str(exc)[:80])
    return ("tuple", res.verdict, res.refusal_code)


def scenario_invocation(grants_value):
    case = CASES["bnd-inv-now-eq-iat-and-settle-eq-0-admit"]
    inp = copy.deepcopy(case["inputs"])
    v = verifier(None)
    j = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=("main", G), enabled_modules=v.enabled_modules)
    bundle = copy.deepcopy(inp["bundle"])
    if grants_value != "unchanged":
        bundle["grants"] = grants_value
    before = (len(j.entries), j.commitment, len(j.closures))
    out = outcome(lambda: v.admit_and_reserve(inp["invocation"], bundle, sv.ChainView(inp["chain"]), j, inp["executor_cfg"],
                                              actual_message_meta=inp.get("actual_message_meta")))
    return out, before == (len(j.entries), j.commitment, len(j.closures))


def scenario_session_open(manifests_value):
    case = CASES["d19-dec8c-bearer-session-opener-auth-seal-spent-refuse"]
    inp = copy.deepcopy(case["inputs"])
    step = inp["steps"][0]  # name-mode recipient open, ADMIT in the vector
    v = verifier(["core", "bearer-sessions"])
    j = sv.FencedJournal.from_dict(inp.get("journal", {"journal_id": "11" * 32}), default_chain_scope=("main", G),
                                   enabled_modules=v.enabled_modules)
    bundle = copy.deepcopy(step["bundle"])
    if manifests_value != "unchanged":
        bundle["manifests"] = manifests_value
    before = (len(j.entries), j.commitment, len(j.closures))
    out = outcome(lambda: v.verify_session_open(step["session_open"], bundle, sv.ChainView(step["chain"]), j, inp["executor_cfg"],
                                                bearer_token=step.get("bearer_token")))
    return out, before == (len(j.entries), j.commitment, len(j.closures))


def scenario_bearer(manifests_value):
    case = CASES["d17-mut-bearer-session-nbh-eq-recent-admit"]
    inp = copy.deepcopy(case["inputs"])
    v = verifier(["core", "bearer-sessions"])
    j = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=("main", G), enabled_modules=v.enabled_modules)
    before = (len(j.entries), j.commitment, len(j.closures))
    out = outcome(lambda: v.verify_bearer_session(
        inp["token"], inp["slot_binding"], sv.ChainView(inp["chain"]), j, grant_env=inp.get("grant_env"),
        presented_manifests=manifests_value, action=inp.get("action"), target=inp.get("target"),
        arguments=inp.get("arguments"), actual_message_meta=inp.get("actual_message_meta"),
        executor_cfg=inp.get("executor_cfg")))
    return out, before == (len(j.entries), j.commitment, len(j.closures))


def main() -> int:
    results = {
        "A_defect_grants_int": scenario_invocation(0),
        "A_control_grants_obj": scenario_invocation({}),
        "A_control_grants_list_int": scenario_invocation([1]),
        "A_control_unchanged": scenario_invocation("unchanged"),
        "B_defect_manifests_list": scenario_session_open(["a"]),
        "B_control_manifests_obj": scenario_session_open({"x": {"y": 1}}),
        "B_control_unchanged": scenario_session_open("unchanged"),
        "C_defect_manifests_int": scenario_bearer(7),
        "C_control_manifests_list": scenario_bearer(["x"]),
        "C_control_manifests_obj": scenario_bearer({}),
    }
    for k, (out, zero) in results.items():
        print(f"{k:28s} -> {out}  zero_writes={zero}")
    defect_ok = (
        results["A_defect_grants_int"][0][:2] == ("exception", "TypeError")
        and results["B_defect_manifests_list"][0][:2] == ("exception", "ValueError")
        and results["C_defect_manifests_int"][0][:2] == ("exception", "TypeError")
        and all(results[k][1] for k in ("A_defect_grants_int", "B_defect_manifests_list", "C_defect_manifests_int"))
    )
    control_ok = (
        results["A_control_grants_obj"][0][0] == "tuple" and results["A_control_grants_obj"][0][1] == "REFUSE"
        and results["A_control_grants_list_int"][0][0] == "tuple" and results["A_control_grants_list_int"][0][1] == "REFUSE"
        and results["A_control_unchanged"][0][:2] == ("tuple", "ADMIT")
        and results["B_control_manifests_obj"][0][0] == "tuple"
        and results["B_control_unchanged"][0][:2] == ("tuple", "ADMIT")
        and results["C_control_manifests_list"][0][0] == "tuple"
        and results["C_control_manifests_obj"][0][:2] == ("tuple", "ADMIT")
    )
    print(f"defect_asserted={defect_ok} control_asserted={control_ok}")
    if defect_ok and control_ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
