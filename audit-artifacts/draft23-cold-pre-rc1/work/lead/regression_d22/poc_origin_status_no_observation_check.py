#!/usr/bin/env python3
"""Lead PoC: the reference `Tier1Verifier.verify_origin_and_status` (tools/seallink_verifier.py:5644) never calls
`check_chain_observation`, while the normative runner contract requires it:
  - vectors/RUNNERS.md:167 (`verify_origin_and_status`): "Wire & raw-bundle 64 KiB cap -> network/genesis ->
    `check_chain_observation` -> trusted `ActorRegistrationPin` issuer check -> ...";
  - spec/SPEC-02-ledger-and-names.md:177 "Every chain-dependent decision executes inside one consistent observation",
    :183-188 tip_age cutoff -> CHAIN_TIP_STALE.
Method: for EVERY `origin_status` case in security-conformance.json (and every origin_status matrix case), build the
verifier exactly like the harness does (build_security_suite.py:67-83) and evaluate the reference's own
`check_chain_observation(ChainView(chain), risk_class=1)`. Any non-None code is a row where an implementation that
follows RUNNERS:167 must emit that observation refusal instead of the canonical row.
Also asserts the code-level fact (no call inside verify_origin_and_status).
Usage: poc_origin_status_no_observation_check.py <repo_root>
"""
import ast
import json
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(ROOT / "tools"))
import seallink_verifier as sv  # noqa: E402

src = (ROOT / "tools/seallink_verifier.py").read_text(encoding="utf-8")
tree = ast.parse(src)
fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "verify_origin_and_status")
calls = sorted({n.func.attr for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)})
has_obs = "check_chain_observation" in calls
print(f"verify_origin_and_status at tools/seallink_verifier.py:{fn.lineno}-{fn.end_lineno}; calls check_chain_observation: {has_obs}")
print(f"  (calls _check_chain_binding: {'_check_chain_binding' in calls}, _check_journal: {'_check_journal' in calls})")

GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
sec = json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))["cases"]
mat = json.loads((ROOT / "vectors/refusal-coverage-matrix.json").read_text(encoding="utf-8"))["cases"]
rows = []
for kind, cases in (("security", sec), ("matrix", mat)):
    for c in cases:
        if c.get("runner") != "origin_status":
            continue
        inp = c["inputs"]
        v = sv.Tier1Verifier(pinned_network=inp.get("pinned_network", "main"), pinned_genesis=inp.get("pinned_genesis", GEN),
                             operator_min_depth=inp.get("operator_min_depth", 1),
                             trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"), enforce_schemas=True,
                             require_jsonschema=False,
                             require_observation_bracket=inp.get("require_observation_bracket", True),
                             enabled_modules=inp.get("enabled_modules"))
        try:
            obs = v.check_chain_observation(sv.ChainView(inp["chain"]), risk_class=1)
        except Exception as e:  # noqa: BLE001
            obs = f"EXC:{type(e).__name__}"
        cid = c.get("id") or c.get("code")
        exp = (c.get("expected_verdict", "REFUSE"), c.get("expected_refusal"))
        rows.append((kind, cid, obs, exp))
n = len(rows)
flips = [r for r in rows if r[2] is not None and r[3][1] != r[2]]
print(f"origin_status cases: {n}; observation check non-None: {sum(1 for r in rows if r[2] is not None)}; rows whose canonical outcome differs: {len(flips)}")
for k, cid, obs, exp in flips:
    print(f"  {k:8s} {cid:70s} observation -> {obs:24s} canonical expected {exp}")
conf = (not has_obs) and len(flips) > 0
print(f"RESULT: {'CONFIRMED' if conf else 'NOT-CONFIRMED'} reference skips check_chain_observation in verify_origin_and_status; "
      f"{len(flips)} canonical origin_status row(s) contradict RUNNERS:167 ordering")
sys.exit(0 if conf else 1)
