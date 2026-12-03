#!/usr/bin/env python3
"""Compare the declared floor, workflow dispatch, oracle call graph and saved trace provenance."""
from pathlib import Path
import ast
import json

root = Path(__file__).resolve().parents[2]
def src(p):
    return (root / p).read_text()
floor = json.loads(src("conformance/floor.json"))
mut = src("tools/mutation_audit.py")
lint = src("tools/speclint.py")
for workflow in (".github/workflows/ci.yml", ".github/workflows/release.yml"):
    cmd = [s for s in src(workflow).splitlines() if "run: python3 tools/mutation_audit.py" in s and "--vectors-only" in s]
    assert len(cmd) == 1 and "--target verifier" in cmd[0]
assert floor["mutation_min_kill_pct"]["vectors_only"]["ref"]["all"] == 24
assert '"mutation_min_kill_pct"' not in mut and '"mutation_min_kill_pct"' not in lint
print("Portable ref kill-rate floor is declared (24%); neither workflow schedules its target and the tools do not read this rate table.")
def calls(path, func):
    tree = ast.parse(src(path))
    f = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == func)
    return {ast.unparse(c.func) for c in ast.walk(f) if isinstance(c,ast.Call)}
assert "sp.execute_traces_and_matrix" in calls("tools/mutation_audit.py","_run_forked_oracle")
assert "sec.run_verifier_mutation_tests" in calls("tools/speclint.py","execute_traces_and_matrix")
assert "rm._base_invocation_fixture" in calls("tools/build_security_suite.py","run_verifier_mutation_tests")
print("Vectors-only fallback reaches the nested mutation harness, which constructs a Python-only fixture.")
obs = json.loads(src("conformance/traces-regtest/observed-traces.json"))
reg = json.loads(src("registry/opreturn-actions.json"))
used = {x["code"] for x in reg["actions"] if x.get("status") != "reserved"}
p = obs["live_opreturn_provenance"]
assert set(p) == used and len(p) == 19
print("Saved provenance:", len(p), "distinct registered opcodes;",sum(obs["live_opreturn_action_counts"].values()) if "live_opreturn_action_counts" in obs else "see trace log", "output occurrences; labels:", sorted({v["observation"] for v in p.values()}))
rc = json.loads(src("schemas/runner-contract.schema.json"))["$defs"]
for k in ["MatrixCase","SecurityCase"]:
    branches=rc[k]["allOf"]
    names=[b["if"]["properties"]["runner"]["const"] for b in branches]
    assert len(set(names))==len(names) and all(b["then"]["properties"]["inputs"]["additionalProperties"] is False for b in branches)
    print(k,len(names),"distinct runner branches, all input wrappers closed")
adrs=list((root/"decisions").glob("ADR-*.md"))
assert sorted(p.name[4:7] for p in adrs)==[f"{i:03d}" for i in range(1,39)]
print("ADR inventory: 001–038; not an assertion of semantic parity.")
