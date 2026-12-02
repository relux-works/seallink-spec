#!/usr/bin/env python3
"""PoC 03 (MEDIUM): False Assurances in CI Conformance Tooling (`mutation_audit.py` & `speclint.py`).

Demonstrates against unmodified draft.18 tooling (commit 4522c4ba) WITHOUT modifying repo files:
  1. `tools/mutation_audit.py` `--mode logic --strict-semantic` claims a 100.0% kill bar
     (`466/466` on `seallink_verifier.py`), yet `_is_null_or_type_guard` (L107-122) and
     `_is_short_circuit_guard_operand` (L125-139) silently skip:
       - 79.4% (656/826) of pre-`self_test` `If`-test `BoolOp`s in `tools/seallink_verifier.py`
       - Because EVERY `in` / `not in` membership test and EVERY bare `Name` / `Attribute` / `Subscript`
         LHS boolean flag (e.g. `self.require_observation_bracket`, `alg in sl.FIDO2_ALGS`) is
         misclassified as a Python "short-circuit / null-type safety guard".
  2. Real security-critical boolean connective mutants silently omitted by `mutation_audit.py`
     SURVIVE the entire `tools/speclint.py --require-jsonschema` conformance suite (`PASS: 0 errors`):
       - `tools/seallink_verifier.py:2123`: `if self.require_observation_bracket or c.get("observation_bracket") is not None:`
         Mutating `or -> and` disables explicit `observation_bracket` verification whenever
         `require_observation_bracket=False`, yet survives 100% of `self_test()` + `speclint.py`!
       - `tools/seallink_verifier.py:10494`: `if expected_policy.get("alg") in sl.FIDO2_ALGS or sig_pol.get("alg") in sl.FIDO2_ALGS:`
         Mutating `or -> and` skips FIDO2 `expected_rp_id` + `expected_hosts` enforcement when
         only one side carries a FIDO2 `alg`, yet survives 100% of `self_test()` + `speclint.py`!
  3. `tools/speclint.py:1587-1592` (`D18-B12` closed runner-input check) is 100% VACUOUS:
     it checks `if def_k.endswith("Inputs")` across `schemas/runner-contract.schema.json#/$defs`,
     where ZERO `$defs` keys end with `"Inputs"` (0 iterations executed).
"""

from __future__ import annotations

import ast
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import mutation_audit as ma


def run_in_memory_speclint_mutant(target_ln: int) -> tuple[int, str]:
    script = """
import ast, pathlib, sys, types
sys.path.insert(0, sys.argv[1])
target_ln = int(sys.argv[2])
path = pathlib.Path(sys.argv[1]) / "seallink_verifier.py"
src = path.read_text(encoding="utf-8")
tree = ast.parse(src)
mutated = False
for node in ast.walk(tree):
    if isinstance(node, ast.If) and isinstance(node.test, ast.BoolOp) and (node.lineno == target_ln or node.test.lineno == target_ln):
        node.test.op = ast.Or() if isinstance(node.test.op, ast.And) else ast.And()
        mutated = True
        break
assert mutated, f"Failed to mutate L{target_ln}"
ast.fix_missing_locations(tree)
mod = types.ModuleType("seallink_verifier")
mod.__file__ = str(path)
sys.modules["seallink_verifier"] = mod
exec(compile(tree, str(path), "exec"), mod.__dict__)
mod.self_test()
import speclint
sys.argv = ["speclint.py", "--require-jsonschema"]
rc = speclint.main()
sys.exit(0 if rc == 0 else 2)
"""
    r = subprocess.run([sys.executable, "-c", script, str(ROOT / "tools"), str(target_ln)], capture_output=True, text=True)
    lines = [ln for ln in (r.stdout + "\n" + r.stderr).splitlines() if ln.strip()]
    return r.returncode, (lines[-1] if lines else "")


def run_poc() -> None:
    print("=== 1. Measure `mutation_audit.py --mode logic` silent exclusion rate ===")
    v_path = (ROOT / "tools" / "seallink_verifier.py").resolve()
    v_src = v_path.read_text(encoding="utf-8")
    v_tree = ast.parse(v_src)
    st_start = next(n.lineno for n in ast.walk(v_tree) if isinstance(n, ast.FunctionDef) and n.name == "self_test")

    total_if_bool = 0
    skipped_if_bool = 0
    for node in ast.walk(v_tree):
        if isinstance(node, ast.If) and node.lineno < st_start and isinstance(node.test, ast.BoolOp):
            total_if_bool += 1
            bo = node.test
            if (
                ma._is_short_circuit_guard_operand(bo.values[0])
                or ma._is_null_or_type_guard(bo.values[0])
                or ma._is_null_or_type_guard(bo.values[1])
            ):
                skipped_if_bool += 1
    pct = 100.0 * skipped_if_bool / total_if_bool
    print(f"tools/seallink_verifier.py (pre-self_test) If-test BoolOps: {skipped_if_bool}/{total_if_bool} skipped ({pct:.1f}%)")
    assert skipped_if_bool == 656 and total_if_bool == 826

    logic_sites = ma.enumerate_sites(v_path, mode="logic", target_key="verifier")
    logic_lines = {s["line"] for s in logic_sites}
    print(f"mutation_audit.py enumerated verifier logic sites: {len(logic_sites)}")

    print("\n=== 2. Confirm surviving security mutants omitted by `mutation_audit.py --mode logic` ===")
    for target_ln, desc in (
        (2123, "check_chain_observation: explicit observation_bracket check (`or -> and`)"),
        (10494, "verify_statement: FIDO2 expected_rp_id / expected_hosts gate (`or -> and`)"),
    ):
        assert target_ln not in logic_lines, f"Expected L{target_ln} to be omitted by mutation_audit logic mode!"
        rc, tail = run_in_memory_speclint_mutant(target_ln)
        print(f"L{target_ln} [{desc}]: in_mutation_audit={target_ln in logic_lines}, full_speclint_rc={rc} | {tail}")
        assert rc == 0, f"Expected L{target_ln} mutant to survive full speclint.py, got rc={rc} ({tail})"

    print("\n=== 3. Confirm vacuous D18-B12 lint loop in tools/speclint.py:1587-1592 ===")
    rc_schema = json.loads((ROOT / "schemas" / "runner-contract.schema.json").read_text(encoding="utf-8"))
    matching_defs = [k for k in rc_schema.get("$defs", {}) if k.endswith("Inputs")]
    print(f"schemas/runner-contract.schema.json $defs total={len(rc_schema.get('$defs', {}))}, ending with 'Inputs'={matching_defs}")
    assert matching_defs == []

    print("\nPOC 03 CONFIRMED: mutation_audit logic blind spot (2 surviving security mutants) & vacuous speclint D18-B12 check reproduced!")


if __name__ == "__main__":
    run_poc()
