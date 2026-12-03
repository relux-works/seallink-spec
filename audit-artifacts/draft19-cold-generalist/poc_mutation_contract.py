#!/usr/bin/env python3
"""Inspect the oracle callback and compare effective threshold sources with the tagged floor."""
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    mutator = (ROOT / "tools/mutation_audit.py").read_text()
    lint = (ROOT / "tools/speclint.py").read_text()
    docs = json.loads((ROOT / "conformance/floor.json").read_bytes())
    values = {node.value for node in ast.walk(ast.parse(mutator))
              if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    assert "mutation_min_sites" in values and "mutation_min_kill_pct" not in values
    assert "sp.execute_traces_and_matrix(preloaded_vectors" in mutator
    oracle = next(node for node in ast.parse(lint).body if getattr(node, "name", "") == "execute_traces_and_matrix")
    calls = {ast.unparse(node.func) for node in ast.walk(oracle) if isinstance(node, ast.Call)}
    assert "sec.run_verifier_mutation_tests" in calls
    print("Outer vectors-only oracle reaches execute_traces_and_matrix and its built-in Python mutation checks.")
    print("floor.json vectors_only.verifier:", docs["mutation_min_kill_pct"]["vectors_only"]["verifier"])
    print("Mutator reads mutation_min_sites from the file. Percent acceptance comes from its CLI.")
    print("This checks oracle composition and configuration wiring. It does not measure an alternative kill count.")


if __name__ == "__main__":
    main()
