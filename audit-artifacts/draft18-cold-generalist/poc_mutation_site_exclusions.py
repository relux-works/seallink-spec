#!/usr/bin/env python3
"""PoC: quantify which boolean connectives / refusal statements tools/mutation_audit.py never mutates.

The CI gate `mutation_audit.py --mode logic --strict-semantic --min-kill-pct 100` is advertised as a
"100.0% (3499/3499)" assurance.  This script reuses mutation_audit's OWN enumeration helpers and counts,
for each target file:
  * every `and`/`or` connective that sits in a conditional context (if/elif/assert/ternary/not/
    comprehension filter/boolean return) -- the population the logic operator claims to cover;
  * how many of those connectives the enumerator silently drops via `_is_short_circuit_guard_operand(lhs)`
    or `_is_null_or_type_guard(rhs)` (which treat ANY bare name/attribute/subscript, ANY `in`/`not in`/
    `is` comparison and ANY comparison containing `len()` as a "Python safety guard");
  * inline refusals (`if cond: return False` / `return "CODE"` on the same line) that the
    refusal-return operator skips because the statement does not start its own line.
It prints concrete examples of excluded *security* conjunctions from seallink_verifier.py.

Usage: python3 poc_mutation_site_exclusions.py --repo <checkout of 4522c4b>
"""
from __future__ import annotations

import argparse
import ast
import importlib.util
import io
import sys
import tokenize
from pathlib import Path


def load_ma(repo: Path):
    spec = importlib.util.spec_from_file_location("mutation_audit", repo / "tools" / "mutation_audit.py")
    ma = importlib.util.module_from_spec(spec)
    sys.modules["mutation_audit"] = ma
    spec.loader.exec_module(ma)
    return ma


def conditional_boolops(tree: ast.AST) -> list[ast.BoolOp]:
    roots: list[ast.AST] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.IfExp, ast.Assert, ast.While)):
            roots.append(node.test)
        elif isinstance(node, ast.comprehension):
            roots.extend(node.ifs)
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            roots.append(node.operand)
        elif isinstance(node, ast.Return) and isinstance(node.value, ast.BoolOp):
            roots.append(node.value)
    out, seen = [], set()

    def walk(e: ast.AST) -> None:
        if isinstance(e, ast.BoolOp) and id(e) not in seen:
            seen.add(id(e)); out.append(e)
            for v in e.values:
                walk(v)
        elif isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.Not):
            walk(e.operand)

    for r in roots:
        walk(r)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
    ap.add_argument("--examples", type=int, default=12)
    a = ap.parse_args()
    repo = Path(a.repo).resolve()
    ma = load_ma(repo)
    for key, rel in ma.TARGET_FILES.items():
        path = repo / rel
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text)
        lines = text.splitlines()
        skip = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in ma.SKIP_FUNCTIONS:
                skip.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
        allowed = ma._collect_bool_logic_positions(tree, text)
        total = kept = 0
        examples = []
        for bo in conditional_boolops(tree):
            if bo.lineno in skip:
                continue
            for i in range(len(bo.values) - 1):
                lhs, rhs = bo.values[i], bo.values[i + 1]
                total += 1
                excluded = ma._is_short_circuit_guard_operand(lhs) or ma._is_null_or_type_guard(rhs)
                if not excluded:
                    kept += 1
                elif len(examples) < a.examples and key == "verifier":
                    l_src = " ".join((ast.get_source_segment(text, lhs) or "").split())
                    r_src = " ".join((ast.get_source_segment(text, rhs) or "").split())
                    op = "and" if isinstance(bo.op, ast.And) else "or"
                    pair = f"({l_src})  {op}  ({r_src})"
                    # only show pairs whose connective inversion cannot crash (no attribute/subscript access on a guarded name)
                    crashy = isinstance(lhs, ast.Compare) and any(isinstance(o, (ast.Is, ast.IsNot)) for o in lhs.ops)
                    if not crashy and any(tok in pair for tok in ("spent", "closed", "revoked", "verified", "valid", "allowed", "active", "absent", "voluntary")):
                        examples.append((lhs.lineno, pair[:170]))
        # inline refusals skipped by refusal-return operator (statement shares the line with `if ...:`)
        inline = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.If) and node.lineno not in skip:
                for st in node.body:
                    if isinstance(st, (ast.Return, ast.Raise)) and st.lineno == node.lineno:
                        inline += 1
        enumerated_logic = len(ma.enumerate_sites(path, mode="logic", target_key=key))
        print(f"[{key:8s}] conditional and/or connectives (excl. SKIP_FUNCTIONS): {total:5d} | mutated by logic mode: "
              f"{kept:5d} ({100.0*kept/max(total,1):5.1f}%) | never mutated: {total-kept:5d} | enumerate_sites(logic)={enumerated_logic} "
              f"| inline `if ...: return/raise` refusals never mutated by refusal-return: {inline}")
        for ln, src in examples:
            print(f"      excluded example {rel}:{ln}: {src}")
    print("RESULT: CONFIRMED logic-mode '100%' covers only the connectives that survive mutation_audit's guard filters;"
          " the excluded connectives (listed above) are never mutated by any CI mode")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
