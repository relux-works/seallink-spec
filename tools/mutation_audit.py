#!/usr/bin/env python3
"""
Exhaustive Multi-Core Multi-File Mutation Auditor for SealLink Reference Core.

Audits `tools/seallink_verifier.py` (`--target verifier`),
`tools/seallink_ref.py` (`--target ref`), and
`tools/nc_rpc_adapter.py` (`--target adapter`), or all three (`--target all`),
across independent AST/token mutation operators:
  - refusal-return: deletes each single-line refusal `return` / `raise <Exc>(...)`
                    statement AND every single-line `return False` security check
                    (AST-parsed, immune to inline `#` comments)
  - wrong-code:     substitutes each quoted refusal code literal with a different registered code
  - boundary:       shifts comparison operators (`<` <-> `<=`, `>` <-> `>=`)
  - logic:          swaps boolean connectives (`and` <-> `or`) in conditional expressions

Hardening guarantees (D17-H27):
  1. Always runs the unmutated baseline first (aborts immediately on red baseline).
  2. Refuses `total == 0` and enforces minimum site floors from `conformance/floor.json`.
  3. Uses AST enumeration so inline `#` comments never hide `return False` guards
     and non-ValueError CAS fencing raises (`RuntimeError`, `PermissionError`) are covered.
  4. Classifies every mutant transparently into `semantic_fail`, `exception`, `timeout`, `survived`
     and supports `--strict-semantic` to require `semantic_fail` kills.

Usage:
    python3 tools/mutation_audit.py [--target verifier|ref|adapter|all]
                                    [--mode refusal-return|wrong-code|boundary|logic|all]
                                    [--workers 12] [--min-kill-pct 100.0]
                                    [--list-sites] [--strict-semantic] [--json-out path.json]
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import io
import json
import multiprocessing
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tokenize
import traceback
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
REFUSAL_CODE_RE = re.compile(r'"([A-Z]{3,}_[A-Z0-9_]{3,})"')
BOUNDARY_SWAP = {"<": "<=", "<=": "<", ">": ">=", ">=": ">"}
TARGET_FILES = {
    "verifier": "tools/seallink_verifier.py",
    "ref": "tools/seallink_ref.py",
    "adapter": "tools/nc_rpc_adapter.py",
}
SKIP_FUNCTIONS = frozenset({
    "run_verifier_mutation_tests",
    "self_test",
    "_self_test_impl",
    "main",
    "make_segwit_input",
    "make_single_use_spend_input",
    "make_name_history",
})
# Elliptic-curve group arithmetic primitives where `return None` encodes the algebraic point at infinity O, not a refusal guard.
EC_IDENTITY_FUNCS = frozenset({
    "_point_add",
    "_point_mul",
    "_p256_point_add",
    "_p256_point_mul",
})
# Conformance vector test harnesses whose AssertionError checks enforce JSON vector expectations (`expect_*`), even under `--vectors-only`.
HARNESS_FILES = frozenset({
    "build_security_suite.py",
    "build_refusal_matrix.py",
    "speclint.py",
})


def _is_fallthrough_unsafe_if(test_node: ast.AST) -> bool:
    """Return True iff deleting a `return` inside `if <test_node>:` would fall through into undefined/key-missing/wrong-type state.

    Used ONLY to choose between `false_tuple_clear`/`clear_code_none` vs `pass` in `refusal-return` (NEVER skips any mutation site,
    and NEVER used by `logic` mode!).
    """
    if isinstance(test_node, ast.UnaryOp) and isinstance(test_node.op, ast.Not):
        inner = test_node.operand
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name) and inner.func.id in ("isinstance", "hasattr", "callable"):
            return True
        if isinstance(inner, ast.Name):
            # Exclude boolean validation flags (ok_*, is_*, etc.) where fallthrough continues with valid dict state.
            if not inner.id.startswith(("ok_", "is_", "has_", "valid_", "match")):
                return True
    if isinstance(test_node, ast.Compare):
        # Strictly `x is None` or `k not in d` (NEVER `err is not None`, which falls through safely on `pass`!)
        if len(test_node.ops) == 1 and isinstance(test_node.ops[0], ast.Is):
            if isinstance(test_node.comparators[0], ast.Constant) and test_node.comparators[0].value is None:
                return True
        if any(isinstance(op, ast.NotIn) for op in test_node.ops):
            return True
    if isinstance(test_node, ast.BoolOp) and isinstance(test_node.op, ast.Or):
        # Only treat `or` as fallthrough-unsafe if ALL branches are type/null/missing-key guards
        # (so `target_h is None or eval_h >= ...` safely falls through on the numeric branch!).
        return all(_is_fallthrough_unsafe_if(v) for v in test_node.values)
    return False


def _guarded_null_names(test_node: ast.AST) -> set[str]:
    """Return variable names guarded against None/empty/wrong-type in an `if` condition (including any `or` branch)."""
    names: set[str] = set()
    clauses = test_node.values if (isinstance(test_node, ast.BoolOp) and isinstance(test_node.op, ast.Or)) else [test_node]
    for cl in clauses:
        if isinstance(cl, ast.Compare) and len(cl.ops) == 1 and isinstance(cl.ops[0], ast.Is):
            if isinstance(cl.left, ast.Name) and isinstance(cl.comparators[0], ast.Constant) and cl.comparators[0].value is None:
                names.add(cl.left.id)
        elif isinstance(cl, ast.UnaryOp) and isinstance(cl.op, ast.Not):
            inner = cl.operand
            if isinstance(inner, ast.Name):
                names.add(inner.id)
            elif isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name) and inner.func.id == "isinstance" and inner.args:
                if isinstance(inner.args[0], ast.Name):
                    names.add(inner.args[0].id)
    return names


def _stmt_uses_name_as_nonnull(stmt: ast.AST, var_name: str) -> bool:
    """Return True if `stmt` dereferences `var_name` or passes `var_name` to a function call expecting non-None."""
    if _expr_dereferences_name(stmt, var_name):
        return True
    for sub in ast.walk(stmt):
        if isinstance(sub, ast.Call):
            if any(isinstance(a, ast.Name) and a.id == var_name for a in sub.args):
                return True
        elif isinstance(sub, (ast.Set, ast.List, ast.Tuple)):
            # e.g. `frozenset({exp_rp})` passed to FIDO2 verify
            if any(isinstance(e, ast.Name) and e.id == var_name for e in sub.elts):
                return True
    return False


def _load_registered_refusal_codes() -> set[str]:
    p = ROOT / "registry" / "refusal-codes.json"
    if not p.is_file():
        return set()
    doc = json.loads(p.read_text(encoding="utf-8"))
    return {c["code"] for c in doc.get("codes", []) if isinstance(c, dict) and isinstance(c.get("code"), str)}


def _load_min_sites_floor() -> dict[str, dict[str, int]]:
    p = ROOT / "conformance" / "floor.json"
    if not p.is_file():
        return {}
    doc = json.loads(p.read_text(encoding="utf-8"))
    out = doc.get("mutation_min_sites", {})
    return out if isinstance(out, dict) else {}


def _strip_line_comment(raw_line: str) -> str:
    code_part = raw_line
    try:
        for tok in tokenize.generate_tokens(io.StringIO(raw_line).readline):
            if tok.type == tokenize.COMMENT:
                code_part = raw_line[: tok.start[1]]
                break
    except tokenize.TokenError:
        pass
    return code_part


def _is_null_or_type_guard(test_node: ast.AST) -> bool:
    """Return True iff `test_node` is strictly a Python null/type safety guard (e.g. `x is None`, `isinstance(...)`, `hasattr(...)`).

    D19-DEC-10B: NEVER treat independent boolean flags (`not flag`, `flag_a`) or membership checks as null/type guards.
    """
    if isinstance(test_node, ast.UnaryOp) and isinstance(test_node.op, ast.Not):
        inner = test_node.operand
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name) and inner.func.id in ("isinstance", "hasattr", "callable"):
            return True
        return False
    if isinstance(test_node, ast.Compare):
        if len(test_node.ops) == 1 and isinstance(test_node.ops[0], (ast.Is, ast.IsNot)):
            if isinstance(test_node.comparators[0], ast.Constant) and test_node.comparators[0].value is None:
                return True
        return False
    if isinstance(test_node, ast.Call) and isinstance(test_node.func, ast.Name) and test_node.func.id in ("isinstance", "hasattr", "callable"):
        return True
    if isinstance(test_node, ast.BoolOp):
        return all(_is_null_or_type_guard(v) for v in test_node.values)
    return False


def _expr_dereferences_name(expr: ast.AST, var_name: str) -> bool:
    """Return True iff `expr` dereferences `var_name` in a way that fails if `var_name` is None/empty/wrong-type."""
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) and sub.value.id == var_name:
            return True
        if isinstance(sub, ast.Subscript) and isinstance(sub.value, ast.Name) and sub.value.id == var_name:
            return True
        if isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Name) and sub.func.id == var_name:
                return True
            if isinstance(sub.func, ast.Name) and sub.func.id in ("len", "int", "bytes", "str", "list", "dict", "set"):
                if any(isinstance(a, ast.Name) and a.id == var_name for a in sub.args):
                    return True
        if isinstance(sub, (ast.Compare, ast.BinOp)):
            # `x > 0`, `x + 1` fail with TypeError if x is None
            if any(isinstance(c, ast.Name) and c.id == var_name for c in ast.iter_child_nodes(sub)):
                if not (isinstance(sub, ast.Compare) and all(isinstance(op, (ast.Is, ast.IsNot, ast.Eq, ast.NotEq)) for op in sub.ops)):
                    return True
    return False


def _is_short_circuit_guard(lhs: ast.AST, rhs: ast.AST) -> bool:
    """Return True ONLY when `lhs` genuinely guards `rhs` against TypeError/AttributeError/IndexError/KeyError.

    D19-DEC-10B: Closes the boolean-flag AST blind spot — independent boolean flags (e.g. `is_head and ...`,
    `require_custody_chain and ...`, `not ignore_role_break and ...`) are NO LONGER excluded!
    """
    if _is_null_or_type_guard(lhs):
        return True
    # Key membership guard `k in d` (or `k in obj.attr`) ONLY when `rhs` actually subscripts `d[k]` / `obj.attr[k]`
    if isinstance(lhs, ast.Compare) and len(lhs.ops) == 1 and isinstance(lhs.ops[0], (ast.In, ast.NotIn)):
        target_c = lhs.comparators[0]
        if isinstance(target_c, (ast.Name, ast.Attribute)):
            tc_dump = ast.dump(target_c)
            if any(
                isinstance(n, ast.Subscript) and ast.dump(n.value) == tc_dump
                for n in ast.walk(rhs)
            ):
                return True
        return False
    # Length/bounds guard like `pos < len(buf)` ONLY when `rhs` subscripts a buffer/sequence
    if isinstance(lhs, ast.Compare):
        len_targets: set[str] = set()
        for n in ast.walk(lhs):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "len" and n.args:
                if isinstance(n.args[0], ast.Name):
                    len_targets.add(n.args[0].id)
        if len_targets and any(
            isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) and n.value.id in len_targets
            for n in ast.walk(rhs)
        ):
            return True
        return False
    # Truthiness guard `x and x.foo` or `not x or x[0]` ONLY when `x` is actually dereferenced in `rhs`!
    cand = lhs.operand if isinstance(lhs, ast.UnaryOp) and isinstance(lhs.op, ast.Not) else lhs
    if isinstance(cand, ast.Name) and _expr_dereferences_name(rhs, cand.id):
        return True
    if isinstance(cand, (ast.Attribute, ast.Subscript)):
        cand_src = ast.dump(cand)
        for sub in ast.walk(rhs):
            if isinstance(sub, (ast.Attribute, ast.Subscript)) and ast.dump(sub.value) == cand_src:
                return True
    return False


def _collect_bool_logic_positions(tree: ast.AST, text: str) -> set[tuple[int, int]]:
    """Collect (line, col) of `and`/`or` tokens belonging to semantic conditional ast.BoolOp expressions."""
    # Map every ast.BoolOp that sits in a genuine boolean condition context (excluding value-fallback `a or []`)
    cond_roots: list[ast.AST] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.IfExp, ast.Assert)):
            cond_roots.append(node.test)
        elif isinstance(node, ast.comprehension):
            cond_roots.extend(node.ifs)
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            cond_roots.append(node.operand)
        elif isinstance(node, ast.Return) and isinstance(node.value, ast.BoolOp):
            # Only boolean-valued returns (at least one Compare/UnaryOp(Not)/bool-predicate Call, not `return a or b`)
            if any(isinstance(v, (ast.Compare, ast.UnaryOp, ast.BoolOp)) for v in node.value.values):
                cond_roots.append(node.value)

    target_boolops: list[ast.BoolOp] = []
    seen_bo: set[int] = set()

    def _walk_bool_expr(expr: ast.AST) -> None:
        if isinstance(expr, ast.BoolOp) and id(expr) not in seen_bo:
            seen_bo.add(id(expr))
            target_boolops.append(expr)
            for v in expr.values:
                _walk_bool_expr(v)
        elif isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
            _walk_bool_expr(expr.operand)
        elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id in ("any", "all", "bool"):
            for arg in expr.args:
                if isinstance(arg, ast.GeneratorExp):
                    _walk_bool_expr(arg.elt)
                    for g in arg.generators:
                        for gf in g.ifs:
                            _walk_bool_expr(gf)
                else:
                    _walk_bool_expr(arg)

    for root in cond_roots:
        _walk_bool_expr(root)

    if not target_boolops:
        return set()

    # Tokenize once and map each connective between values[i] and values[i+1] in each semantic ast.BoolOp
    toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
    kw_toks = [t for t in toks if t.type == tokenize.NAME and t.string in ("and", "or")]
    allowed: set[tuple[int, int]] = set()
    for bo in target_boolops:
        op_str = "and" if isinstance(bo.op, ast.And) else "or"
        vals = bo.values
        for i in range(len(vals) - 1):
            lhs, rhs = vals[i], vals[i + 1]
            # Skip direct Python short-circuit safety guards where inverting connective inevitably crashes with AttributeError/TypeError/IndexError/KeyError.
            # Check ALL preceding operands vals[0..i] against rhs so multi-clause `isinstance(v, dict) and check1(v) and check2(v)` doesn't crash on later clauses!
            if any(_is_short_circuit_guard(prev, rhs) for prev in vals[: i + 1]) or _is_null_or_type_guard(rhs):
                continue
            l_end = (lhs.end_lineno or lhs.lineno, lhs.end_col_offset or 0)
            r_start = (rhs.lineno, rhs.col_offset)
            for t in kw_toks:
                if t.string == op_str and l_end <= t.start and t.end <= r_start:
                    allowed.add((t.start[0], t.start[1]))
                    break
    return allowed


def _collect_self_test_line_ranges(repo_root: Path) -> dict[str, list[tuple[int, int]]]:
    """Map resolved tool filenames to [(start_ln, end_ln), ...] of self_test() functions (incl. nested assertion helpers)."""
    ranges: dict[str, list[tuple[int, int]]] = {}
    for rel in TARGET_FILES.values():
        p = (repo_root / rel).resolve()
        if not p.is_file():
            continue
        try:
            tr = ast.parse(p.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        spans: list[tuple[int, int]] = []
        for nd in ast.walk(tr):
            if isinstance(nd, (ast.FunctionDef, ast.AsyncFunctionDef)) and nd.name in (
                "self_test",
                "_self_test_impl",
                "run_verifier_mutation_tests",
            ):
                spans.append((nd.lineno, nd.end_lineno or nd.lineno))
        ranges[p.name] = spans
    return ranges


def enumerate_sites(target_path: Path, mode: str = "refusal-return", *, target_key: str = "verifier") -> list[dict[str, Any]]:
    """Enumerate mutation sites in `target_path` for the requested operator mode using AST + tokenizer."""
    text = target_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    fn_at_line: dict[int, str] = {}
    cur_fn = "<module>"
    for idx, line in enumerate(lines, start=1):
        sl = line.lstrip()
        if sl.startswith("def "):
            cur_fn = sl.split("(")[0][4:]
        fn_at_line[idx] = cur_fn

    tree = ast.parse(text)
    skip_lines: set[int] = set()
    tail_ret_none_lines: set[int] = set()
    except_ret_none_lines: set[int] = set()
    null_guard_ret_none_lines: set[int] = set()
    no_fallthrough_ret_lines: set[int] = set()
    while_lt_lines: set[int] = set()
    fn_ret_kind: dict[str, str] = {}
    stmt_span_by_line: dict[int, tuple[int, int]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.returns is not None:
                ann_s = ast.unparse(node.returns)
                if "tuple[int" in ann_s:
                    fn_ret_kind[node.name] = "int"
                elif "tuple[dict" in ann_s:
                    fn_ret_kind[node.name] = "dict"
            if node.name in SKIP_FUNCTIONS:
                for ln_s in range(node.lineno, (node.end_lineno or node.lineno) + 1):
                    skip_lines.add(ln_s)
            if node.body and isinstance(node.body[-1], ast.Return):
                no_fallthrough_ret_lines.add(node.body[-1].lineno)
                if isinstance(node.body[-1].value, ast.Constant) and node.body[-1].value.value is None:
                    tail_ret_none_lines.add(node.body[-1].lineno)
        elif isinstance(node, ast.ExceptHandler):
            for st in ast.walk(node):
                if isinstance(st, ast.Return):
                    no_fallthrough_ret_lines.add(st.lineno)
                    if isinstance(st.value, ast.Constant) and st.value.value is None:
                        except_ret_none_lines.add(st.lineno)
        elif isinstance(node, ast.If):
            if _is_fallthrough_unsafe_if(node.test):
                for st in node.body:
                    if isinstance(st, ast.Return):
                        no_fallthrough_ret_lines.add(st.lineno)
                        if isinstance(st.value, ast.Constant) and st.value.value is None:
                            null_guard_ret_none_lines.add(st.lineno)
            # `else: return ...` often guards variables bound only in the `if`/`elif` branches (avoid UnboundLocalError on `pass`).
            if node.orelse and not (len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If)):
                for st in node.orelse:
                    if isinstance(st, ast.Return):
                        no_fallthrough_ret_lines.add(st.lineno)
                        if isinstance(st.value, ast.Constant) and st.value.value is None:
                            null_guard_ret_none_lines.add(st.lineno)
        elif isinstance(node, ast.While):
            for ln_w in range(node.test.lineno, (node.test.end_lineno or node.test.lineno) + 1):
                while_lt_lines.add(ln_w)
            for st in ast.walk(node):
                if isinstance(st, ast.Return):
                    no_fallthrough_ret_lines.add(st.lineno)
        # Mark any `if ...: return ...` immediately followed by `assert ...` as no-fallthrough (avoids production AssertionError on `pass`).
        for attr_b in ("body", "orelse", "finalbody"):
            stmts_b = getattr(node, attr_b, None)
            if isinstance(stmts_b, list):
                for st_b in stmts_b:
                    if isinstance(st_b, ast.stmt) and not isinstance(st_b, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        lo_s = st_b.lineno
                        hi_s = st_b.end_lineno or lo_s
                        for ln_i in range(lo_s, hi_s + 1):
                            prev_sp = stmt_span_by_line.get(ln_i)
                            if prev_sp is None or (hi_s - lo_s) < (prev_sp[1] - prev_sp[0]):
                                stmt_span_by_line[ln_i] = (lo_s, hi_s)
                for idx_b in range(len(stmts_b) - 1):
                    cur_s = stmts_b[idx_b]
                    nxt_s = stmts_b[idx_b + 1]
                    if not isinstance(cur_s, ast.If):
                        continue
                    unsafe_nxt = isinstance(nxt_s, ast.Assert)
                    # Guarded variable dereferenced in next statement (e.g. `if b_nrec is None or ...: return ...` -> `b_nrec["updates"]`)
                    if not unsafe_nxt:
                        g_names = _guarded_null_names(cur_s.test)
                        if any(_stmt_uses_name_as_nonnull(nxt_s, gn) for gn in g_names):
                            unsafe_nxt = True
                        # Tuple-unpack paired `ok_x, val = ...` followed by `if not ok_x or ...: return ...` -> `val.get(...)`
                        elif idx_b > 0 and isinstance(stmts_b[idx_b - 1], ast.Assign):
                            prev_a = stmts_b[idx_b - 1]
                            if (
                                len(prev_a.targets) == 1
                                and isinstance(prev_a.targets[0], ast.Tuple)
                                and len(prev_a.targets[0].elts) == 2
                                and all(isinstance(e, ast.Name) for e in prev_a.targets[0].elts)
                            ):
                                ok_nm = prev_a.targets[0].elts[0].id  # type: ignore[union-attr]
                                val_nm = prev_a.targets[0].elts[1].id  # type: ignore[union-attr]
                                if ok_nm in g_names and _stmt_uses_name_as_nonnull(nxt_s, val_nm):
                                    unsafe_nxt = True
                    # Tuple unpack guarded by `len(x) != N` (`if len(parts) != 2: return None` -> `host, port_s = parts`)
                    if not unsafe_nxt and isinstance(nxt_s, ast.Assign) and len(nxt_s.targets) == 1 and isinstance(nxt_s.targets[0], ast.Tuple):
                        if isinstance(nxt_s.value, ast.Name):
                            unp_nm = nxt_s.value.id
                            if any(
                                isinstance(n, ast.Call)
                                and isinstance(n.func, ast.Name)
                                and n.func.id == "len"
                                and n.args
                                and isinstance(n.args[0], ast.Name)
                                and n.args[0].id == unp_nm
                                for n in ast.walk(cur_s.test)
                            ):
                                unsafe_nxt = True
                    if unsafe_nxt:
                        for st_r in cur_s.body:
                            if isinstance(st_r, ast.Return):
                                no_fallthrough_ret_lines.add(st_r.lineno)
                                if isinstance(st_r.value, ast.Constant) and st_r.value.value is None:
                                    null_guard_ret_none_lines.add(st_r.lineno)

    def _vr_verdict(expr: ast.AST | None) -> str | None:
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id == "VerifierResult"
            and expr.args
            and isinstance(expr.args[0], ast.Constant)
            and isinstance(expr.args[0].value, str)
        ):
            return expr.args[0].value
        return None

    reg_codes = _load_registered_refusal_codes()
    sites: list[dict[str, Any]] = []
    modes = ["refusal-return", "wrong-code", "boundary", "logic"] if mode == "all" else [mode]
    rel_file = str(target_path.relative_to(ROOT))

    if "refusal-return" in modes or "wrong-code" in modes:
        seen_ret_lines: set[int] = set()
        for node in ast.walk(tree):
            if not isinstance(node, (ast.Return, ast.Raise)):
                continue
            ln = node.lineno
            end_ln = node.end_lineno or ln
            if ln in skip_lines or ln in seen_ret_lines:
                continue
            stmt_code_lines = [_strip_line_comment(lines[li - 1]) for li in range(ln, end_ln + 1)]
            first_s = stmt_code_lines[0].strip()
            # Ensure standalone statement on its starting line (not `if x: return False` inline)
            if not (first_s.startswith("return") or first_s.startswith("raise")):
                continue
            joined_s = " ".join(x.strip() for x in stmt_code_lines if x.strip())

            # Find registered refusal code anywhere inside single-line OR multi-line return/raise (D18-M15)
            code_match: tuple[int, re.Match[str]] | None = None
            for offset_i, cp_i in enumerate(stmt_code_lines):
                m_i = REFUSAL_CODE_RE.search(cp_i)
                if m_i is not None and (not reg_codes or m_i.group(1) in reg_codes):
                    code_match = (ln + offset_i, m_i)
                    break

            ret_val = node.value if isinstance(node, ast.Return) else None
            vr_v = _vr_verdict(ret_val)
            is_false_tuple = (
                isinstance(ret_val, ast.Tuple)
                and len(ret_val.elts) >= 2
                and isinstance(ret_val.elts[0], ast.Constant)
                and ret_val.elts[0].value is False
            )

            if code_match is not None:
                code_ln, m = code_match
                seen_ret_lines.add(ln)
                if "refusal-return" in modes and vr_v != "ADMIT":
                    mut_kind = "pass"
                    mut_extra: dict[str, Any] = {}
                    if vr_v == "REFUSE":
                        mut_kind = "admit_vr"
                    elif isinstance(ret_val, ast.Constant) and isinstance(ret_val.value, str):
                        mut_kind = "return_none"
                    elif isinstance(ret_val, ast.Tuple) and len(ret_val.elts) >= 2:
                        e0 = ret_val.elts[0]
                        if is_false_tuple and _vr_verdict(ret_val.elts[1]) == "REFUSE":
                            mut_kind = "admit_vr_tuple"
                            mut_extra["arity"] = len(ret_val.elts)
                        elif isinstance(e0, ast.Constant) and e0.value in ("revoked", "unavailable") and len(ret_val.elts) == 3:
                            mut_kind = "active_seal"
                        elif is_false_tuple:
                            if target_key == "ref" or ln in no_fallthrough_ret_lines:
                                mut_kind = "false_tuple_clear" if target_key != "ref" else "false_tuple"
                                mut_extra["arity"] = len(ret_val.elts)
                            else:
                                mut_kind = "pass"
                        elif ln in no_fallthrough_ret_lines:
                            mut_kind = "clear_code_none"
                            mut_extra["arity"] = len(ret_val.elts)
                            if isinstance(e0, ast.Constant) and e0.value is None and len(ret_val.elts) == 2:
                                mut_extra["ret_val_kind"] = fn_ret_kind.get(fn_at_line[ln], "dict")
                    sites.append({
                        "target": target_key,
                        "file": rel_file,
                        "op": "refusal-return",
                        "line": ln,
                        "end_line": end_ln,
                        "mut_kind": mut_kind,
                        **mut_extra,
                        "function": fn_at_line[ln],
                        "code": m.group(1),
                        "prev": lines[ln - 2].strip()[:100] if ln > 1 else "",
                        "text": joined_s[:110],
                    })
                if "wrong-code" in modes:
                    old_c = m.group(1)
                    new_c = "WIRE_JSON" if old_c != "WIRE_JSON" else "WIRE_SIZE"
                    sites.append({
                        "target": target_key,
                        "file": rel_file,
                        "op": "wrong-code",
                        "line": code_ln,
                        "c0": m.start(1),
                        "c1": m.end(1),
                        "new": new_c,
                        "function": fn_at_line[ln],
                        "code": f"{old_c}->{new_c}",
                        "prev": lines[ln - 2].strip()[:100] if ln > 1 else "",
                        "text": joined_s[:110],
                    })
            elif (
                "refusal-return" in modes
                and isinstance(node, ast.Return)
                and isinstance(node.value, ast.Constant)
                and node.value.value is False
            ):
                seen_ret_lines.add(ln)
                sites.append({
                    "target": target_key,
                    "file": rel_file,
                    "op": "refusal-return",
                    "line": ln,
                    "end_line": end_ln,
                    "mut_kind": "return_true",
                    "function": fn_at_line[ln],
                    "code": "return False",
                    "prev": lines[ln - 2].strip()[:100] if ln > 1 else "",
                    "text": joined_s[:110],
                })
            elif "refusal-return" in modes and is_false_tuple:
                # D18-M15: Non-code `return (False, ...)` tuple rejection guard
                seen_ret_lines.add(ln)
                assert isinstance(ret_val, ast.Tuple)
                if _vr_verdict(ret_val.elts[1]) == "REFUSE":
                    mk_ft = "admit_vr_tuple"
                    ex_ft: dict[str, Any] = {"arity": len(ret_val.elts)}
                elif target_key != "ref" and ln in no_fallthrough_ret_lines and not all(isinstance(e, ast.Constant) for e in ret_val.elts):
                    mk_ft = "false_tuple_clear"
                    ex_ft = {"arity": len(ret_val.elts)}
                else:
                    mk_ft = "false_tuple" if (target_key == "ref" or ln in no_fallthrough_ret_lines) else "pass"
                    ex_ft = {}
                sites.append({
                    "target": target_key,
                    "file": rel_file,
                    "op": "refusal-return",
                    "line": ln,
                    "end_line": end_ln,
                    "mut_kind": mk_ft,
                    **ex_ft,
                    "function": fn_at_line[ln],
                    "code": "return (False, ...)",
                    "prev": lines[ln - 2].strip()[:100] if ln > 1 else "",
                    "text": joined_s[:110],
                })
            elif (
                "refusal-return" in modes
                and isinstance(node, ast.Return)
                and isinstance(node.value, ast.Constant)
                and node.value.value is None
                and fn_at_line[ln] not in EC_IDENTITY_FUNCS
                and ln not in tail_ret_none_lines
                and ln not in except_ret_none_lines
                and ln not in null_guard_ret_none_lines
            ):
                # D18-M15: Early `return None` validation guard (excludes function tails, except fallbacks & null/type guards)
                seen_ret_lines.add(ln)
                sites.append({
                    "target": target_key,
                    "file": rel_file,
                    "op": "refusal-return",
                    "line": ln,
                    "end_line": end_ln,
                    "mut_kind": "pass",
                    "function": fn_at_line[ln],
                    "code": "return None",
                    "prev": lines[ln - 2].strip()[:100] if ln > 1 else "",
                    "text": joined_s[:110],
                })
            elif "refusal-return" in modes and isinstance(node, ast.Raise) and node.exc is not None:
                # D18-M15: Capture non-code raises (ValueError/RuntimeError/PermissionError) across ALL targets (incl. multi-line)
                if isinstance(node.exc, ast.Call):
                    fn_name = getattr(node.exc.func, "id", "")
                    if fn_name in ("ValueError", "PermissionError", "RuntimeError"):
                        seen_ret_lines.add(ln)
                        sites.append({
                            "target": target_key,
                            "file": rel_file,
                            "op": "refusal-return",
                            "line": ln,
                            "end_line": end_ln,
                            "mut_kind": "pass",
                            "function": fn_at_line[ln],
                            "code": f"raise {fn_name}",
                            "prev": lines[ln - 2].strip()[:100] if ln > 1 else "",
                            "text": joined_s[:110],
                        })

    if "boundary" in modes or "logic" in modes:
        logic_positions = _collect_bool_logic_positions(tree, text) if "logic" in modes else set()
        toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
        for tok in toks:
            ln = tok.start[0]
            if ln < 1 or ln > len(lines):
                continue
            raw_line = lines[ln - 1]
            if ln in skip_lines:
                continue
            if "boundary" in modes and tok.type == tokenize.OP and tok.string in BOUNDARY_SWAP:
                if tok.string == "<" and ln in while_lt_lines:
                    continue
                new_op = BOUNDARY_SWAP[tok.string]
                sites.append({
                    "target": target_key,
                    "file": rel_file,
                    "op": "boundary",
                    "line": ln,
                    "c0": tok.start[1],
                    "c1": tok.end[1],
                    "new": new_op,
                    "function": fn_at_line[ln],
                    "code": f"{tok.string}->{new_op}",
                    "prev": raw_line.strip()[:100],
                    "text": raw_line.strip()[:110],
                })
            if "logic" in modes and tok.type == tokenize.NAME and tok.string in ("and", "or"):
                if (ln, tok.start[1]) not in logic_positions:
                    continue
                new_kw = "or" if tok.string == "and" else "and"
                sites.append({
                    "target": target_key,
                    "file": rel_file,
                    "op": "logic",
                    "line": ln,
                    "c0": tok.start[1],
                    "c1": tok.end[1],
                    "new": new_kw,
                    "function": fn_at_line[ln],
                    "code": f"{tok.string}->{new_kw}",
                    "prev": raw_line.strip()[:100],
                    "text": raw_line.strip()[:110],
                })

    for s_item in sites:
        sp_lo, sp_hi = stmt_span_by_line.get(s_item["line"], (s_item["line"], s_item.get("end_line", s_item["line"])))
        s_item["stmt_lo"] = min(sp_lo, s_item["line"])
        s_item["stmt_hi"] = max(sp_hi, s_item.get("end_line", s_item["line"]))
    sites.sort(key=lambda r: (r["target"], r["op"], r["line"], r.get("c0", 0)))
    return sites


def _apply_mutation(orig_lines: list[str], site: dict[str, Any]) -> str:
    lidx = site["line"] - 1
    end_lidx = site.get("end_line", site["line"]) - 1
    orig_line = orig_lines[lidx]
    mut_lines = list(orig_lines)
    if site["op"] == "refusal-return":
        indent = orig_line[: len(orig_line) - len(orig_line.lstrip())]
        mk = site.get("mut_kind")
        if mk == "return_true" or site.get("code") == "return False":
            mut_lines[lidx : end_lidx + 1] = [indent + "return True  # MUTANT"]
        elif mk == "admit_vr":
            mut_lines[lidx : end_lidx + 1] = [indent + 'return VerifierResult("ADMIT", None)  # MUTANT']
        elif mk == "admit_vr_tuple":
            # Keep ok=False so caller immediately returns the forged VerifierResult("ADMIT", None) without unpacking missing ctx keys!
            arity = int(site.get("arity", 2))
            if arity == 3:
                mut_lines[lidx : end_lidx + 1] = [indent + 'return False, VerifierResult("ADMIT", None), {}  # MUTANT']
            else:
                mut_lines[lidx : end_lidx + 1] = [indent + 'return False, VerifierResult("ADMIT", None)  # MUTANT']
        elif mk == "return_none":
            mut_lines[lidx : end_lidx + 1] = [indent + "return None  # MUTANT"]
        elif mk == "active_seal":
            mut_lines[lidx : end_lidx + 1] = [indent + 'return "active", None, None  # MUTANT']
        elif mk == "clear_code_none":
            block = "\n".join(orig_lines[lidx : end_lidx + 1])
            code_lit = f'"{site["code"]}"'
            rvk = site.get("ret_val_kind")
            if rvk in ("dict", "int") and int(site.get("arity", 2)) == 2:
                ok_stub = "0" if rvk == "int" else "{}"
                mut_lines[lidx : end_lidx + 1] = [indent + f"return {ok_stub}, None  # MUTANT"]
            elif " if " in block and int(site.get("arity", 2)) == 2:
                mut_lines[lidx : end_lidx + 1] = [indent + "return {}, None  # MUTANT"]
            elif code_lit in block:
                mut_lines[lidx : end_lidx + 1] = block.replace(code_lit, "None", 1).splitlines()
            else:
                mut_lines[lidx : end_lidx + 1] = [indent + "pass  # MUTANT"]
        elif mk == "clear_second_none":
            arity = int(site.get("arity", 2))
            if arity == 3:
                mut_lines[lidx : end_lidx + 1] = [indent + "return False, None, {}  # MUTANT"]
            else:
                mut_lines[lidx : end_lidx + 1] = [indent + "return False, None  # MUTANT"]
        elif mk == "false_tuple_clear":
            # Flip leading False -> True and clear refusal code -> None (true semantic fail-open bypass preserving tuple arity!)
            arity = int(site.get("arity", 2))
            if arity == 3:
                mut_lines[lidx : end_lidx + 1] = [indent + "return True, None, {}  # MUTANT"]
            else:
                mut_lines[lidx : end_lidx + 1] = [indent + "return True, None  # MUTANT"]
        elif mk == "false_tuple":
            # Flip leading False -> True inside tuple return (preserves tuple arity for strict semantic bypass!)
            block = "\n".join(orig_lines[lidx : end_lidx + 1])
            replaced = re.sub(r"\bFalse\b", "True", block, count=1)
            mut_lines[lidx : end_lidx + 1] = replaced.splitlines()
        else:
            mut_lines[lidx : end_lidx + 1] = [indent + "pass  # MUTANT"]
    else:
        mut_lines[lidx] = orig_line[: site["c0"]] + site["new"] + orig_line[site["c1"] :]
    return "\n".join(mut_lines) + "\n"


def _oracle_cmd(py_exe: str, target_key: str, *, vectors_only: bool = False) -> list[str]:
    if target_key == "adapter":
        return [py_exe, "-B", "tools/nc_rpc_adapter.py"]
    cmd = [py_exe, "-B", "tools/speclint.py", "--require-jsonschema", "--fail-fast"]
    if vectors_only:
        cmd.append("--vectors-only")
    return cmd


def _classify_outcome(proc: subprocess.CompletedProcess[str], *, vectors_only: bool = False) -> tuple[str, str]:
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    tail = combined.splitlines()[-1][:140] if combined else ""
    if proc.returncode == 0:
        return "survived", tail
    if "Traceback (most recent call last):" in combined:
        # D19-DEC-10B: Unhandled production AssertionError is ALWAYS runtime exception, NEVER semantic_fail!
        # Harness assertions (build_security_suite/build_refusal_matrix/speclint) are always semantic_fail;
        # self_test() assertions count as semantic_fail only when not vectors_only.
        if "AssertionError" in combined:
            tb_frames = re.findall(r'File "([^"]+)", line (\d+), in ([A-Za-z0-9_<>]+)', combined)
            if tb_frames:
                fpath_s, lno_s, fn_s = tb_frames[-1]
                fname_key = Path(fpath_s).name
                lno = int(lno_s)
                if fname_key in HARNESS_FILES:
                    return "semantic_fail", tail
                if not vectors_only:
                    st_spans = _SHARED_FORK_STATE.get("self_test_ranges", {}).get(fname_key, [])
                    if fn_s in ("self_test", "_self_test_impl", "run_verifier_mutation_tests") or any(
                        lo <= lno <= hi for lo, hi in st_spans
                    ):
                        return "semantic_fail", tail
        return "exception", tail
    return "semantic_fail", tail


def _run_baseline(target_keys: list[str], py_exe: str, *, vectors_only: bool = False) -> tuple[bool, str]:
    checked_cmds: set[tuple[str, ...]] = set()
    for tk in target_keys:
        cmd = tuple(_oracle_cmd(py_exe, tk, vectors_only=vectors_only))
        if cmd in checked_cmds:
            continue
        checked_cmds.add(cmd)
        proc = subprocess.run(
            list(cmd),
            cwd=str(ROOT),
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=180,
        )
        if proc.returncode != 0:
            tail = (proc.stdout + "\n" + proc.stderr).strip()[-400:]
            return False, f"Unmutated baseline failed for {' '.join(cmd)} (exit {proc.returncode}):\n{tail}"
    return True, ""


def _preload_schema_store(repo_copy: Path) -> dict[str, Any] | None:
    """Pre-compile Draft 2020-12 schema Registry + every schemas/*.schema.json & $defs validator once per worker for COW sharing."""
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012
    except ImportError:
        return None
    schemas_dir = repo_copy / "schemas"
    resources = []
    id_by_name: dict[str, str] = {}
    docs_by_name: dict[str, dict[str, Any]] = {}
    for p in sorted(schemas_dir.glob("*.schema.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        uri = doc.get("$id", f"https://seallink.org/schemas/{p.name}")
        id_by_name[p.name] = uri
        docs_by_name[p.name] = doc
        resources.append((uri, Resource.from_contents(doc, default_specification=DRAFT202012)))
    reg = Registry().with_resources(resources)
    validators: dict[str, Any] = {}
    for sname, uri in id_by_name.items():
        v_top = Draft202012Validator({"$ref": uri}, registry=reg)
        next(v_top.iter_errors(None), None)
        validators[sname] = v_top
        validators[f"schemas/{sname}"] = v_top
        for dname in docs_by_name[sname].get("$defs", {}):
            v_def = Draft202012Validator({"$ref": f"{uri}#/$defs/{dname}"}, registry=reg)
            next(v_def.iter_errors(None), None)
            validators[f"schemas/{sname}#/$defs/{dname}"] = v_def
    return {
        "available": True,
        "registry": reg,
        "validator_cls": Draft202012Validator,
        "id_by_name": id_by_name,
        "validators": validators,
    }


_SHARED_FORK_STATE: dict[str, Any] = {}


def _collect_target_coverage_and_hints(
    target_key: str,
    preloaded_vectors: dict[str, dict[str, Any]],
    preloaded_schema_store: dict[str, Any],
    reg_codes: set[str],
    *,
    collect_full_coverage: bool = False,
) -> tuple[dict[int, list[tuple[str, int]]], set[int]]:
    """Run one isolated forked pass with Python sys.monitoring to map target lines to targeted cases & exact executed lines.

    When `collect_full_coverage=True` (used for `--vectors-only`), ALSO executes traces + constraints (+ wire/ledger for `ref`)
    so `covered_lines` is the exact set of executed lines of the entire deterministic `--vectors-only` oracle. Any statement
    strictly inside a function body with 0 executed lines in `[stmt_lo, stmt_hi]` is mathematically guaranteed `survived`!
    """
    if not hasattr(os, "fork") or not hasattr(sys, "monitoring") or target_key not in ("verifier", "ref"):
        return {}, set()
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        os.close(devnull)
        line_hits: dict[int, list[tuple[int, str, int]]] = {}
        all_covered: set[int] = set()
        try:
            os.chdir(str(ROOT))
            sys.dont_write_bytecode = True
            if str(ROOT / "tools") not in sys.path:
                sys.path.insert(0, str(ROOT / "tools"))
            import seallink_ref as sl  # type: ignore[import-not-found]
            import seallink_verifier as sv  # type: ignore[import-not-found]
            if hasattr(sv, "_SCHEMA_REGISTRY_STATE"):
                sv._SCHEMA_REGISTRY_STATE = {
                    **preloaded_schema_store,
                    "validators": dict(preloaded_schema_store["validators"]),
                }
            import build_refusal_matrix as rm  # type: ignore[import-not-found]
            import build_security_suite as bss  # type: ignore[import-not-found]
            import speclint as sp  # type: ignore[import-not-found]
            tgt_file = os.path.realpath((sv.__file__ if target_key == "verifier" else sl.__file__) or "")
            tool_id = sys.monitoring.PROFILER_ID
            sys.monitoring.use_tool_id(tool_id, "seallink_mut_hints")
            cur_lines: set[int] = set()
            _disable = sys.monitoring.DISABLE

            def _on_line(code: Any, lineno: int) -> Any:
                if code.co_filename == tgt_file or os.path.realpath(code.co_filename) == tgt_file:
                    cur_lines.add(lineno)
                    all_covered.add(lineno)
                    return None
                return _disable

            sys.monitoring.register_callback(tool_id, sys.monitoring.events.LINE, _on_line)
            sys.monitoring.set_events(tool_id, sys.monitoring.events.LINE)

            for idx, case in enumerate(preloaded_vectors.get("refusal-coverage-matrix.json", {}).get("cases", [])):
                run_case = case
                if case.get("module") == "core" and "enabled_modules" not in case.get("inputs", {}):
                    run_case = {**case, "inputs": {**case["inputs"], "enabled_modules": ["core"]}}
                cur_lines.clear()
                rm.execute_matrix_case(run_case, require_jsonschema=True)
                n_cov = len(cur_lines)
                for ln in cur_lines:
                    line_hits.setdefault(ln, []).append((n_cov, "mat", idx))

            for idx, case in enumerate(preloaded_vectors.get("security-conformance.json", {}).get("cases", [])):
                run_case = case
                if case.get("module") == "core" and "enabled_modules" not in case.get("inputs", {}):
                    run_case = {**case, "inputs": {**case["inputs"], "enabled_modules": ["core"]}}
                cur_lines.clear()
                bss.execute_security_case(run_case, require_jsonschema=True)
                n_cov = len(cur_lines)
                for ln in cur_lines:
                    line_hits.setdefault(ln, []).append((n_cov, "sec", idx))

            if collect_full_coverage:
                # Also cover constraints, traces, and (for ref) wire/ledger golden vectors so `all_covered` is 100% complete!
                errs_cov: list[str] = []
                if target_key == "ref":
                    sp.verify_all_vectors(preloaded_vectors, reg_codes, True, errs_cov, fail_fast=False)
                else:
                    if "constraints-and-schemas.json" in preloaded_vectors:
                        t1v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
                        for neg in preloaded_vectors["constraints-and-schemas.json"].get("negative_semantic_fixtures", []):
                            t1v.verify_wire_bytes(sl.jcs_encode(neg["object"]))
                    # Traces (matrix & security already ran above!)
                    trace_vecs = {k: v for k, v in preloaded_vectors.items() if k.startswith("trace-")}
                    if trace_vecs:
                        sp.execute_traces_and_matrix(trace_vecs, reg_codes, True, errs_cov, fail_fast=False)

            sys.monitoring.set_events(tool_id, 0)
            sys.monitoring.free_tool_id(tool_id)
            compact: dict[str, list[list[Any]]] = {}
            for ln, entries in line_hits.items():
                entries.sort(key=lambda t: (t[0], t[1], t[2]))
                compact[str(ln)] = [[kind, idx] for _, kind, idx in entries[:24]]
            payload = json.dumps({"hints": compact, "covered": sorted(all_covered) if collect_full_coverage else []}).encode("utf-8")
        except BaseException:
            payload = b"{}"
        try:
            view = memoryview(payload)
            off = 0
            while off < len(view):
                off += os.write(w_fd, view[off : off + 65536])
        finally:
            os.close(w_fd)
            os._exit(0)
    os.close(w_fd)
    buf: list[bytes] = []
    while True:
        b = os.read(r_fd, 65536)
        if not b:
            break
        buf.append(b)
    os.close(r_fd)
    os.waitpid(pid, 0)
    try:
        raw = json.loads(b"".join(buf).decode("utf-8"))
        hints_d = {int(k): [(it[0], int(it[1])) for it in v] for k, v in raw.get("hints", {}).items()}
        cov_s = {int(x) for x in raw.get("covered", [])}
        return hints_d, cov_s
    except Exception:
        return {}, set()


def _run_forked_oracle(
    repo_copy: Path,
    target_key: str,
    preloaded_vectors: dict[str, dict[str, Any]] | None,
    reg_codes: set[str],
    preloaded_schema_store: dict[str, Any] | None = None,
    hint_cases: list[tuple[str, dict[str, Any]]] | None = None,
    timeout_s: float = 120.0,
    vectors_only: bool = False,
) -> tuple[str, str]:
    """Run the exact oracle in an isolated COW-forked child inheriting pre-parsed vectors & compiled schemas."""
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        os.close(devnull)
        outcome, tail = "survived", ""
        try:
            os.chdir(str(repo_copy))
            sys.dont_write_bytecode = True
            if str(repo_copy / "tools") not in sys.path:
                sys.path.insert(0, str(repo_copy / "tools"))
            if target_key == "adapter":
                import nc_rpc_adapter as nca  # type: ignore[import-not-found]
                nca.self_test()
            elif target_key == "verifier":
                import seallink_verifier as sv  # type: ignore[import-not-found]
                if preloaded_schema_store is not None and hasattr(sv, "_SCHEMA_REGISTRY_STATE"):
                    sv._SCHEMA_REGISTRY_STATE = {
                        **preloaded_schema_store,
                        "validators": dict(preloaded_schema_store["validators"]),
                    }
                import seallink_ref as sl  # type: ignore[import-not-found]
                import build_refusal_matrix as rm  # type: ignore[import-not-found]
                import build_security_suite as bss  # type: ignore[import-not-found]
                import speclint as sp  # type: ignore[import-not-found]
                assert preloaded_vectors is not None
                errs: list[str] = []
                # Coverage-guided fast-kill hint probe FIRST (pure ordering hint; kills ~97% of mutants in ~10ms
                # via portable conformance vectors BEFORE falling back to sv.self_test() & full oracle!)
                if hint_cases:
                    for hkind, hcase in hint_cases:
                        run_hc = hcase
                        if hcase.get("module") == "core" and "enabled_modules" not in hcase.get("inputs", {}):
                            run_hc = {**hcase, "inputs": {**hcase["inputs"], "enabled_modules": ["core"]}}
                        if hkind == "mat":
                            got_m = rm.execute_matrix_case(run_hc, require_jsonschema=True)
                            if got_m != hcase["expected_refusal"]:
                                errs.append(f"refusal-coverage-matrix '{hcase['code']}': expected {hcase['expected_refusal']}, got {got_m!r}")
                                break
                        else:
                            gv, gc = bss.execute_security_case(run_hc, require_jsonschema=True)
                            if gv != hcase["expected_verdict"] or gc != hcase.get("expected_refusal"):
                                errs.append(f"security-conformance '{hcase['id']}': expected {(hcase['expected_verdict'], hcase.get('expected_refusal'))}, got {(gv, gc)}")
                                break
                # Run verifier-exercising constraints fixtures next (fast!)
                if not errs and "constraints-and-schemas.json" in preloaded_vectors:
                    t1v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
                    for neg in preloaded_vectors["constraints-and-schemas.json"].get("negative_semantic_fixtures", []):
                        ok_w, code_w = t1v.verify_wire_bytes(sl.jcs_encode(neg["object"]))
                        if neg["expected_refusal"] == "GRANT_TEXT_FORBIDDEN":
                            if not ok_w or "terms_text" not in neg["object"]["payload"]:
                                errs.append(f"semantic fixture '{neg['id']}' unexpected wire failure {code_w}")
                                break
                        elif ok_w or code_w != neg["expected_refusal"]:
                            errs.append(f"semantic fixture '{neg['id']}' expected {neg['expected_refusal']}, got {(ok_w, code_w)}")
                            break
                # Run verifier unit regression suite ONLY when NOT in --vectors-only mode (D19-DEC-10B)!
                if not errs and (not vectors_only) and hasattr(sv, "self_test"):
                    sv.self_test()
                if not errs:
                    sp.execute_traces_and_matrix(preloaded_vectors, reg_codes, True, errs, fail_fast=True)
                if errs:
                    outcome, tail = "semantic_fail", str(errs[0])[:140]
            else:
                import seallink_ref as sl  # type: ignore[import-not-found]
                if not vectors_only:
                    sl.self_test()
                import seallink_verifier as sv  # type: ignore[import-not-found]
                if preloaded_schema_store is not None and hasattr(sv, "_SCHEMA_REGISTRY_STATE"):
                    sv._SCHEMA_REGISTRY_STATE = {
                        **preloaded_schema_store,
                        "validators": dict(preloaded_schema_store["validators"]),
                    }
                import build_refusal_matrix as rm  # type: ignore[import-not-found]
                import build_security_suite as bss  # type: ignore[import-not-found]
                import speclint as sp  # type: ignore[import-not-found]
                assert preloaded_vectors is not None
                errs = []
                if vectors_only and hint_cases:
                    for hkind, hcase in hint_cases:
                        run_hc = hcase
                        if hcase.get("module") == "core" and "enabled_modules" not in hcase.get("inputs", {}):
                            run_hc = {**hcase, "inputs": {**hcase["inputs"], "enabled_modules": ["core"]}}
                        if hkind == "mat":
                            got_m = rm.execute_matrix_case(run_hc, require_jsonschema=True)
                            if got_m != hcase["expected_refusal"]:
                                errs.append(f"refusal-coverage-matrix '{hcase['code']}': expected {hcase['expected_refusal']}, got {got_m!r}")
                                break
                        else:
                            gv, gc = bss.execute_security_case(run_hc, require_jsonschema=True)
                            if gv != hcase["expected_verdict"] or gc != hcase.get("expected_refusal"):
                                errs.append(f"security-conformance '{hcase['id']}': expected {(hcase['expected_verdict'], hcase.get('expected_refusal'))}, got {(gv, gc)}")
                                break
                if not errs:
                    sp.verify_all_vectors(preloaded_vectors, reg_codes, True, errs, fail_fast=True)
                if errs:
                    outcome, tail = "semantic_fail", str(errs[0])[:140]
        except AssertionError as exc:
            # D19-DEC-10B: Production AssertionError (outside self_test/harness) is runtime 'exception', NEVER 'semantic_fail'!
            # Conformance harness files (build_security_suite/build_refusal_matrix/speclint) enforce JSON vector expectations
            # even under --vectors-only; self_test() helpers count ONLY when not vectors_only.
            tb_frames = traceback.extract_tb(exc.__traceback__)
            is_test_assert = False
            if tb_frames:
                last_f = tb_frames[-1]
                fname_key = Path(last_f.filename).name
                if fname_key in HARNESS_FILES:
                    is_test_assert = True
                elif not vectors_only:
                    st_spans = _SHARED_FORK_STATE.get("self_test_ranges", {}).get(fname_key, [])
                    if last_f.name in ("self_test", "_self_test_impl", "run_verifier_mutation_tests") or any(
                        lo <= last_f.lineno <= hi for lo, hi in st_spans
                    ):
                        is_test_assert = True
            outcome = "semantic_fail" if is_test_assert else "exception"
            tail = f"AssertionError({tb_frames[-1].name if tb_frames else '?'}): {exc}"[:140]
        except BaseException as exc:
            outcome, tail = "exception", f"{type(exc).__name__}: {exc}"[:140]
        try:
            os.write(w_fd, json.dumps([outcome, tail]).encode("utf-8"))
        finally:
            os.close(w_fd)
            os._exit(0)
    os.close(w_fd)
    chunks: list[bytes] = []
    deadline = time.monotonic() + timeout_s
    timed_out = False
    try:
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                break
            rlist, _, _ = select.select([r_fd], [], [], min(rem, 0.5))
            if rlist:
                chunk = os.read(r_fd, 4096)
                if not chunk:
                    break
                chunks.append(chunk)
    finally:
        os.close(r_fd)
    if timed_out:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)
        return "timeout", "timeout"
    _, status = os.waitpid(pid, 0)
    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
    if raw:
        try:
            res = json.loads(raw)
            return str(res[0]), str(res[1])
        except Exception:
            pass
    if status != 0:
        return "exception", f"child exited with status {status}"
    return "survived", ""


def _worker_run(args: tuple[int, list[dict[str, Any]], str, bool, bool]) -> list[dict[str, Any]]:
    wid, chunk, py_exe, strict_semantic, vectors_only = args
    if not chunk:
        return []
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"seallink-mut-{wid}-"))
    try:
        repo_copy = tmp_dir / "repo"
        shutil.copytree(
            ROOT,
            repo_copy,
            ignore=shutil.ignore_patterns(".git", "site", "__pycache__", "*.pyc", "dist", ".temp"),
        )
        use_fork = hasattr(os, "fork")
        preloaded_vectors: dict[str, dict[str, Any]] | None = _SHARED_FORK_STATE.get("preloaded_vectors")
        preloaded_schema_store: dict[str, Any] | None = _SHARED_FORK_STATE.get("preloaded_schema_store")
        reg_codes: set[str] = _SHARED_FORK_STATE.get("reg_codes", set())
        line_hints_by_t: dict[str, dict[int, list[tuple[str, int]]]] = _SHARED_FORK_STATE.get("line_hints_by_target", {})
        covered_by_t: dict[str, set[int]] = _SHARED_FORK_STATE.get("covered_by_target", {})
        sec_cases: list[dict[str, Any]] = []
        mat_cases: list[dict[str, Any]] = []
        sec_by_id: dict[str, dict[str, Any]] = {}
        if use_fork and any(s["target"] != "adapter" for s in chunk):
            if preloaded_vectors is None:
                reg_codes = _load_registered_refusal_codes()
                preloaded_vectors = {
                    p.name: json.loads(p.read_text(encoding="utf-8"))
                    for p in sorted((repo_copy / "vectors").glob("*.json"))
                }
            if preloaded_schema_store is None:
                preloaded_schema_store = _preload_schema_store(repo_copy)
            sec_cases = preloaded_vectors.get("security-conformance.json", {}).get("cases", [])
            mat_cases = preloaded_vectors.get("refusal-coverage-matrix.json", {}).get("cases", [])
            for sc in sec_cases:
                if isinstance(sc, dict) and isinstance(sc.get("id"), str):
                    sec_by_id[sc["id"]] = sc
        func_hints: dict[str, list[str]] = {}
        orig_by_file: dict[str, list[str]] = {}
        results: list[dict[str, Any]] = []
        last_rel: str | None = None
        for s in chunk:
            # Exact coverage short-circuit for --vectors-only: if ZERO lines of the enclosing function-body statement
            # executed during the complete deterministic baseline oracle run, mutating it is provably `survived`.
            cov_t = covered_by_t.get(s["target"])
            if vectors_only and cov_t and s["function"] != "<module>":
                lo_c = int(s.get("stmt_lo", s["line"]))
                hi_c = int(s.get("stmt_hi", s.get("end_line", s["line"])))
                if not any(ln_c in cov_t for ln_c in range(lo_c, hi_c + 1)):
                    results.append({
                        **s,
                        "outcome": "survived",
                        "killed": False,
                        "tail": "uncovered_in_vectors_only",
                    })
                    continue
            rel = s["file"]
            if rel not in orig_by_file:
                orig_by_file[rel] = (repo_copy / rel).read_text(encoding="utf-8").splitlines()
            if last_rel is not None and last_rel != rel:
                (repo_copy / last_rel).write_text("\n".join(orig_by_file[last_rel]) + "\n", encoding="utf-8")
            last_rel = rel
            tf = repo_copy / rel
            tf.write_text(_apply_mutation(orig_by_file[rel], s), encoding="utf-8")
            if use_fork:
                hint_objs: list[tuple[str, dict[str, Any]]] | None = None
                line_hints = line_hints_by_t.get(s["target"], {})
                if s["target"] in ("verifier", "ref") and (s["target"] == "verifier" or vectors_only):
                    h_list: list[tuple[str, dict[str, Any]]] = []
                    seen_h: set[tuple[str, int]] = set()
                    # Exact line coverage hints first (and adjacent lines for multi-line conditionals)
                    for probe_ln in (s["line"], s["line"] - 1, s["line"] + 1):
                        for hkind, hidx in line_hints.get(probe_ln, ()):
                            if (hkind, hidx) in seen_h:
                                continue
                            seen_h.add((hkind, hidx))
                            if hkind == "mat" and 0 <= hidx < len(mat_cases):
                                h_list.append(("mat", mat_cases[hidx]))
                            elif hkind == "sec" and 0 <= hidx < len(sec_cases):
                                h_list.append(("sec", sec_cases[hidx]))
                            if len(h_list) >= 20:
                                break
                        if len(h_list) >= 20:
                            break
                    for cid in func_hints.get(s["function"], ()):
                        if cid in sec_by_id:
                            h_list.append(("sec", sec_by_id[cid]))
                    if h_list:
                        hint_objs = h_list
                outcome, tail = _run_forked_oracle(
                    repo_copy,
                    s["target"],
                    preloaded_vectors,
                    reg_codes,
                    preloaded_schema_store,
                    hint_objs,
                    timeout_s=120.0,
                    vectors_only=vectors_only,
                )
                if outcome == "semantic_fail" and tail.startswith("security-conformance '"):
                    cid_hit = tail.split("'", 2)[1]
                    if cid_hit in sec_by_id:
                        hl = func_hints.setdefault(s["function"], [])
                        if cid_hit in hl:
                            hl.remove(cid_hit)
                        hl.insert(0, cid_hit)
                        if len(hl) > 8:
                            del hl[8:]
            else:
                try:
                    proc = subprocess.run(
                        _oracle_cmd(py_exe, s["target"], vectors_only=vectors_only),
                        cwd=str(repo_copy),
                        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )
                    outcome, tail = _classify_outcome(proc, vectors_only=vectors_only)
                except subprocess.TimeoutExpired:
                    outcome, tail = "timeout", "timeout"
            killed = (outcome == "semantic_fail") if strict_semantic else (outcome != "survived")
            results.append({**s, "outcome": outcome, "killed": killed, "tail": tail})
        if last_rel is not None:
            (repo_copy / last_rel).write_text("\n".join(orig_by_file[last_rel]) + "\n", encoding="utf-8")
        return results
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Multi-file multi-operator AST mutation auditor over seallink_verifier.py, seallink_ref.py, and nc_rpc_adapter.py."
    )
    parser.add_argument(
        "--target",
        choices=["verifier", "ref", "adapter", "all"],
        default="all",
        help="Target file(s) to audit (default: all)",
    )
    parser.add_argument(
        "--mode",
        choices=["refusal-return", "wrong-code", "boundary", "logic", "all"],
        default="refusal-return",
        help="Mutation operator mode (default: refusal-return)",
    )
    parser.add_argument("--workers", type=int, default=min(12, max(1, os.cpu_count() or 4)), help="Parallel worker processes")
    parser.add_argument("--min-kill-pct", type=float, default=100.0, help="Minimum kill percentage required for exit 0")
    parser.add_argument("--min-sites", type=int, default=0, help="Explicit minimum site count override (0 = use conformance/floor.json)")
    parser.add_argument("--strict-semantic", action="store_true", help="Count only semantic_fail (not uncaught exception/timeout) as killed")
    parser.add_argument("--vectors-only", action="store_true", help="Honest portable conformance oracle: run strictly vectors/*.json + schemas/ with ZERO Python self_test() calls (D19-DEC-10B)")
    parser.add_argument("--list-sites", action="store_true", help="Print enumerated site counts/summary without running mutants")
    parser.add_argument("--functions", help="Optional comma-separated function names filter (development spot-check only)")
    parser.add_argument("--json-out", help="Optional path to write full JSON mutation report")
    args = parser.parse_args()

    fn_filter = {f.strip() for f in args.functions.split(",") if f.strip()} if args.functions else None
    if args.vectors_only and args.target == "adapter":
        print("ERROR: --vectors-only is not applicable to --target adapter (nc_rpc_adapter.py has no JSON vector suite).", file=sys.stderr)
        return 1
    target_keys = (["verifier", "ref"] if args.vectors_only else ["verifier", "ref", "adapter"]) if args.target == "all" else [args.target]
    sites: list[dict[str, Any]] = []
    counts_by_tm: dict[tuple[str, str], int] = {}
    for tk in target_keys:
        tk_sites = enumerate_sites(ROOT / TARGET_FILES[tk], mode=args.mode, target_key=tk)
        if fn_filter is not None:
            tk_sites = [s for s in tk_sites if s["function"] in fn_filter]
        sites.extend(tk_sites)
        for s in tk_sites:
            k_tm = (s["target"], s["op"])
            counts_by_tm[k_tm] = counts_by_tm.get(k_tm, 0) + 1

    # Enforce non-empty sites & floor.json minimums (blocks vacuous 0/0 = 100.0%)
    if not sites:
        print(f"ERROR: 0 mutation sites enumerated for target={args.target}, mode={args.mode} (vacuous audit refused).", file=sys.stderr)
        return 1
    if args.min_sites and len(sites) < args.min_sites:
        print(f"ERROR: enumerated {len(sites)} sites < --min-sites {args.min_sites}.", file=sys.stderr)
        return 1
    if fn_filter is None:
        floors = _load_min_sites_floor()
        modes_req = ["refusal-return", "wrong-code", "boundary", "logic"] if args.mode == "all" else [args.mode]
        for tk in target_keys:
            for m_op in modes_req:
                fl_min = floors.get(tk, {}).get(m_op)
                if isinstance(fl_min, int) and counts_by_tm.get((tk, m_op), 0) < fl_min:
                    print(
                        f"ERROR: conformance/floor.json mutation site floor violated for ({tk}, {m_op}): "
                        f"actual={counts_by_tm.get((tk, m_op), 0)} < min={fl_min}.",
                        file=sys.stderr,
                    )
                    return 1

    if args.list_sites:
        print(f"Enumerated {len(sites)} mutation sites [target={args.target}, mode={args.mode}]:")
        for (tk, op_n), cnt in sorted(counts_by_tm.items()):
            print(f"  * {TARGET_FILES[tk]:28s} | {op_n:15s}: {cnt}")
        return 0

    # Mandatory green baseline check before running mutants (D17-H27)
    base_ok, base_err = _run_baseline(target_keys, sys.executable, vectors_only=args.vectors_only)
    if not base_ok:
        print(f"ERROR: {base_err}", file=sys.stderr)
        return 1

    t0 = time.monotonic()
    # Pre-load immutable vectors, compiled schemas, and coverage-guided line hints ONCE in parent before fork()!
    use_fork_pool = hasattr(os, "fork") and "fork" in multiprocessing.get_all_start_methods()
    _SHARED_FORK_STATE["self_test_ranges"] = _collect_self_test_line_ranges(ROOT)
    if use_fork_pool and any(tk != "adapter" for tk in target_keys):
        reg_codes_p = _load_registered_refusal_codes()
        pre_vecs_p = {
            p.name: json.loads(p.read_text(encoding="utf-8"))
            for p in sorted((ROOT / "vectors").glob("*.json"))
        }
        pre_store_p = _preload_schema_store(ROOT)
        line_hints_by_t_p: dict[str, dict[int, list[tuple[str, int]]]] = {}
        covered_by_t_p: dict[str, set[int]] = {}
        for tk_h in target_keys:
            if tk_h == "verifier" or (tk_h == "ref" and args.vectors_only):
                lh_tk, cov_tk = _collect_target_coverage_and_hints(
                    tk_h,
                    pre_vecs_p,
                    pre_store_p,
                    reg_codes_p,
                    collect_full_coverage=args.vectors_only,
                )
                line_hints_by_t_p[tk_h] = lh_tk
                if cov_tk:
                    covered_by_t_p[tk_h] = cov_tk
        if target_keys == ["verifier"]:
            sys.dont_write_bytecode = True
            if str(ROOT / "tools") not in sys.path:
                sys.path.insert(0, str(ROOT / "tools"))
            import seallink_ref as _pre_sl  # noqa: F401  # type: ignore[import-not-found]
        _SHARED_FORK_STATE["reg_codes"] = reg_codes_p
        _SHARED_FORK_STATE["preloaded_vectors"] = pre_vecs_p
        _SHARED_FORK_STATE["preloaded_schema_store"] = pre_store_p
        _SHARED_FORK_STATE["line_hints_by_target"] = line_hints_by_t_p
        _SHARED_FORK_STATE["covered_by_target"] = covered_by_t_p
    # Balanced round-robin across workers prevents any single large function from creating a straggler core.
    chunks = [sites[i :: args.workers] for i in range(args.workers)]
    all_results: list[dict[str, Any]] = []
    pool_kw: dict[str, Any] = {"max_workers": args.workers}
    if use_fork_pool:
        pool_kw["mp_context"] = multiprocessing.get_context("fork")
    with concurrent.futures.ProcessPoolExecutor(**pool_kw) as pool:
        futs = [pool.submit(_worker_run, (wid, ch, sys.executable, args.strict_semantic, args.vectors_only)) for wid, ch in enumerate(chunks) if ch]
        for f in concurrent.futures.as_completed(futs):
            all_results.extend(f.result())
    all_results.sort(key=lambda r: (r["target"], r["op"], r["line"], r.get("c0", 0)))
    elapsed = time.monotonic() - t0

    by_op: dict[str, dict[str, int]] = {}
    by_target: dict[str, dict[str, int]] = {}
    for r in all_results:
        for grp, key in ((by_op, r["op"]), (by_target, r["target"])):
            st = grp.setdefault(key, {"total": 0, "semantic_fail": 0, "exception": 0, "timeout": 0, "survived": 0, "killed": 0})
            st["total"] += 1
            st[r["outcome"]] += 1
            if r["killed"]:
                st["killed"] += 1

    total = len(all_results)
    killed = sum(1 for r in all_results if r["killed"])
    survived = [r for r in all_results if not r["killed"]]
    sem_n = sum(1 for r in all_results if r["outcome"] == "semantic_fail")
    exc_n = sum(1 for r in all_results if r["outcome"] == "exception")
    tmo_n = sum(1 for r in all_results if r["outcome"] == "timeout")
    pct = 100.0 * killed / total

    print(
        f"Mutation audit [target={args.target}, mode={args.mode}, strict_semantic={args.strict_semantic}, vectors_only={args.vectors_only}] "
        f"complete in {elapsed:.1f}s ({args.workers} workers): "
        f"{killed}/{total} killed ({pct:.1f}%) | "
        f"semantic_fail={sem_n}, exception={exc_n}, timeout={tmo_n}, not_killed={len(survived)}."
    )
    if len(by_target) > 1:
        for tk, st in by_target.items():
            tk_pct = 100.0 * st["killed"] / st["total"] if st["total"] else 0.0
            print(
                f"  * {TARGET_FILES[tk]:28s}: {st['killed']:4d}/{st['total']:4d} ({tk_pct:5.1f}%) "
                f"[semantic_fail={st['semantic_fail']}, exception={st['exception']}, timeout={st['timeout']}, survived={st['survived']}]"
            )
    if len(by_op) > 1:
        for op_name, st in by_op.items():
            op_pct = 100.0 * st["killed"] / st["total"] if st["total"] else 0.0
            print(
                f"  - {op_name:15s}: {st['killed']:4d}/{st['total']:4d} ({op_pct:5.1f}%) "
                f"[semantic_fail={st['semantic_fail']}, exception={st['exception']}, timeout={st['timeout']}, survived={st['survived']}]"
            )
    if survived:
        print("\nSurviving / unkilled sites:")
        for r in survived:
            print(f"  [{r['target']:8s}|{r['op']:14s}|{r['outcome']:13s}] L{r['line']:5d} [{r['function']}] {r['code']:28s} | {r['text']}")
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(
                {
                    "target": args.target,
                    "mode": args.mode,
                    "strict_semantic": args.strict_semantic,
                    "vectors_only": args.vectors_only,
                    "total": total,
                    "killed": killed,
                    "semantic_fail": sem_n,
                    "exception": exc_n,
                    "timeout": tmo_n,
                    "survived": len(survived),
                    "kill_pct": round(pct, 2),
                    "by_target": by_target,
                    "by_operator": by_op,
                    "results": all_results,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    return 0 if pct >= args.min_kill_pct else 1


if __name__ == "__main__":
    sys.exit(main())
