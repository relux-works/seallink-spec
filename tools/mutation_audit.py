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
from collections import Counter
import io
import functools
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
SECURITY_SHARD_NAMES: tuple[str, ...] = (
    "security-conformance-01-wire-identity-origin.json",
    "security-conformance-02-logs-contracts-spv.json",
    "security-conformance-03-grants-sessions-modules.json",
)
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
    "build_pqc_wire_v2_suite.py",
    "build_controller_continuity_v2_suite.py",
    "build_core_authority_v2_suite.py",
    "build_product_modules_v2_suite.py",
    "build_curator_interop_v2_suite.py",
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


def _no_duplicate_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Strict JSON object_pairs_hook rejecting duplicate keys at any nesting depth (D25-FIX-03 / L01)."""
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key {k!r}")
        obj[k] = v
    return obj


def load_floor_json_strict(path: Path) -> tuple[dict[str, Any] | None, list[str]]:
    """Shared strict duplicate-key-rejecting loader + closed top-level & nested validator for
    conformance/floor.json, invoked identically by tools/speclint.py, tools/mutation_audit.py,
    tools/verify_rc1_gate.py and the CI aggregate floor gates (D25-FIX-03 / L01, RT-B H-S6-07).
    `required_vector_suites` must be exactly the pinned 16 suites in canonical order."""
    pinned_vector_suites = [
        "constraints-and-schemas.json",
        "controller-continuity-v2.json",
        "core-authority-v2.json",
        "curator-interop-v2.json",
        "ledger-scripts-and-opreturn.json",
        "pqc-wire-v2.json",
        "product-modules-v2.json",
        "refusal-coverage-matrix.json",
        "security-conformance-01-wire-identity-origin.json",
        "security-conformance-02-logs-contracts-spv.json",
        "security-conformance-03-grants-sessions-modules.json",
        "trace-01-mail-offline-revoke.json",
        "trace-02-guardian-succession-assent.json",
        "trace-03-delegation-pool-single-use.json",
        "trace-04-agent-guardian-intake.json",
        "wire-jcs-and-hashes.json",
    ]
    if not path.is_file():
        return None, ["Missing required conformance/floor.json"]
    try:
        raw_doc = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_json_pairs)
    except Exception as exc:
        return None, [f"conformance/floor.json: invalid JSON ({exc})"]
    errs = _validate_floor_schema(raw_doc)
    if not errs and raw_doc.get("required_vector_suites") != pinned_vector_suites:
        errs = [
            "conformance/floor.json: 'required_vector_suites' must be exactly the pinned 16 suites in canonical order "
            f"(missing={sorted(set(pinned_vector_suites) - set(raw_doc['required_vector_suites']))}, "
            f"extra={sorted(set(raw_doc['required_vector_suites']) - set(pinned_vector_suites))})"
        ]
    if errs:
        return None, errs
    return raw_doc, []


def _load_min_sites_floor() -> dict[str, dict[str, int]]:
    doc, errs = load_floor_json_strict(ROOT / "conformance" / "floor.json")
    if errs or not isinstance(doc, dict):
        return {}
    out = doc.get("mutation_min_sites", {})
    return out if isinstance(out, dict) else {}


def _load_min_kill_pct_floor() -> dict[str, Any]:
    """Load mutation_min_kill_pct floors directly from conformance/floor.json (D20-DEC-10, D25-FIX-03)."""
    doc, errs = load_floor_json_strict(ROOT / "conformance" / "floor.json")
    if errs or not isinstance(doc, dict):
        return {}
    out = doc.get("mutation_min_kill_pct", {})
    return out if isinstance(out, dict) else {}


def _validate_floor_schema(doc: dict[str, Any]) -> list[str]:
    """Enforce strict closed schema (top-level AND nested mutation sections) on conformance/floor.json (D21-FIX-28, D23-FIX-14 / R22-7 L3)."""
    errs: list[str] = []
    req_top_keys = {
        "description",
        "min_normative_docs",
        "min_unique_rule_ids",
        "min_object_types",
        "min_refusal_codes",
        "min_schemas",
        "required_vector_suites",
        "min_matrix_cases",
        "min_security_cases",
        "min_security_refuse_cases",
        "min_vector_checks",
        "min_exec_checks",
        "min_schema_checks",
        "mutation_min_sites",
        "mutation_min_kill_pct",
    }
    if not isinstance(doc, dict):
        return ["conformance/floor.json: top-level must be a JSON object"]
    unknown_top = sorted(set(doc.keys()) - req_top_keys)
    missing_top = sorted(req_top_keys - set(doc.keys()))
    if unknown_top:
        errs.append(f"conformance/floor.json: unknown top-level keys {unknown_top}")
    if missing_top:
        errs.append(f"conformance/floor.json: missing required top-level keys {missing_top}")
    if "description" in doc and (not isinstance(doc["description"], str) or not doc["description"].strip()):
        errs.append("conformance/floor.json: 'description' must be a non-empty string")
    req_suites = doc.get("required_vector_suites")
    if not isinstance(req_suites, list) or not req_suites or not all(isinstance(s, str) and s.strip() for s in req_suites):
        errs.append("conformance/floor.json: 'required_vector_suites' must be a non-empty list of strings")
    elif len(set(req_suites)) != len(req_suites):
        errs.append("conformance/floor.json: 'required_vector_suites' contains duplicate entries")
    for int_k in (
        "min_normative_docs",
        "min_unique_rule_ids",
        "min_object_types",
        "min_refusal_codes",
        "min_schemas",
        "min_matrix_cases",
        "min_security_cases",
        "min_security_refuse_cases",
        "min_vector_checks",
        "min_exec_checks",
        "min_schema_checks",
    ):
        if int_k in doc:
            iv = doc[int_k]
            if not isinstance(iv, int) or isinstance(iv, bool) or iv < 0:
                errs.append(f"conformance/floor.json: '{int_k}' must be a non-negative integer (got {iv!r})")
    valid_targets = {"verifier", "ref", "adapter"}
    req_ops_by_target = {
        "ref": {"refusal-return", "wrong-code", "boundary", "logic"},
        "verifier": {"refusal-return", "wrong-code", "boundary", "logic"},
        "adapter": {"refusal-return", "boundary", "logic"},
    }
    valid_vo_modes = {"all", "refusal-return", "wrong-code", "boundary", "logic"}
    ms = doc.get("mutation_min_sites")
    if not isinstance(ms, dict):
        errs.append("conformance/floor.json: missing or non-object 'mutation_min_sites'")
    else:
        for req_t in sorted(valid_targets):
            if req_t not in ms:
                errs.append(f"conformance/floor.json: missing required mutation_min_sites target '{req_t}'")
        for tk, ops_map in ms.items():
            if tk not in valid_targets:
                errs.append(f"conformance/floor.json: unknown mutation_min_sites target '{tk}'")
            elif not isinstance(ops_map, dict):
                errs.append(f"conformance/floor.json: mutation_min_sites.{tk} must be an object")
            else:
                req_ops = req_ops_by_target[tk]
                for req_op in sorted(req_ops):
                    if req_op not in ops_map:
                        errs.append(f"conformance/floor.json: missing required mutation_min_sites.{tk}.{req_op}")
                for opk, opv in ops_map.items():
                    if opk not in req_ops:
                        errs.append(f"conformance/floor.json: unknown mutation_min_sites.{tk} op '{opk}'")
                    elif not isinstance(opv, int) or isinstance(opv, bool) or opv < 0:
                        errs.append(f"conformance/floor.json: mutation_min_sites.{tk}.{opk} must be non-negative int")
    mk = doc.get("mutation_min_kill_pct")
    if not isinstance(mk, dict):
        errs.append("conformance/floor.json: missing or non-object 'mutation_min_kill_pct'")
    else:
        for bkt in mk:
            if bkt not in ("full", "vectors_only"):
                errs.append(f"conformance/floor.json: unknown mutation_min_kill_pct bucket '{bkt}'")
        full_b = mk.get("full")
        if not isinstance(full_b, dict):
            errs.append("conformance/floor.json: missing 'mutation_min_kill_pct.full'")
        else:
            for req_t in sorted(valid_targets):
                if req_t not in full_b:
                    errs.append(f"conformance/floor.json: missing required mutation_min_kill_pct.full.{req_t}")
            for tk, val in full_b.items():
                if tk not in valid_targets:
                    errs.append(f"conformance/floor.json: unknown mutation_min_kill_pct.full target '{tk}'")
                elif not isinstance(val, (int, float)) or isinstance(val, bool) or not (0.0 <= float(val) <= 100.0):
                    errs.append(f"conformance/floor.json: invalid mutation_min_kill_pct.full.{tk}={val!r}")
        vo_b = mk.get("vectors_only")
        if not isinstance(vo_b, dict):
            errs.append("conformance/floor.json: missing 'mutation_min_kill_pct.vectors_only'")
        else:
            for req_vt in ("verifier", "ref"):
                if req_vt not in vo_b:
                    errs.append(f"conformance/floor.json: missing required mutation_min_kill_pct.vectors_only.{req_vt}")
            for tk, val in vo_b.items():
                if tk not in ("verifier", "ref"):
                    errs.append(f"conformance/floor.json: unknown mutation_min_kill_pct.vectors_only target '{tk}'")
                elif not isinstance(val, dict):
                    errs.append(f"conformance/floor.json: mutation_min_kill_pct.vectors_only.{tk} must be an object with explicit mode floors")
                else:
                    for req_m in sorted(valid_vo_modes):
                        if req_m not in val:
                            errs.append(f"conformance/floor.json: missing required mutation_min_kill_pct.vectors_only.{tk}.{req_m}")
                    for mk_m, mv in val.items():
                        if mk_m not in valid_vo_modes:
                            errs.append(f"conformance/floor.json: unknown mutation_min_kill_pct.vectors_only.{tk}.{mk_m}")
                        elif not isinstance(mv, (int, float)) or isinstance(mv, bool) or not (0.0 <= float(mv) <= 100.0):
                            errs.append(f"conformance/floor.json: invalid mutation_min_kill_pct.vectors_only.{tk}.{mk_m}={mv!r}")
    return errs


def _floor_kill_pct(
    floor_cfg: dict[str, Any],
    *,
    target_key: str,
    mode: str,
    vectors_only: bool,
) -> float | None:
    bucket = floor_cfg.get("vectors_only" if vectors_only else "full")
    if not isinstance(bucket, dict):
        return None
    val = bucket.get(target_key)
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    if isinstance(val, dict):
        m_val = val.get(mode)
        if isinstance(m_val, (int, float)) and not isinstance(m_val, bool):
            return float(m_val)
    return None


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
        if isinstance(sub, (ast.For, ast.comprehension)) and isinstance(sub.iter, ast.Name) and sub.iter.id == var_name:
            return True
        if isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Name) and sub.value.id == var_name:
            if any(isinstance(t, (ast.Tuple, ast.List)) for t in sub.targets):
                return True
        if isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Name) and sub.func.id == var_name:
                return True
            if isinstance(sub.func, ast.Name) and sub.func.id in ("len", "int", "bytes", "str", "list", "dict", "set"):
                if any(isinstance(a, ast.Name) and a.id == var_name for a in sub.args):
                    return True
        if isinstance(sub, (ast.Compare, ast.BinOp)):
            if isinstance(sub, ast.Compare):
                for op_c, comp_c in zip(sub.ops, sub.comparators):
                    if isinstance(op_c, (ast.In, ast.NotIn)) and isinstance(comp_c, ast.Name) and comp_c.id == var_name:
                        return True
            # `x > 0`, `x + 1` fail with TypeError if x is None
            if any(isinstance(c, ast.Name) and c.id == var_name for c in ast.iter_child_nodes(sub)):
                if not (isinstance(sub, ast.Compare) and all(isinstance(op, (ast.Is, ast.IsNot, ast.Eq, ast.NotEq)) for op in sub.ops)):
                    return True
    return False


def _null_or_type_guard_names(test_node: ast.AST) -> set[str]:
    """Extract variable names whose null/type safety is guarded by `test_node` (e.g. `x is None`, `isinstance(x, ...)`)."""
    names: set[str] = set()
    if isinstance(test_node, ast.UnaryOp) and isinstance(test_node.op, ast.Not):
        inner = test_node.operand
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name) and inner.func.id in ("isinstance", "hasattr", "callable") and inner.args:
            if isinstance(inner.args[0], ast.Name):
                names.add(inner.args[0].id)
            elif isinstance(inner.args[0], (ast.Attribute, ast.Subscript)):
                names.add(ast.dump(inner.args[0]))
    elif isinstance(test_node, ast.Compare):
        if len(test_node.ops) == 1 and isinstance(test_node.ops[0], (ast.Is, ast.IsNot)):
            if isinstance(test_node.comparators[0], ast.Constant) and test_node.comparators[0].value is None:
                if isinstance(test_node.left, ast.Name):
                    names.add(test_node.left.id)
                elif isinstance(test_node.left, (ast.Attribute, ast.Subscript)):
                    names.add(ast.dump(test_node.left))
    elif isinstance(test_node, ast.Call) and isinstance(test_node.func, ast.Name) and test_node.func.id in ("isinstance", "hasattr", "callable") and test_node.args:
        if isinstance(test_node.args[0], ast.Name):
            names.add(test_node.args[0].id)
        elif isinstance(test_node.args[0], (ast.Attribute, ast.Subscript)):
            names.add(ast.dump(test_node.args[0]))
    elif isinstance(test_node, ast.BoolOp):
        for v in test_node.values:
            names.update(_null_or_type_guard_names(v))
    return names


def _expr_uses_guarded_ref(rhs: ast.AST, ref: str) -> bool:
    """Return True iff `rhs` dereferences/operates on guarded name or expression dump `ref`."""
    if _expr_dereferences_name(rhs, ref):
        return True
    for sub in ast.walk(rhs):
        if isinstance(sub, (ast.Attribute, ast.Subscript)) and ast.dump(sub.value) == ref:
            return True
        if isinstance(sub, ast.Assign) and isinstance(sub.value, (ast.Attribute, ast.Subscript)) and ast.dump(sub.value) == ref:
            if any(isinstance(t, (ast.Tuple, ast.List)) for t in sub.targets):
                return True
        if isinstance(sub, (ast.For, ast.comprehension)) and isinstance(sub.iter, (ast.Attribute, ast.Subscript)) and ast.dump(sub.iter) == ref:
            return True
        if isinstance(sub, ast.Call) and any(
            (isinstance(a, ast.Name) and a.id == ref) or (isinstance(a, (ast.Attribute, ast.Subscript)) and ast.dump(a) == ref)
            for a in sub.args
        ):
            return True
        if isinstance(sub, (ast.Compare, ast.BinOp)):
            if any(isinstance(c, (ast.Attribute, ast.Subscript)) and ast.dump(c) == ref for c in ast.iter_child_nodes(sub)):
                if not (isinstance(sub, ast.Compare) and all(isinstance(op, (ast.Is, ast.IsNot, ast.Eq, ast.NotEq)) for op in sub.ops)):
                    return True
    return False


def _is_short_circuit_guard(lhs: ast.AST, rhs: ast.AST) -> bool:
    """Return True ONLY when `lhs` genuinely guards `rhs` against TypeError/AttributeError/IndexError/KeyError.

    D19-DEC-10B + D20-DEC-10 (R19-10 H-11):
    - Never excludes independent boolean flags (`is_head and ...`, `require_custody_chain and ...`).
    - Only treats a null/type guard `lhs` (`x is not None`, `isinstance(x, ...)`) as guarding `rhs` when `rhs`
      actually dereferences or operates on `x` (so `x is not None and flag_b` is NOT suppressed!).
    """
    if _is_null_or_type_guard(lhs):
        g_refs = _null_or_type_guard_names(lhs)
        if not g_refs:
            return True
        return any(_expr_uses_guarded_ref(rhs, gr) for gr in g_refs)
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


def _is_boolean_valued_boolop(bo: ast.BoolOp) -> bool:
    """Return True iff `bo` is a genuine boolean expression (not a value-fallback like `a or []` or `d.get(k) or ""`)."""
    has_bool_operand = False
    for v in bo.values:
        if isinstance(v, (ast.Dict, ast.List, ast.Set, ast.Tuple)):
            return False
        if isinstance(v, ast.Constant) and not isinstance(v.value, bool):
            return False
        if isinstance(v, (ast.Compare, ast.BoolOp)):
            has_bool_operand = True
        elif isinstance(v, ast.UnaryOp) and isinstance(v.op, ast.Not):
            has_bool_operand = True
        elif isinstance(v, ast.Constant) and isinstance(v.value, bool):
            has_bool_operand = True
        elif isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id in ("bool", "any", "all", "isinstance", "hasattr", "callable"):
            has_bool_operand = True
    return has_bool_operand


def _collect_bool_logic_positions(tree: ast.AST, text: str) -> set[tuple[int, int]]:
    """Collect (line, col) of `and`/`or` tokens belonging to semantic conditional ast.BoolOp expressions."""
    # Map every ast.BoolOp that sits in a genuine boolean condition context (excluding value-fallback `a or []`)
    cond_roots: list[ast.AST] = []
    if_body_by_bo: dict[int, list[ast.stmt]] = {}
    if_next_by_bo: dict[int, list[ast.stmt]] = {}
    ifexp_body_by_bo: dict[int, ast.AST] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.If):
            cond_roots.append(node.test)
            if isinstance(node.test, ast.BoolOp):
                if_body_by_bo[id(node.test)] = node.body
        elif isinstance(node, ast.IfExp):
            cond_roots.append(node.test)
            if isinstance(node.test, ast.BoolOp):
                ifexp_body_by_bo[id(node.test)] = node.body
        elif isinstance(node, ast.Assert):
            cond_roots.append(node.test)
        elif isinstance(node, ast.comprehension):
            cond_roots.extend(node.ifs)
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            cond_roots.append(node.operand)
        elif isinstance(node, ast.Return) and isinstance(node.value, ast.BoolOp):
            # Only boolean-valued returns (at least one Compare/UnaryOp(Not)/bool-predicate Call, not `return a or b`)
            if _is_boolean_valued_boolop(node.value):
                cond_roots.append(node.value)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.BoolOp):
            # D20-DEC-10 (R19-9 M-10, R19-10 H-11): Include boolean-valued Assign/AnnAssign BoolOps
            # (e.g. `consistent = ... and ...`, `recheck_consistent = ... and ...`, `ok = ... and ...`)
            if _is_boolean_valued_boolop(node.value):
                cond_roots.append(node.value)
        for attr_b in ("body", "orelse", "finalbody"):
            stmts_b = getattr(node, attr_b, None)
            if isinstance(stmts_b, list):
                for idx_b in range(len(stmts_b) - 1):
                    cur_s = stmts_b[idx_b]
                    if (
                        isinstance(cur_s, ast.If)
                        and isinstance(cur_s.test, ast.BoolOp)
                        and isinstance(cur_s.test.op, ast.Or)
                        and cur_s.body
                        and isinstance(cur_s.body[-1], (ast.Return, ast.Raise, ast.Continue, ast.Break))
                    ):
                        if_next_by_bo[id(cur_s.test)] = stmts_b[idx_b + 1 : idx_b + 3]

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
        body_nodes = if_body_by_bo.get(id(bo), [])
        ifexp_body = ifexp_body_by_bo.get(id(bo))
        next_nodes = if_next_by_bo.get(id(bo), [])
        for i in range(len(vals) - 1):
            lhs, rhs = vals[i], vals[i + 1]
            # Skip direct Python short-circuit safety guards where inverting connective inevitably crashes with AttributeError/TypeError/IndexError/KeyError.
            # D20-DEC-10 (R19-10 H-11): Check whether any earlier guard actually guards `rhs`'s dereferences (for both `and` and `or`),
            # and for top-level `if` / `IfExp` null/type guards, whether the guarded variable is dereferenced in the guarded body/continuation!
            guard_preds = vals[: i + 1]
            if any(_is_short_circuit_guard(prev, rhs) for prev in guard_preds) or _is_null_or_type_guard(rhs):
                continue
            if op_str == "and" and (body_nodes or ifexp_body is not None):
                body_checks = list(body_nodes) + ([ifexp_body] if ifexp_body is not None else [])
                # If ANY null/type guard in the `and` chain (before OR after `i`) guards a variable dereferenced in the `if` body,
                # mutating `and -> or` at `i` allows bypassing that guard and crashing in the body!
                body_null_guarded = False
                for g_cand in vals:
                    if _is_null_or_type_guard(g_cand):
                        g_refs = _null_or_type_guard_names(g_cand)
                        if any(_expr_uses_guarded_ref(bn, gr) for bn in body_checks for gr in g_refs):
                            body_null_guarded = True
                            break
                    elif isinstance(g_cand, ast.Compare) and len(g_cand.ops) == 1 and isinstance(g_cand.ops[0], ast.In):
                        # `"k" in d` guarding `d["k"]` in body
                        kc = g_cand.left
                        tc = g_cand.comparators[0]
                        if isinstance(kc, ast.Constant) and isinstance(tc, (ast.Name, ast.Attribute)):
                            tc_dump = ast.dump(tc)
                            if any(
                                isinstance(sub, ast.Subscript)
                                and ast.dump(sub.value) == tc_dump
                                and isinstance(sub.slice, ast.Constant)
                                and sub.slice.value == kc.value
                                for bn in body_checks
                                for sub in ast.walk(bn)
                            ):
                                body_null_guarded = True
                                break
                if body_null_guarded:
                    continue
            if op_str == "or" and next_nodes:
                # Early-return `if x is None or ...: return ...` where the immediately following statement dereferences `x`!
                nxt_guarded = False
                if _is_null_or_type_guard(lhs):
                    g_refs = _null_or_type_guard_names(lhs)
                    if any(_expr_uses_guarded_ref(nn, gr) for nn in next_nodes for gr in g_refs):
                        nxt_guarded = True
                elif isinstance(lhs, ast.Compare) and len(lhs.ops) == 1 and isinstance(lhs.ops[0], ast.NotIn):
                    kc = lhs.left
                    tc = lhs.comparators[0]
                    if isinstance(kc, ast.Constant) and isinstance(tc, (ast.Name, ast.Attribute)):
                        tc_dump = ast.dump(tc)
                        if any(
                            isinstance(sub, ast.Subscript)
                            and ast.dump(sub.value) == tc_dump
                            and isinstance(sub.slice, ast.Constant)
                            and sub.slice.value == kc.value
                            for nn in next_nodes
                            for sub in ast.walk(nn)
                        ):
                            nxt_guarded = True
                if nxt_guarded:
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
    idx_ge_len_lines: set[int] = set()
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
            # `if idx < len(seq): ... seq[idx] ...` — mutating `<` -> `<=` always raises IndexError on `seq[idx]`!
            if (
                isinstance(node.test, ast.Compare)
                and len(node.test.ops) == 1
                and isinstance(node.test.ops[0], ast.Lt)
                and isinstance(node.test.left, ast.Name)
                and isinstance(node.test.comparators[0], ast.Call)
                and isinstance(node.test.comparators[0].func, ast.Name)
                and node.test.comparators[0].func.id == "len"
                and node.test.comparators[0].args
                and isinstance(node.test.comparators[0].args[0], ast.Name)
            ):
                idx_nm = node.test.left.id
                seq_nm = node.test.comparators[0].args[0].id
                if any(
                    isinstance(sub, ast.Subscript)
                    and isinstance(sub.value, ast.Name)
                    and sub.value.id == seq_nm
                    and isinstance(sub.slice, ast.Name)
                    and sub.slice.id == idx_nm
                    for bn in node.body
                    for sub in ast.walk(bn)
                ):
                    while_lt_lines.add(node.test.lineno)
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
                    # Early-return bounds guard `if pos >= len(buf): return None` / `if pos + N > len(buf): return None`
                    # immediately followed by direct indexing `buf[pos]` or `struct.unpack_from(..., buf, pos)`!
                    if (
                        isinstance(cur_s.test, ast.Compare)
                        and len(cur_s.test.ops) == 1
                        and isinstance(cur_s.test.ops[0], (ast.GtE, ast.Gt))
                        and isinstance(cur_s.test.comparators[0], ast.Call)
                        and isinstance(cur_s.test.comparators[0].func, ast.Name)
                        and cur_s.test.comparators[0].func.id == "len"
                        and cur_s.test.comparators[0].args
                        and isinstance(cur_s.test.comparators[0].args[0], (ast.Name, ast.Attribute, ast.Subscript))
                    ):
                        buf_dump = ast.dump(cur_s.test.comparators[0].args[0])
                        uses_buf_idx = any(
                            (isinstance(sub, ast.Subscript) and ast.dump(sub.value) == buf_dump)
                            or (
                                isinstance(sub, ast.Call)
                                and isinstance(sub.func, ast.Attribute)
                                and sub.func.attr in ("unpack_from", "unpack")
                                and any(ast.dump(a) == buf_dump for a in sub.args)
                            )
                            for sub in ast.walk(nxt_s)
                        )
                        if uses_buf_idx:
                            unsafe_nxt = True
                            if isinstance(cur_s.test.ops[0], ast.GtE):
                                idx_ge_len_lines.add(cur_s.test.lineno)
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

            # Find ALL registered refusal codes inside single-line OR multi-line return/raise (D18-M15 + D20-DEC-10 multi-code ternary fix!)
            code_matches: list[tuple[int, re.Match[str]]] = []
            for offset_i, cp_i in enumerate(stmt_code_lines):
                for m_i in REFUSAL_CODE_RE.finditer(cp_i):
                    if not reg_codes or m_i.group(1) in reg_codes:
                        code_matches.append((ln + offset_i, m_i))

            ret_val = node.value if isinstance(node, ast.Return) else None
            vr_v = _vr_verdict(ret_val)
            is_false_tuple = (
                isinstance(ret_val, ast.Tuple)
                and len(ret_val.elts) >= 2
                and isinstance(ret_val.elts[0], ast.Constant)
                and ret_val.elts[0].value is False
            )

            if code_matches:
                _first_ln, m = code_matches[0]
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
                    for code_ln, m_wc in code_matches:
                        old_c = m_wc.group(1)
                        new_c = "WIRE_JSON" if old_c != "WIRE_JSON" else "WIRE_SIZE"
                        sites.append({
                            "target": target_key,
                            "file": rel_file,
                            "op": "wrong-code",
                            "line": code_ln,
                            "c0": m_wc.start(1),
                            "c1": m_wc.end(1),
                            "new": new_c,
                            "function": fn_at_line[ln],
                            "code": f"{old_c}->{new_c}",
                            "prev": lines[ln - 2].strip()[:100] if ln > 1 else "",
                            "text": joined_s[:110],
                        })
            elif "refusal-return" in modes and vr_v == "REFUSE":
                # D20-DEC-10 (R19-10 H-11): Dynamic `return VerifierResult("REFUSE", err_var)` without inline literal!
                seen_ret_lines.add(ln)
                sites.append({
                    "target": target_key,
                    "file": rel_file,
                    "op": "refusal-return",
                    "line": ln,
                    "end_line": end_ln,
                    "mut_kind": "admit_vr",
                    "function": fn_at_line[ln],
                    "code": "REFUSE(dynamic)",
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
                if tok.string == ">=" and ln in idx_ge_len_lines:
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
    if proc.returncode < 0:
        # A child killed by a signal (e.g. SIGSEGV = -11) returned no conformance verdict: it is a crash, never a kill.
        return "exception", f"signal {-proc.returncode}: {tail}"[:140]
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


def _run_baseline(
    target_keys: list[str],
    py_exe: str,
    *,
    vectors_only: bool = False,
    baseline_timeout: float = 600.0,
) -> tuple[bool, str, float]:
    checked_cmds: set[tuple[str, ...]] = set()
    max_elapsed = 0.0
    for tk in target_keys:
        cmd = tuple(_oracle_cmd(py_exe, tk, vectors_only=vectors_only))
        if cmd in checked_cmds:
            continue
        checked_cmds.add(cmd)
        t_b0 = time.monotonic()
        try:
            proc = subprocess.run(
                list(cmd),
                cwd=str(ROOT),
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                capture_output=True,
                text=True,
                timeout=baseline_timeout,
            )
        except subprocess.TimeoutExpired:
            max_elapsed = max(max_elapsed, time.monotonic() - t_b0)
            return (
                False,
                f"Unmutated baseline TIMED OUT after {baseline_timeout:.0f}s for {' '.join(cmd)} "
                f"(raise --baseline-timeout if running on slow hardware, D22-FIX-16)",
                max_elapsed,
            )
        max_elapsed = max(max_elapsed, time.monotonic() - t_b0)
        if proc.returncode != 0:
            tail = (proc.stdout + "\n" + proc.stderr).strip()[-400:]
            return False, f"Unmutated baseline failed for {' '.join(cmd)} (exit {proc.returncode}):\n{tail}", max_elapsed
    return True, "", max_elapsed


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
    for p in [*sorted(schemas_dir.glob("*.schema.json")), repo_copy / "conformance/schemas/chainview.schema.json"]:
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


_PQC_SECTIONS = ("primitive_kats", "golden_envelopes", "threshold_envelopes",
                 "hybrid_envelopes", "boundary_cases", "helper_cases")


def _pqc_cases(suite: dict[str, Any]) -> list[dict[str, Any]]:
    """Read immutable unit data without pre-importing targets or suite code."""
    return [case for section in _PQC_SECTIONS for case in suite.get(section, [])]


def _install_pqc_verification_cache(pqc: Any) -> Any:
    """Mutation-only cache of exact immutable primitive inputs, backend pinned."""
    backend = pqc.backend_name()
    library = os.environ.get("SEALLINK_OPENSSL_LIBCRYPTO", "libcrypto.so.3") if backend == "openssl" else None
    if getattr(pqc.verify, "_seallink_mutation_cache", None) == (backend, library):
        return pqc.verify
    original = pqc.verify
    cached = functools.lru_cache(maxsize=16384)(original)
    def verify(alg: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
        current = pqc.backend_name()
        current_library = os.environ.get("SEALLINK_OPENSSL_LIBCRYPTO", "libcrypto.so.3") if current == "openssl" else None
        if (current, current_library) != (backend, library):
            raise RuntimeError("mutation primitive cache backend changed after prewarm")
        if type(alg) is not str or any(type(v) is not bytes for v in (pk, msg, ctx, sig)):
            return original(alg, pk, msg, ctx, sig)
        return cached(alg, pk, msg, ctx, sig)
    verify.cache_info = cached.cache_info
    verify.cache_clear = cached.cache_clear
    verify._seallink_mutation_cache = backend, library
    pqc.verify = verify
    return verify


def _prewarm_pqc_verification(calls: list[list[Any]]) -> None:
    """Warm only primitive byte tuples recorded by the unmodified child oracle.

    No policy, threshold, parser, metadata or envelope result is cached. Target
    modules are imported afresh from every mutated worker checkout. Normal
    verification outside this mutation harness has no persistent result cache.
    """
    if str(ROOT / "tools") not in sys.path:
        sys.path.insert(0, str(ROOT / "tools"))
    import seallink_pqc as pqc
    verify = _install_pqc_verification_cache(pqc)
    for alg, pk, msg, ctx, sig, expected in calls:
        actual = verify(alg, bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(ctx), bytes.fromhex(sig))
        if actual != expected:
            raise RuntimeError("PQC primitive prewarm disagreed with the unmodified oracle")


def _make_worker_repo_copy(tmp_dir: Path) -> Path:
    """Create lightweight worker repo workspace: copy tools/, symlink read-only data directories (~100x less I/O, D20-DEC-10)."""
    repo_copy = tmp_dir / "repo"
    repo_copy.mkdir(parents=True, exist_ok=True)
    for entry in ROOT.iterdir():
        if entry.name in (".git", "site", "__pycache__", "dist", ".temp"):
            continue
        dest = repo_copy / entry.name
        if entry.name == "tools":
            shutil.copytree(entry, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        else:
            os.symlink(str(entry), str(dest))
    return repo_copy


def _collect_targets_coverage_and_hints(
    target_keys: list[str],
    preloaded_vectors: dict[str, dict[str, Any]],
    preloaded_schema_store: dict[str, Any],
    reg_codes: set[str],
    *,
    collect_full_coverage: bool = False,
) -> tuple[dict[str, dict[int, list[tuple[str, Any]]]], dict[str, set[int]], dict[str, dict[int, bool]]]:
    """Run ONE isolated forked pass with Python sys.monitoring to map lines across ALL requested targets (verifier/ref)
    to exact covering units & executed lines (D20-DEC-10: single-pass ~2x faster startup!)."""
    active_tks = [tk for tk in target_keys if tk in ("verifier", "ref")]
    if not hasattr(os, "fork") or not hasattr(sys, "monitoring") or not active_tks:
        return {}, {}, {}
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        os.close(devnull)
        line_hits: dict[str, dict[int, list[tuple[int, str, Any]]]] = {tk: {} for tk in active_tks}
        all_covered: dict[str, set[int]] = {tk: set() for tk in active_tks}
        extra_covered: dict[str, set[int]] = {tk: set() for tk in active_tks}
        try:
            os.chdir(str(ROOT))
            sys.dont_write_bytecode = True
            if str(ROOT / "tools") not in sys.path:
                sys.path.insert(0, str(ROOT / "tools"))
            import seallink_pqc as pqc  # type: ignore[import-not-found]
            primitive_calls: dict[tuple[Any, ...], bool] = {}
            real_verify = pqc.verify
            def record_verify(alg: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
                result = real_verify(alg, pk, msg, ctx, sig)
                if type(alg) is str and all(type(x) is bytes for x in (pk, msg, ctx, sig)):
                    primitive_calls[(alg, pk, msg, ctx, sig)] = result
                return result
            pqc.verify = record_verify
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
            import build_pqc_wire_v2_suite as pq_suite  # type: ignore[import-not-found]
            file_to_tk: dict[str, str] = {}
            if "verifier" in active_tks and sv.__file__:
                file_to_tk[os.path.realpath(sv.__file__)] = "verifier"
            if "ref" in active_tks and sl.__file__:
                file_to_tk[os.path.realpath(sl.__file__)] = "ref"
            tool_id = sys.monitoring.PROFILER_ID
            sys.monitoring.use_tool_id(tool_id, "seallink_mut_hints")
            cur_lines: dict[str, set[int]] = {tk: set() for tk in active_tks}
            _disable = sys.monitoring.DISABLE
            _path_cache: dict[str, str | None] = {}

            def _on_line(code: Any, lineno: int) -> Any:
                fn = code.co_filename
                tk_m = _path_cache.get(fn)
                if tk_m is None and fn not in _path_cache:
                    tk_m = file_to_tk.get(fn) or file_to_tk.get(os.path.realpath(fn))
                    _path_cache[fn] = tk_m
                if tk_m is not None:
                    cur_lines[tk_m].add(lineno)
                    all_covered[tk_m].add(lineno)
                    return None
                return _disable

            def _flush_unit(ukind: str, uval: Any) -> None:
                for tk_u in active_tks:
                    cl = cur_lines[tk_u]
                    n_cov = len(cl)
                    if n_cov:
                        lh_u = line_hits[tk_u]
                        for ln in cl:
                            lh_u.setdefault(ln, []).append((n_cov, ukind, uval))
                        cl.clear()

            sys.monitoring.register_callback(tool_id, sys.monitoring.events.LINE, _on_line)
            sys.monitoring.set_events(tool_id, sys.monitoring.events.LINE)

            for idx, case in enumerate(preloaded_vectors.get("refusal-coverage-matrix.json", {}).get("cases", [])):
                run_case = case
                if case.get("module") == "core" and "enabled_modules" not in case.get("inputs", {}):
                    run_case = {**case, "inputs": {**case["inputs"], "enabled_modules": ["core"]}}
                for cl in cur_lines.values():
                    cl.clear()
                rm.execute_matrix_case(run_case, require_jsonschema=True)
                _flush_unit("mat", idx)

            _all_sec_cov = [
                c
                for _sh_n in bss.SECURITY_SHARD_NAMES
                for c in preloaded_vectors.get(_sh_n, {}).get("cases", [])
            ]
            for idx, case in enumerate(_all_sec_cov):
                run_case = case
                if case.get("module") == "core" and "enabled_modules" not in case.get("inputs", {}):
                    run_case = {**case, "inputs": {**case["inputs"], "enabled_modules": ["core"]}}
                for cl in cur_lines.values():
                    cl.clear()
                bss.execute_security_case(run_case, require_jsonschema=True)
                _flush_unit("sec", idx)

            pq_vectors = preloaded_vectors.get("pqc-wire-v2.json", {})
            if list(pq_suite.iter_cases(pq_vectors)) != _pqc_cases(pq_vectors):
                raise RuntimeError("PQC unit-data ordering drifted from iter_cases")
            for idx, case in enumerate(pq_suite.iter_cases(pq_vectors)):
                for cl in cur_lines.values():
                    cl.clear()
                got = pq_suite.execute_case(case, pq_vectors)
                expected = case["expected_verdict"], case.get("expected_refusal", "")
                if got != expected or not pq_suite.check_case_metadata(case, pq_vectors):
                    raise RuntimeError(f"Unmutated baseline pqc unit '{case['id']}' failed: {got!r}")
                _flush_unit("pqc", idx)

            # Record the exact public ledger cases covering each new line,
            # including all prior reads and authenticated witness restarts.
            import build_controller_continuity_v2_suite as controllers
            cv = preloaded_vectors[controllers.SUITE_NAME]
            for idx, case in enumerate(cv["cases"]):
                for cl in cur_lines.values():
                    cl.clear()
                got = controllers.execute_case(case, cv)
                if got != (case["expected_verdict"], case["expected_refusal"]):
                    raise RuntimeError(f"Unmutated controller unit '{case['id']}' failed: {got!r}")
                _flush_unit("controller", idx)

            # Include every prior operation and journal/witness assertion of a Core case.
            import build_core_authority_v2_suite as core
            core_suite = preloaded_vectors[core.SUITE_NAME]
            for idx, case in enumerate(core_suite["cases"]):
                for cl in cur_lines.values():
                    cl.clear()
                got = core.execute_case(case, core_suite)
                if got != (case["expected_verdict"], case["expected_refusal"]):
                    raise RuntimeError(f"Unmutated Core unit '{case['id']}' failed: {got!r}")
                _flush_unit("core_v2", idx)

            # Each module unit replays its own sequence, including prefix fences,
            # evidence upgrades, cross-journal migration and disabled-module restarts.
            import build_product_modules_v2_suite as products
            product_suite = preloaded_vectors[products.SUITE_NAME]
            for idx, case in enumerate(product_suite["cases"]):
                for cl in cur_lines.values():
                    cl.clear()
                got = products.execute_case(case, product_suite)
                if got != (case["expected_verdict"], case["expected_refusal"]):
                    raise RuntimeError(f"Unmutated product unit '{case['id']}' failed: {got!r}")
                _flush_unit("modules_v2", idx)

            # A Curator case carries its own input policy, exact resulting facts,
            # intermediate writes, historical queries and independent restart prefix.
            import build_curator_interop_v2_suite as curator
            curator_suite = preloaded_vectors[curator.SUITE_NAME]
            curator.validate_table(curator_suite)
            for idx, case in enumerate(curator_suite["cases"]):
                for cl in cur_lines.values():
                    cl.clear()
                got = curator.execute_case(case, curator_suite)
                if got != (case["expected_verdict"], case["expected_refusal"]):
                    raise RuntimeError(f"Unmutated Curator unit '{case['id']}' failed: {got!r}")
                _flush_unit("curator_v2", idx)

            # Cover constraints negative_semantic_fixtures individually
            if "constraints-and-schemas.json" in preloaded_vectors:
                t1v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
                for idx, neg in enumerate(preloaded_vectors["constraints-and-schemas.json"].get("negative_semantic_fixtures", [])):
                    for cl in cur_lines.values():
                        cl.clear()
                    t1v.verify_wire_bytes(sl.jcs_encode(neg["object"]))
                    _flush_unit("csem", idx)

            # Cover each of the 4 E2E traces individually — BOTH direct record/salted-disclosure/R8.5/R8.6 checks
            # AND live execution via verify_all_vectors (D21-FIX-28, D24-FIX-20 / R23-5 MED#4: full parity with speclint --vectors-only!)
            for tname in sorted(k for k in preloaded_vectors if k.startswith("trace-")):
                for cl in cur_lines.values():
                    cl.clear()
                errs_t: list[str] = []
                sp.verify_all_vectors(
                    {tname: preloaded_vectors[tname]},
                    reg_codes,
                    True,
                    errs_t,
                    fail_fast=False,
                    include_mutation_tests=False,
                    single_suite_mode=True,
                )
                if errs_t:
                    raise RuntimeError(f"Unmutated baseline trace unit '{tname}' failed: {errs_t[0]}")
                _flush_unit("trace", tname)

            if "ref" in active_tks:
                # Also cover wire/ledger/constraints non-semantic golden checks (D20-DEC-10 / D21-FIX-28: pure portable single_suite_mode!)
                cur_lines["ref"].clear()
                errs_cov: list[str] = []
                non_exec_vecs = {k: v for k, v in preloaded_vectors.items() if k in ("wire-jcs-and-hashes.json", "ledger-scripts-and-opreturn.json", "constraints-and-schemas.json")}
                sp.verify_all_vectors(
                    non_exec_vecs,
                    reg_codes,
                    True,
                    errs_cov,
                    fail_fast=False,
                    include_mutation_tests=False,
                    single_suite_mode=True,
                )
                if errs_cov:
                    raise RuntimeError(f"Unmutated baseline non_exec_vecs unit failed: {errs_cov[0]}")
                extra_covered["ref"].update(cur_lines["ref"])

            sys.monitoring.set_events(tool_id, 0)
            sys.monitoring.free_tool_id(tool_id)
            out_obj: dict[str, Any] = {}
            for tk_o in active_tks:
                compact: dict[str, list[list[Any]]] = {}
                for ln, entries in line_hits[tk_o].items():
                    entries.sort(key=lambda t: (t[0], t[1], str(t[2])))
                    compact[str(ln)] = [[kind, idx] for _, kind, idx in entries]
                out_obj[tk_o] = {
                    "hints": compact,
                    "covered": sorted(all_covered[tk_o]) if collect_full_coverage else [],
                    "extra": sorted(extra_covered[tk_o]),
                }
            out_obj["__pqc_calls__"] = [
                [alg, pk.hex(), msg.hex(), ctx.hex(), sig.hex(), result]
                for (alg, pk, msg, ctx, sig), result in primitive_calls.items()
            ]
            payload = json.dumps(out_obj).encode("utf-8")
        except BaseException:
            payload = json.dumps({"__error__": traceback.format_exc()}).encode("utf-8")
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
        if not raw:
            raise RuntimeError("Coverage & baseline unit guard child failed or returned empty payload")
        if "__error__" in raw:
            raise RuntimeError("Coverage child failed: " + raw["__error__"])
        _SHARED_FORK_STATE["pqc_calls"] = raw.get("__pqc_calls__", [])
        hints_by_t: dict[str, dict[int, list[tuple[str, Any]]]] = {}
        cov_by_t: dict[str, set[int]] = {}
        extra_by_t: dict[str, dict[int, bool]] = {}
        for tk_r in active_tks:
            sub = raw.get(tk_r, {})
            hints_by_t[tk_r] = {int(k): [(it[0], it[1]) for it in v] for k, v in sub.get("hints", {}).items()}
            cov_s = {int(x) for x in sub.get("covered", [])}
            if cov_s:
                cov_by_t[tk_r] = cov_s
            exc_d = {int(x): True for x in sub.get("extra", [])}
            if exc_d:
                extra_by_t[tk_r] = exc_d
        return hints_by_t, cov_by_t, extra_by_t
    except Exception as exc:
        raise RuntimeError(f"D21-FIX-28 coverage/baseline collection failed: {exc}") from exc


def _verify_worker_units_baseline(
    target_keys: list[str],
    preloaded_vectors: dict[str, dict[str, Any]],
    preloaded_schema_store: dict[str, Any] | None,
    reg_codes: set[str],
    *,
    vectors_only: bool,
    baseline_timeout: float = 600.0,
) -> tuple[bool, str]:
    """D21-FIX-28 + D22-FIX-16: Execute EVERY distinct forked worker unit (all traces, all negative_semantic_fixtures,
    all refusal-coverage-matrix cases, and all security-conformance cases) on UNMODIFIED code and assert errs == [].
    Guarantees zero false-positive kills from harness misconfiguration or missing suite checks!"""
    if not any(tk in ("verifier", "ref") for tk in target_keys):
        return True, ""
    tmp_dir = Path(tempfile.mkdtemp(prefix="seallink-mut-baseguard-"))
    try:
        repo_copy = _make_worker_repo_copy(tmp_dir)
        worker_tmp = tmp_dir / "tmp"
        worker_tmp.mkdir(parents=True, exist_ok=True)
        base_units: list[tuple[str, Any]] = []
        for tname in sorted(k for k in preloaded_vectors if k.startswith("trace-")):
            base_units.append(("trace", tname))
        for csem_u in preloaded_vectors.get("constraints-and-schemas.json", {}).get("negative_semantic_fixtures", []):
            base_units.append(("csem", csem_u))
        for mat_u in preloaded_vectors.get("refusal-coverage-matrix.json", {}).get("cases", []):
            base_units.append(("mat", mat_u))
        for _sh_nb in SECURITY_SHARD_NAMES:
            for sec_u in preloaded_vectors.get(_sh_nb, {}).get("cases", []):
                base_units.append(("sec", sec_u))
        pq_vectors = preloaded_vectors.get("pqc-wire-v2.json", {})
        for case in _pqc_cases(pq_vectors):
            base_units.append(("pqc", case))
        for case in preloaded_vectors["controller-continuity-v2.json"]["cases"]:
            base_units.append(("controller", case))
        for case in preloaded_vectors["core-authority-v2.json"]["cases"]:
            base_units.append(("core_v2", case))
        for case in preloaded_vectors["product-modules-v2.json"]["cases"]:
            base_units.append(("modules_v2", case))
        for case in preloaded_vectors["curator-interop-v2.json"]["cases"]:
            base_units.append(("curator_v2", case))
        for tk_b in [t for t in ("ref", "verifier") if t in target_keys]:
            outcome, tail = _run_forked_oracle(
                repo_copy,
                tk_b,
                preloaded_vectors,
                reg_codes,
                preloaded_schema_store,
                base_units,
                timeout_s=baseline_timeout,
                vectors_only=vectors_only,
                exact_units_only=True,
                run_extra_ref_golden=(tk_b == "ref"),
                worker_tmp=worker_tmp,
            )
            if outcome != "survived":
                return False, f"D22-FIX-16 unmodified-baseline worker unit guard FAILED for target={tk_b}: outcome={outcome} tail={tail!r}"
        return True, ""
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _run_forked_oracle(
    repo_copy: Path,
    target_key: str,
    preloaded_vectors: dict[str, dict[str, Any]] | None,
    reg_codes: set[str],
    preloaded_schema_store: dict[str, Any] | None = None,
    hint_cases: list[tuple[str, Any]] | None = None,
    timeout_s: float = 300.0,
    vectors_only: bool = False,
    exact_units_only: bool = False,
    run_extra_ref_golden: bool = False,
    worker_tmp: Path | None = None,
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
        child_tmp: Path | None = None
        try:
            if worker_tmp is not None:
                child_tmp = worker_tmp / f"p{os.getpid()}"
                child_tmp.mkdir(parents=True, exist_ok=True)
                os.environ["TMPDIR"] = str(child_tmp)
                tempfile.tempdir = str(child_tmp)
            os.chdir(str(repo_copy))
            os.environ["SEALLINK_ROOT"] = str(repo_copy)
            sys.dont_write_bytecode = True
            # Guard against accidental pre-fork parent import of target modules (which would shadow repo_copy!).
            for _m_clr in (
                "seallink_verifier",
                "seallink_ref",
                "nc_rpc_adapter",
                "build_security_suite",
                "build_refusal_matrix",
                "build_pqc_wire_v2_suite",
                "build_controller_continuity_v2_suite",
                "build_core_authority_v2_suite",
                "build_product_modules_v2_suite",
                "build_curator_interop_v2_suite",
                "speclint",
            ):
                sys.modules.pop(_m_clr, None)
            _tools_dir_s = str(repo_copy / "tools")
            sys.path = [_tools_dir_s] + [p for p in sys.path if p != _tools_dir_s]
            if target_key == "adapter":
                import nc_rpc_adapter as nca  # type: ignore[import-not-found]
                nca.self_test()
            elif target_key in ("verifier", "ref"):
                import seallink_ref as sl  # type: ignore[import-not-found]
                import seallink_verifier as sv  # type: ignore[import-not-found]
                if preloaded_schema_store is not None and hasattr(sv, "_SCHEMA_REGISTRY_STATE"):
                    sv._SCHEMA_REGISTRY_STATE = {
                        **preloaded_schema_store,
                        "validators": dict(preloaded_schema_store["validators"]),
                    }
                import build_refusal_matrix as rm  # type: ignore[import-not-found]
                import build_security_suite as bss  # type: ignore[import-not-found]
                import speclint as sp  # type: ignore[import-not-found]
                import build_pqc_wire_v2_suite as pq_suite  # type: ignore[import-not-found]
                import build_controller_continuity_v2_suite as controllers
                import build_core_authority_v2_suite as core
                import build_product_modules_v2_suite as products
                import build_curator_interop_v2_suite as curator
                assert preloaded_vectors is not None
                errs: list[str] = []

                def _run_unit(ukind: str, uval: Any) -> bool:
                    if ukind == "mat":
                        hcase = uval
                        run_hc = hcase
                        if hcase.get("module") == "core" and "enabled_modules" not in hcase.get("inputs", {}):
                            run_hc = {**hcase, "inputs": {**hcase["inputs"], "enabled_modules": ["core"]}}
                        got_m = rm.execute_matrix_case(run_hc, require_jsonschema=True)
                        if got_m != hcase["expected_refusal"]:
                            errs.append(f"refusal-coverage-matrix '{hcase['code']}': expected {hcase['expected_refusal']}, got {got_m!r}")
                            return True
                    elif ukind == "sec":
                        hcase = uval
                        run_hc = hcase
                        if hcase.get("module") == "core" and "enabled_modules" not in hcase.get("inputs", {}):
                            run_hc = {**hcase, "inputs": {**hcase["inputs"], "enabled_modules": ["core"]}}
                        gv, gc = bss.execute_security_case(run_hc, require_jsonschema=True)
                        if gv != hcase["expected_verdict"] or gc != hcase.get("expected_refusal"):
                            errs.append(f"security-conformance '{hcase['id']}': expected {(hcase['expected_verdict'], hcase.get('expected_refusal'))}, got {(gv, gc)}")
                            return True
                    elif ukind == "csem":
                        neg = uval
                        t1v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
                        ok_w, code_w = t1v.verify_wire_bytes(sl.jcs_encode(neg["object"]))
                        if neg.get("stage") == "post_wire_mechanical_check" or neg["expected_refusal"] == "GRANT_TEXT_FORBIDDEN":
                            if ok_w:
                                gp_ns = neg["object"]["payload"]
                                # Run the verifier's own Step 11c predicate rather than restating it here.
                                mech_violated = sv.mechanical_terms_text_forbidden(
                                    [sv.ACTION_PROFILES.get(cap.get("action")) for cap in gp_ns.get("capabilities", []) if isinstance(cap, dict)],
                                    [gp_ns],
                                )
                                if mech_violated:
                                    ok_w, code_w = False, "GRANT_TEXT_FORBIDDEN"
                            if ok_w or code_w != neg["expected_refusal"]:
                                errs.append(f"semantic fixture '{neg['id']}' expected {neg['expected_refusal']}, got {(ok_w, code_w)}")
                                return True
                        elif ok_w or code_w != neg["expected_refusal"]:
                            errs.append(f"semantic fixture '{neg['id']}' expected {neg['expected_refusal']}, got {(ok_w, code_w)}")
                            return True
                    elif ukind == "curator_v2":
                        got = curator.execute_case(uval, preloaded_vectors[curator.SUITE_NAME])
                        expected = uval["expected_verdict"], uval["expected_refusal"]
                        if got != expected:
                            errs.append(f"curator-interop-v2 '{uval['id']}': expected {expected!r}, got {got!r}")
                            return True
                    elif ukind == "modules_v2":
                        got = products.execute_case(uval, preloaded_vectors[products.SUITE_NAME])
                        expected = uval["expected_verdict"], uval["expected_refusal"]
                        if got != expected:
                            errs.append(f"product-modules-v2 '{uval['id']}': expected {expected!r}, got {got!r}")
                            return True
                    elif ukind == "core_v2":
                        got = core.execute_case(uval, preloaded_vectors[core.SUITE_NAME])
                        expected = uval["expected_verdict"], uval["expected_refusal"]
                        if got != expected:
                            errs.append(f"core-authority-v2 '{uval['id']}': expected {expected!r}, got {got!r}")
                            return True
                    elif ukind == "controller":
                        got = controllers.execute_case(uval, preloaded_vectors[controllers.SUITE_NAME])
                        expected = uval["expected_verdict"], uval["expected_refusal"]
                        if got != expected:
                            errs.append(f"controller-continuity-v2 '{uval['id']}': expected {expected!r}, got {got!r}")
                            return True
                    elif ukind == "pqc":
                        pq_vectors = preloaded_vectors["pqc-wire-v2.json"]
                        got = pq_suite.execute_case(uval, pq_vectors)
                        expected = uval["expected_verdict"], uval.get("expected_refusal", "")
                        if got != expected or not pq_suite.check_case_metadata(uval, pq_vectors):
                            errs.append(f"pqc-wire-v2 '{uval['id']}': expected {expected!r}, got {got!r}, verdict/metadata mismatch")
                            return True
                    elif ukind == "trace":
                        tname = str(uval)
                        if tname in preloaded_vectors:
                            sp.verify_all_vectors(
                                {tname: preloaded_vectors[tname]},
                                reg_codes,
                                True,
                                errs,
                                fail_fast=True,
                                include_mutation_tests=False,
                                single_suite_mode=True,
                            )
                            if errs:
                                return True
                    return False

                if target_key == "ref" and (not vectors_only):
                    # In full mode on ref, sl.self_test() is ultra-fast (~25ms) and kills >95% of ref mutants immediately!
                    sl.self_test()

                # In full mode on verifier, run the 12 smallest covering units FIRST (~10ms), then sv.self_test() (~0.4s),
                # then any remaining covering units — avoids scanning 2,500 hot-line cases when sv.self_test() kills immediately!
                if not errs and hint_cases:
                    fast_split = 12 if (not vectors_only and target_key == "verifier" and len(hint_cases) > 12) else len(hint_cases)
                    for hkind, hval in hint_cases[:fast_split]:
                        if _run_unit(hkind, hval):
                            break
                    if not errs and (not vectors_only) and target_key == "verifier" and hasattr(sv, "self_test"):
                        sv.self_test()
                    if not errs and fast_split < len(hint_cases):
                        for hkind, hval in hint_cases[fast_split:]:
                            if _run_unit(hkind, hval):
                                break
                elif not errs and (not vectors_only) and target_key == "verifier" and hasattr(sv, "self_test"):
                    sv.self_test()

                # For `ref`, run non-exec wire/ledger/constraints golden checks if line was covered by them (or non-exact fallback)
                if not errs and target_key == "ref" and (run_extra_ref_golden or not exact_units_only):
                    non_exec_vecs = {
                        k: v for k, v in preloaded_vectors.items()
                        if k in ("wire-jcs-and-hashes.json", "ledger-scripts-and-opreturn.json", "constraints-and-schemas.json")
                    }
                    sp.verify_all_vectors(
                        non_exec_vecs,
                        reg_codes,
                        True,
                        errs,
                        fail_fast=True,
                        include_mutation_tests=False,
                        single_suite_mode=True,
                    )

                # Full fallback ONLY when exact coverage wasn't available (e.g. module-level sites)
                # OR in full mode if self_test() + covering units didn't kill (run_verifier_mutation_tests() in non-vectors-only mode)
                if not errs and not exact_units_only:
                    for case in preloaded_vectors[products.SUITE_NAME]["cases"]:
                        if _run_unit("modules_v2", case):
                            break
                if not errs and not exact_units_only:
                    for case in preloaded_vectors[curator.SUITE_NAME]["cases"]:
                        if _run_unit("curator_v2", case):
                            break
                if not errs and not exact_units_only:
                    for case in preloaded_vectors[core.SUITE_NAME]["cases"]:
                        if _run_unit("core_v2", case):
                            break
                if not errs and not exact_units_only:
                    for case in preloaded_vectors[controllers.SUITE_NAME]["cases"]:
                        if _run_unit("controller", case):
                            break
                if not errs and not exact_units_only:
                    for pq_case in pq_suite.iter_cases(preloaded_vectors.get("pqc-wire-v2.json", {})):
                        if _run_unit("pqc", pq_case):
                            break
                if not errs and not exact_units_only:
                    if target_key == "verifier":
                        sp.execute_traces_and_matrix(
                            preloaded_vectors,
                            reg_codes,
                            True,
                            errs,
                            fail_fast=True,
                            include_mutation_tests=not vectors_only,
                        )
                    else:
                        sp.verify_all_vectors(
                            preloaded_vectors,
                            reg_codes,
                            True,
                            errs,
                            fail_fast=True,
                            include_mutation_tests=not vectors_only,
                        )
                elif not errs and (not vectors_only) and target_key == "verifier":
                    # In full mode, run the 10 verifier meta-mutations only as final fallback if still alive
                    _merged_sec_m = {
                        "cases": [
                            c
                            for _sh_m in bss.SECURITY_SHARD_NAMES
                            for c in preloaded_vectors.get(_sh_m, {}).get("cases", [])
                        ]
                    }
                    _, m_errs = bss.run_verifier_mutation_tests(
                        _merged_sec_m,
                        preloaded_vectors["refusal-coverage-matrix.json"],
                        require_jsonschema=True,
                    )
                    errs.extend(m_errs)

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
            if child_tmp is not None:
                shutil.rmtree(child_tmp, ignore_errors=True)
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
    return "exception", "oracle child returned no verdict"


def _worker_run(args: tuple[int, list[dict[str, Any]], str, bool, bool, float]) -> list[dict[str, Any]]:
    wid, chunk, py_exe, strict_semantic, vectors_only, timeout_s = args
    if not chunk:
        return []
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"seallink-mut-{wid}-"))
    try:
        repo_copy = _make_worker_repo_copy(tmp_dir)
        worker_tmp = tmp_dir / "tmp"
        worker_tmp.mkdir(parents=True, exist_ok=True)
        os.environ["TMPDIR"] = str(worker_tmp)
        tempfile.tempdir = str(worker_tmp)
        use_fork = hasattr(os, "fork")
        preloaded_vectors: dict[str, dict[str, Any]] | None = _SHARED_FORK_STATE.get("preloaded_vectors")
        preloaded_schema_store: dict[str, Any] | None = _SHARED_FORK_STATE.get("preloaded_schema_store")
        reg_codes: set[str] = _SHARED_FORK_STATE.get("reg_codes", set())
        line_hints_by_t: dict[str, dict[int, list[tuple[str, Any]]]] = _SHARED_FORK_STATE.get("line_hints_by_target", {})
        covered_by_t: dict[str, set[int]] = _SHARED_FORK_STATE.get("covered_by_target", {})
        extra_cov_by_t: dict[str, dict[int, bool]] = _SHARED_FORK_STATE.get("extra_cov_by_target", {})
        sec_cases: list[dict[str, Any]] = []
        mat_cases: list[dict[str, Any]] = []
        csem_cases: list[dict[str, Any]] = []
        pqc_cases: list[dict[str, Any]] = []
        controller_cases: list[dict[str, Any]] = []
        core_cases: list[dict[str, Any]] = []
        product_cases: list[dict[str, Any]] = []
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
            sec_cases = [
                c
                for _sh_w in SECURITY_SHARD_NAMES
                for c in preloaded_vectors.get(_sh_w, {}).get("cases", [])
            ]
            mat_cases = preloaded_vectors.get("refusal-coverage-matrix.json", {}).get("cases", [])
            csem_cases = preloaded_vectors.get("constraints-and-schemas.json", {}).get("negative_semantic_fixtures", [])
            pqc_cases = _pqc_cases(preloaded_vectors.get("pqc-wire-v2.json", {}))
            controller_cases = preloaded_vectors["controller-continuity-v2.json"]["cases"]
            core_cases = preloaded_vectors["core-authority-v2.json"]["cases"]
            product_cases = preloaded_vectors["product-modules-v2.json"]["cases"]
            curator_cases = preloaded_vectors["curator-interop-v2.json"]["cases"]
            for sc in sec_cases:
                if isinstance(sc, dict) and isinstance(sc.get("id"), str):
                    sec_by_id[sc["id"]] = sc
        # D25-FIX-03 (L16): Isolate per-mode func_hints by (op, function) so unified --mode all matches split CI identically!
        func_hints: dict[tuple[str, str], list[str]] = {}
        orig_by_file: dict[str, list[str]] = {}
        results: list[dict[str, Any]] = []
        last_rel: str | None = None
        for s in chunk:
            # Exact coverage short-circuit for --vectors-only: if ZERO lines of the enclosing function-body statement
            # executed during the complete deterministic baseline oracle run, mutating it is provably `survived`.
            cov_t = covered_by_t.get(s["target"])
            lo_c = int(s.get("stmt_lo", s["line"]))
            hi_c = int(s.get("stmt_hi", s.get("end_line", s["line"])))
            if vectors_only and cov_t and s["function"] != "<module>":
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
                hint_objs: list[tuple[str, Any]] | None = None
                line_hints = line_hints_by_t.get(s["target"], {})
                extra_cov = extra_cov_by_t.get(s["target"], {})
                exact_only = False
                run_extra_ref = False
                if s["target"] in ("verifier", "ref") and line_hints:
                    h_list: list[tuple[str, Any]] = []
                    seen_h: set[tuple[str, Any]] = set()
                    # Function-level hot killers first (fast-path cache, isolated per mutation mode)
                    for cid in func_hints.get((s["op"], s["function"]), ()):
                        if cid in sec_by_id:
                            h_list.append(("sec", sec_by_id[cid]))
                            seen_h.add(("sec_id", cid))
                    # Exact covering units across the full enclosing statement span [stmt_lo, stmt_hi]
                    probe_lines = list(dict.fromkeys([s["line"]] + list(range(lo_c, hi_c + 1))))
                    for probe_ln in probe_lines:
                        if probe_ln in extra_cov:
                            run_extra_ref = True
                        for hkind, hidx in line_hints.get(probe_ln, ()):
                            if (hkind, hidx) in seen_h:
                                continue
                            seen_h.add((hkind, hidx))
                            if hkind == "mat" and isinstance(hidx, int) and 0 <= hidx < len(mat_cases):
                                h_list.append(("mat", mat_cases[hidx]))
                            elif hkind == "sec" and isinstance(hidx, int) and 0 <= hidx < len(sec_cases):
                                sc_obj = sec_cases[hidx]
                                if ("sec_id", sc_obj.get("id")) not in seen_h:
                                    h_list.append(("sec", sc_obj))
                            elif hkind == "csem" and isinstance(hidx, int) and 0 <= hidx < len(csem_cases):
                                h_list.append(("csem", csem_cases[hidx]))
                            elif hkind == "controller" and isinstance(hidx, int) and 0 <= hidx < len(controller_cases):
                                h_list.append(("controller", controller_cases[hidx]))
                            elif hkind == "core_v2" and isinstance(hidx, int) and 0 <= hidx < len(core_cases):
                                h_list.append(("core_v2", core_cases[hidx]))
                            elif hkind == "modules_v2" and isinstance(hidx, int) and 0 <= hidx < len(product_cases):
                                h_list.append(("modules_v2", product_cases[hidx]))
                            elif hkind == "curator_v2" and isinstance(hidx, int) and 0 <= hidx < len(curator_cases):
                                h_list.append(("curator_v2", curator_cases[hidx]))
                            elif hkind == "pqc" and isinstance(hidx, int) and 0 <= hidx < len(pqc_cases):
                                h_list.append(("pqc", pqc_cases[hidx]))
                            elif hkind == "trace" and isinstance(hidx, str):
                                h_list.append(("trace", hidx))
                    if h_list:
                        hint_objs = h_list
                    # For function-body sites, exact coverage index covers 100% of deterministic vector units!
                    if s["function"] != "<module>":
                        exact_only = True
                outcome, tail = _run_forked_oracle(
                    repo_copy,
                    s["target"],
                    preloaded_vectors,
                    reg_codes,
                    preloaded_schema_store,
                    hint_objs,
                    timeout_s=timeout_s,
                    vectors_only=vectors_only,
                    exact_units_only=exact_only,
                    run_extra_ref_golden=run_extra_ref,
                    worker_tmp=worker_tmp,
                )
                if outcome == "semantic_fail" and tail.startswith("security-conformance") and "'" in tail:
                    cid_hit = tail.split("'", 2)[1]
                    if cid_hit in sec_by_id:
                        hl = func_hints.setdefault((s["op"], s["function"]), [])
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
                        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "SEALLINK_ROOT": str(repo_copy)},
                        capture_output=True,
                        text=True,
                        timeout=timeout_s,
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


def _site_position(site: dict[str, Any]) -> tuple[Any, ...]:
    return site["target"], site["op"], site["line"], site.get("c0"), site.get("c1")


def _site_delta_key(site: dict[str, Any], source_root: Path,
                    source_lines: dict[str, list[str]] | None = None,
                    statement_tokens: dict[tuple[str, int, int], tuple[Any, ...]] | None = None) -> tuple[Any, ...]:
    """Stable source identity: ignore line shifts and whitespace, preserve tokens.

    Compare current and base source with the same AST enumeration rules. No
    historical Python module is imported or executed. The same-line token
    ordinal distinguishes repeated boolean/comparison sites in one statement.
    """
    if source_lines is None:
        source_lines = {}
    if site["file"] not in source_lines:
        source_lines[site["file"]] = (source_root / site["file"]).read_text(encoding="utf-8").splitlines()
    lines = source_lines[site["file"]]
    lo = int(site.get("stmt_lo", site["line"]))
    hi = int(site.get("stmt_hi", site.get("end_line") or site["line"]))
    if statement_tokens is None:
        statement_tokens = {}
    statement_key = site["file"], lo, hi
    if statement_key not in statement_tokens:
        text = "\n".join(line.lstrip() for line in lines[lo - 1:hi])
        tokens = []
        try:
            for token in tokenize.generate_tokens(io.StringIO(text).readline):
                if token.type not in (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE,
                                      tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER):
                    tokens.append((token.type, token.string))
        except (tokenize.TokenError, IndentationError):
            # Incomplete compound spans still have bounded source token identity.
            pass
        statement_tokens[statement_key] = tuple(tokens)
    tokens = statement_tokens[statement_key]
    line = lines[site["line"] - 1]
    column = site.get("c0")
    ordinal = 0
    if column is not None:
        try:
            ordinal = sum(1 for token in tokenize.generate_tokens(io.StringIO(line.lstrip()).readline)
                          if token.type not in (tokenize.INDENT, tokenize.DEDENT, tokenize.NL,
                                                tokenize.NEWLINE, tokenize.ENDMARKER)
                          and token.start[1] < int(column) - (len(line) - len(line.lstrip())))
        except (tokenize.TokenError, IndentationError):
            ordinal = int(column) - (len(line) - len(line.lstrip()))
    return (site["target"], site["function"], site["op"], tuple(tokens),
            site.get("mut_kind"), site.get("code"), ordinal)


def _new_sites_against_base(sites: list[dict[str, Any]], baseline_root: Path,
                            target_keys: list[str], mode: str,
                            fn_filter: set[str] | None = None) -> tuple[list[dict[str, Any]], int]:
    """Multiset subtraction counts even an additional identical guard as new."""
    global ROOT
    current_root = ROOT
    if not baseline_root.is_dir():
        raise ValueError("--baseline-root is not a source directory")
    if not (baseline_root / "registry/refusal-codes.json").is_file():
        raise ValueError("baseline missing registry/refusal-codes.json")
    old_sites = []
    try:
        ROOT = baseline_root
        for target in target_keys:
            source = baseline_root / TARGET_FILES[target]
            if not source.is_file():
                raise ValueError("baseline missing target source: " + str(source))
            old_sites.extend(enumerate_sites(source, mode=mode, target_key=target))
    finally:
        ROOT = current_root
    if fn_filter is not None:
        old_sites = [site for site in old_sites if site["function"] in fn_filter]
    # Caches are comparison-local: read/split each source once, never retain stale
    # source text after edits or across separate baseline comparisons.
    old_lines: dict[str, list[str]] = {}
    old_tokens: dict[tuple[str, int, int], tuple[Any, ...]] = {}
    current_lines: dict[str, list[str]] = {}
    current_tokens: dict[tuple[str, int, int], tuple[Any, ...]] = {}
    old_counts = Counter(_site_delta_key(site, baseline_root, old_lines, old_tokens) for site in old_sites)
    added = []
    for site in sites:
        key = _site_delta_key(site, current_root, current_lines, current_tokens)
        if old_counts[key]:
            old_counts[key] -= 1
        else:
            added.append(site)
    return added, sum(old_counts.values())


def _delta_report(results: list[dict[str, Any]], positions: set[tuple[Any, ...]],
                  removed: int) -> dict[str, Any]:
    new_results = [row for row in results if _site_position(row) in positions]
    failing = [row for row in new_results if row["outcome"] != "semantic_fail"]
    by_function: dict[str, dict[str, int]] = {}
    for row in new_results:
        key = row["target"] + ":" + row["function"]
        counts = by_function.setdefault(key, {"new_sites": 0, "semantic_fail": 0,
                                              "exception": 0, "timeout": 0, "survived": 0})
        counts["new_sites"] += 1
        counts[row["outcome"]] += 1
    return {"new_sites": len(new_results), "removed_sites": removed,
            "new_killed_semantically": sum(row["outcome"] == "semantic_fail" for row in new_results),
            "new_exception": sum(row["outcome"] == "exception" for row in new_results),
            "new_timeout": sum(row["outcome"] == "timeout" for row in new_results),
            "new_survived": sum(row["outcome"] == "survived" for row in new_results),
            "by_function": by_function,
            "new_site_locations": [{key: row.get(key) for key in
                                    ("target", "function", "op", "line", "c0", "code", "outcome")}
                                   for row in new_results],
            "failing_locations": [{key: row.get(key) for key in
                                   ("target", "function", "op", "line", "c0", "code", "outcome", "tail")}
                                  for row in failing]}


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
    parser.add_argument("--min-kill-pct", type=float, default=None, help="Minimum kill percentage required for exit 0 (defaults to conformance/floor.json; enforces max(cli, floor))")
    parser.add_argument("--min-sites", type=int, default=0, help="Explicit minimum site count override (0 = use conformance/floor.json)")
    parser.add_argument("--strict-semantic", action="store_true", help="Count only semantic_fail (not uncaught exception/timeout) as killed")
    parser.add_argument("--vectors-only", action="store_true", help="Honest portable conformance oracle: run strictly vectors/*.json + schemas/ with ZERO Python self_test() calls (D19-DEC-10B)")
    parser.add_argument("--list-sites", action="store_true", help="Print enumerated site counts/summary without running mutants")
    parser.add_argument("--functions", help="Optional comma-separated function names filter (development spot-check only)")
    parser.add_argument("--baseline-timeout", type=float, default=600.0, help="Timeout in seconds for unmodified baseline and worker-unit baseline guard (default: 600s, D22-FIX-16)")
    parser.add_argument("--baseline-root", type=Path, help="Unexecuted base source tree for exact new-site delta; every new site must fail semantically")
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

    new_sites: list[dict[str, Any]] = []
    removed_sites = 0
    if args.baseline_root is not None:
        try:
            new_sites, removed_sites = _new_sites_against_base(
                sites, args.baseline_root.resolve(), target_keys, args.mode, fn_filter)
        except (OSError, ValueError, SyntaxError) as exc:
            print(f"ERROR: baseline source delta failed: {exc}", file=sys.stderr)
            return 1
    new_positions = {_site_position(site) for site in new_sites}

    # Enforce non-empty sites & floor.json minimums (blocks vacuous 0/0 = 100.0%)
    if not sites:
        print(f"ERROR: 0 mutation sites enumerated for target={args.target}, mode={args.mode} (vacuous audit refused).", file=sys.stderr)
        return 1
    if args.min_sites and len(sites) < args.min_sites:
        print(f"ERROR: enumerated {len(sites)} sites < --min-sites {args.min_sites}.", file=sys.stderr)
        return 1
    if fn_filter is None:
        floor_path = ROOT / "conformance" / "floor.json"
        floor_doc, fl_schema_errs = load_floor_json_strict(floor_path)
        if fl_schema_errs or floor_doc is None:
            for fe in fl_schema_errs:
                print(f"ERROR: {fe}", file=sys.stderr)
            return 1
        floors = _load_min_sites_floor()
        modes_req = ["refusal-return", "wrong-code", "boundary", "logic"] if args.mode == "all" else [args.mode]
        for tk in target_keys:
            for m_op in modes_req:
                actual_cnt = counts_by_tm.get((tk, m_op), 0)
                fl_min = floors.get(tk, {}).get(m_op)
                if actual_cnt > 0 and not (isinstance(fl_min, int) and not isinstance(fl_min, bool)):
                    print(
                        f"ERROR: conformance/floor.json missing required mutation_min_sites entry for ({tk}, {m_op}) (fail-closed).",
                        file=sys.stderr,
                    )
                    return 1
                if isinstance(fl_min, int) and actual_cnt < fl_min:
                    print(
                        f"ERROR: conformance/floor.json mutation site floor violated for ({tk}, {m_op}): "
                        f"actual={actual_cnt} < min={fl_min}.",
                        file=sys.stderr,
                    )
                    return 1

    if args.list_sites:
        print(f"Enumerated {len(sites)} mutation sites [target={args.target}, mode={args.mode}]:")
        for (tk, op_n), cnt in sorted(counts_by_tm.items()):
            print(f"  * {TARGET_FILES[tk]:28s} | {op_n:15s}: {cnt}")
        if args.baseline_root is not None:
            print(f"Source delta: {len(new_sites)} new sites, {removed_sites} removed sites")
            for site in new_sites:
                print(f"  + [{site['target']}|{site['op']}] L{site['line']} [{site['function']}] {site['code']}")
        return 0

    # Mandatory green baseline check before running mutants (D17-H27 + D20-DEC-10 relative timeout + D22-FIX-16!)
    base_ok, base_err, baseline_s = _run_baseline(
        target_keys,
        sys.executable,
        vectors_only=args.vectors_only,
        baseline_timeout=args.baseline_timeout,
    )
    if not base_ok:
        print(f"ERROR: {base_err}", file=sys.stderr)
        return 1
    timeout_s = max(300.0, 6.0 * baseline_s)

    t0 = time.monotonic()
    # Pre-load immutable vectors, compiled schemas, and exact coverage-guided unit hints ONCE in parent before fork()!
    use_fork_pool = hasattr(os, "fork") and "fork" in multiprocessing.get_all_start_methods()
    _SHARED_FORK_STATE["self_test_ranges"] = _collect_self_test_line_ranges(ROOT)
    if use_fork_pool and any(tk != "adapter" for tk in target_keys):
        reg_codes_p = _load_registered_refusal_codes()
        pre_vecs_p = {
            p.name: json.loads(p.read_text(encoding="utf-8"))
            for p in sorted((ROOT / "vectors").glob("*.json"))
        }
        pre_store_p = _preload_schema_store(ROOT)
        cov_tks = target_keys
        line_hints_by_t_p, covered_by_t_p, extra_cov_by_t_p = _collect_targets_coverage_and_hints(
            cov_tks,
            pre_vecs_p,
            pre_store_p,
            reg_codes_p,
            collect_full_coverage=args.vectors_only,
        )
        _prewarm_pqc_verification(_SHARED_FORK_STATE.get("pqc_calls", []))
        _SHARED_FORK_STATE["reg_codes"] = reg_codes_p
        _SHARED_FORK_STATE["preloaded_vectors"] = pre_vecs_p
        _SHARED_FORK_STATE["preloaded_schema_store"] = pre_store_p
        _SHARED_FORK_STATE["line_hints_by_target"] = line_hints_by_t_p
        _SHARED_FORK_STATE["covered_by_target"] = covered_by_t_p
        _SHARED_FORK_STATE["extra_cov_by_target"] = extra_cov_by_t_p
        # D21-FIX-28 + D22-FIX-16: Verify EVERY forked worker unit executes with 0 errors on unmodified code BEFORE running mutants!
        guard_ok, guard_err = _verify_worker_units_baseline(
            target_keys,
            preloaded_vectors=pre_vecs_p,
            preloaded_schema_store=pre_store_p,
            reg_codes=reg_codes_p,
            vectors_only=args.vectors_only,
            baseline_timeout=args.baseline_timeout,
        )
        if not guard_ok:
            print(f"ERROR: {guard_err}", file=sys.stderr)
            return 1
    # Dispatch per-target pools so `verifier` always inherits pre-imported `seallink_ref` via COW fork (even under `--target all`)!
    all_results: list[dict[str, Any]] = []
    pool_kw: dict[str, Any] = {"max_workers": args.workers}
    if use_fork_pool:
        pool_kw["mp_context"] = multiprocessing.get_context("fork")
    ordered_tks = [tk for tk in ("adapter", "ref", "verifier") if tk in target_keys]
    for tk_run in ordered_tks:
        tk_sites = [s for s in sites if s["target"] == tk_run]
        if not tk_sites:
            continue
        chunks = [tk_sites[i :: args.workers] for i in range(args.workers)]
        with concurrent.futures.ProcessPoolExecutor(**pool_kw) as pool:
            futs = [pool.submit(_worker_run, (wid, ch, sys.executable, args.strict_semantic, args.vectors_only, timeout_s)) for wid, ch in enumerate(chunks) if ch]
            for f in concurrent.futures.as_completed(futs):
                all_results.extend(f.result())

    # D20-DEC-10: Bounded 1-shot serial retry on any transient timeout mutant (zero CPU contention)
    timed_out_idxs = [idx_r for idx_r, rr in enumerate(all_results) if rr["outcome"] == "timeout"]
    if timed_out_idxs:
        retry_sites = [
            {k: v for k, v in all_results[idx_r].items() if k not in ("outcome", "killed", "tail")}
            for idx_r in timed_out_idxs
        ]
        retry_res = _worker_run((999, retry_sites, sys.executable, args.strict_semantic, args.vectors_only, max(timeout_s, 600.0)))
        for idx_r, new_r in zip(timed_out_idxs, retry_res):
            all_results[idx_r] = new_r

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
    delta = _delta_report(all_results, new_positions, removed_sites) if args.baseline_root is not None else None
    if delta is not None:
        print(f"Source delta: {delta['new_killed_semantically']}/{delta['new_sites']} new sites killed semantically; "
              f"exception={delta['new_exception']}, timeout={delta['new_timeout']}, survived={delta['new_survived']}")
        for failure in delta["failing_locations"]:
            print(f"  + FAILED {failure}")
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
                    **({"delta": delta} if delta is not None else {}),
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    # D20-DEC-10: Hard infrastructure failure on ANY persistent timeout (timeout > 0), plus direct conformance/floor.json enforcement!
    if tmo_n > 0:
        print(
            f"ERROR: {tmo_n} mutation timeout(s) persisted after serial retry — infrastructure failure (hard gate requires timeout == 0).",
            file=sys.stderr,
        )
        return 1

    if delta is not None and delta["failing_locations"]:
        print("ERROR: new source sites require semantic kills; exceptions, timeouts and survivors block delivery.", file=sys.stderr)
        return 1

    kill_floors = _load_min_kill_pct_floor() if fn_filter is None else {}
    floor_failed = False
    if fn_filter is None:
        # Enforce closed per-(target, mode) floor from conformance/floor.json (D21-FIX-28 / R20-5 L-4: missing sub-key fails closed!)
        for tk_f in target_keys:
            tk_st = by_target.get(tk_f, {})
            tk_tot = tk_st.get("total", 0)
            tk_pct_v = 100.0 * tk_st.get("killed", 0) / tk_tot if tk_tot else 0.0
            req_tk = _floor_kill_pct(kill_floors, target_key=tk_f, mode=args.mode, vectors_only=args.vectors_only)
            if req_tk is None:
                print(
                    f"ERROR: conformance/floor.json missing required mutation_min_kill_pct entry for ({tk_f}, {args.mode}, vectors_only={args.vectors_only}) (fail-closed).",
                    file=sys.stderr,
                )
                floor_failed = True
            elif tk_pct_v < req_tk:
                print(
                    f"ERROR: conformance/floor.json mutation_min_kill_pct violated for ({tk_f}, {args.mode}, vectors_only={args.vectors_only}): "
                    f"actual={tk_pct_v:.2f}% < floor={req_tk:.2f}%.",
                    file=sys.stderr,
                )
                floor_failed = True
            if args.mode == "all":
                for op_f in ("refusal-return", "wrong-code", "boundary", "logic"):
                    op_res = [r for r in all_results if r["target"] == tk_f and r["op"] == op_f]
                    if not op_res:
                        continue
                    op_pct_v = 100.0 * sum(1 for r in op_res if r["killed"]) / len(op_res)
                    req_op = _floor_kill_pct(kill_floors, target_key=tk_f, mode=op_f, vectors_only=args.vectors_only)
                    if req_op is None:
                        print(
                            f"ERROR: conformance/floor.json missing required mutation_min_kill_pct entry for ({tk_f}, {op_f}, vectors_only={args.vectors_only}) (fail-closed).",
                            file=sys.stderr,
                        )
                        floor_failed = True
                    elif op_pct_v < req_op:
                        print(
                            f"ERROR: conformance/floor.json mutation_min_kill_pct violated for ({tk_f}, {op_f}, vectors_only={args.vectors_only}): "
                            f"actual={op_pct_v:.2f}% < floor={req_op:.2f}%.",
                            file=sys.stderr,
                        )
                        floor_failed = True

    eff_min_pct = float(args.min_kill_pct) if args.min_kill_pct is not None else (0.0 if kill_floors else 100.0)
    if floor_failed or pct < eff_min_pct:
        if pct < eff_min_pct:
            print(f"ERROR: aggregate kill rate {pct:.2f}% < required --min-kill-pct {eff_min_pct:.2f}%.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
