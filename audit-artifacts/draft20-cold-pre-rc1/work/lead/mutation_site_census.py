#!/usr/bin/env python3
"""Census of what `tools/mutation_audit.py` does and does not mutate.

The release notes credit the mutation audit with "100.0% (4986/4986), 0 survivors ... after closing all 4 AST blind
spots". That percentage is relative to the sites `enumerate_sites()` produces. This script measures, per target file,
how many refusal-relevant constructs exist in the source and how many of them are enumerated:

  * registered refusal-code string literals (the `wrong-code` operator),
  * `return` / `raise` statements that refuse (the `refusal-return` operator),
  * `<`, `<=`, `>`, `>=` comparison operators (the `boundary` operator),
  * `and` / `or` connectives (the `logic` operator),

and classifies the un-enumerated ones by syntactic context. With `--probe N` it then takes up to N un-enumerated
refusal-code literals per class, substitutes another registered code (exactly what the `wrong-code` operator would
do) and runs the FULL oracle (`speclint.py --require-jsonschema --fail-fast`, i.e. vectors + self-tests + meta
tests) to see whether the change is detected.

Usage: python3 mutation_site_census.py [--repo PATH] [--probe N] [--jobs J] [--json-out FILE]
Read-only with respect to the repo (probes run in throw-away copies under $TMPDIR).
"""
from __future__ import annotations

import argparse
import ast
import concurrent.futures
import importlib.util
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import tokenize
from collections import Counter
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found; pass --repo")


def load_ma(repo: Path):
    spec = importlib.util.spec_from_file_location("mutation_audit_under_test", repo / "tools" / "mutation_audit.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def parents_map(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    pm: dict[ast.AST, ast.AST] = {}
    for n in ast.walk(tree):
        for c in ast.iter_child_nodes(n):
            pm[c] = n
    return pm


def enclosing(node, pm, kinds):
    cur = node
    while cur in pm:
        cur = pm[cur]
        if isinstance(cur, kinds):
            return cur
    return None


def classify_literal(node, pm, lines, skip_fn_ranges):
    ln = node.lineno
    if any(lo <= ln <= hi for lo, hi in skip_fn_ranges):
        return "in self-test / harness helper (excluded by design)"
    stmt = enclosing(node, pm, (ast.stmt,))
    if isinstance(stmt, (ast.Return, ast.Raise)):
        first = lines[stmt.lineno - 1].lstrip()
        if first.startswith(("return", "raise")):
            return "return/raise statement on its own line"
        return "inline `if …: return/raise …` on one line"
    par = pm.get(node)
    if isinstance(par, ast.Compare):
        return "comparison operand (`x == \"CODE\"`, `in (...)`)"
    if isinstance(par, (ast.Tuple, ast.List, ast.Set)) and isinstance(pm.get(par), ast.Compare):
        return "comparison operand (`x == \"CODE\"`, `in (...)`)"
    if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
        if enclosing(node, pm, (ast.FunctionDef, ast.AsyncFunctionDef)) is None:
            return "module-level table / constant"
        return "assignment inside a function (`code = \"CODE\"`, tuple/dict value)"
    if isinstance(stmt, ast.Expr):
        return "argument of a call statement (`errs.append(\"CODE\")`, helper call)"
    if isinstance(stmt, (ast.If, ast.While, ast.For, ast.With, ast.Assert, ast.Try)):
        return "inside a compound-statement header / assert"
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return "default argument / decorator"
    return f"other ({type(stmt).__name__})"


def census(repo: Path, ma, tk: str) -> dict:
    path = repo / ma.TARGET_FILES[tk]
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    tree = ast.parse(text)
    pm = parents_map(tree)
    reg = ma._load_registered_refusal_codes()
    skip_ranges = [(n.lineno, n.end_lineno or n.lineno) for n in ast.walk(tree)
                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name in ma.SKIP_FUNCTIONS]
    sites = ma.enumerate_sites(path, mode="all", target_key=tk)
    by_op = Counter(s["op"] for s in sites)
    wc_pos = {(s["line"], s["c0"]) for s in sites if s["op"] == "wrong-code"}
    rr_lines = {s["line"] for s in sites if s["op"] == "refusal-return"}
    bd_pos = {(s["line"], s["c0"]) for s in sites if s["op"] == "boundary"}
    lg_pos = {(s["line"], s["c0"]) for s in sites if s["op"] == "logic"}

    # --- refusal-code literals
    lit_total, lit_enum = 0, 0
    lit_unenum: list[dict] = []
    lit_classes: Counter = Counter()
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value in reg:
            lit_total += 1
            # wrong-code sites are keyed by the column of the first character inside the quotes
            if (n.lineno, n.col_offset + 1) in wc_pos:
                lit_enum += 1
                continue
            cls = classify_literal(n, pm, lines, skip_ranges)
            lit_classes[cls] += 1
            fn = enclosing(n, pm, (ast.FunctionDef, ast.AsyncFunctionDef))
            lit_unenum.append({"target": tk, "file": ma.TARGET_FILES[tk], "line": n.lineno, "col": n.col_offset, "code": n.value,
                               "class": cls, "function": fn.name if fn else "<module>", "text": lines[n.lineno - 1].strip()[:150]})

    # --- refusing return/raise statements
    def refusing(st) -> bool:
        if isinstance(st, ast.Raise):
            return st.exc is not None
        v = st.value
        if v is None:
            return False
        if isinstance(v, ast.Constant) and (v.value is False or v.value is None or (isinstance(v.value, str) and v.value in reg)):
            return True
        if isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id == "VerifierResult":
            a0 = v.args[0] if v.args else None
            return not (isinstance(a0, ast.Constant) and a0.value == "ADMIT")
        if isinstance(v, ast.Tuple) and v.elts and isinstance(v.elts[0], ast.Constant) and v.elts[0].value is False:
            return True
        return any(isinstance(c, ast.Constant) and isinstance(c.value, str) and c.value in reg for c in ast.walk(v))

    rr_total = rr_enum = 0
    rr_classes: Counter = Counter()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Return, ast.Raise)) and refusing(n):
            if any(lo <= n.lineno <= hi for lo, hi in skip_ranges):
                continue
            rr_total += 1
            if n.lineno in rr_lines:
                rr_enum += 1
                continue
            first = lines[n.lineno - 1].lstrip()
            if not first.startswith(("return", "raise")):
                rr_classes["inline `if …: return/raise …` on one line"] += 1
            elif isinstance(n, ast.Raise):
                exc = n.exc.func.id if isinstance(n.exc, ast.Call) and isinstance(n.exc.func, ast.Name) else type(n.exc).__name__
                rr_classes[f"raise {exc} (not ValueError/RuntimeError/PermissionError, no code literal)"] += 1
            elif isinstance(n.value, ast.Constant) and n.value.value is None:
                rr_classes["`return None` classified as tail / except / null-guard (excluded by design)"] += 1
            elif isinstance(n.value, ast.Call):
                rr_classes["`return VerifierResult(<non-literal verdict>, …)` / other call"] += 1
            else:
                rr_classes["other refusing return"] += 1

    # --- operators
    toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
    in_skip = lambda ln: any(lo <= ln <= hi for lo, hi in skip_ranges)  # noqa: E731
    cmp_total = sum(1 for t in toks if t.type == tokenize.OP and t.string in ("<", "<=", ">", ">=") and not in_skip(t.start[0]))
    cmp_enum = sum(1 for t in toks if t.type == tokenize.OP and t.string in ("<", "<=", ">", ">=") and (t.start[0], t.start[1]) in bd_pos)
    eq_total = sum(1 for t in toks if t.type == tokenize.OP and t.string in ("==", "!=") and not in_skip(t.start[0]))
    bo_total = sum(1 for t in toks if t.type == tokenize.NAME and t.string in ("and", "or") and not in_skip(t.start[0]))
    bo_enum = sum(1 for t in toks if t.type == tokenize.NAME and t.string in ("and", "or") and (t.start[0], t.start[1]) in lg_pos)
    # --- classify every and/or connective by syntactic context and whether the `logic` operator mutates it
    kw = [t for t in toks if t.type == tokenize.NAME and t.string in ("and", "or")]
    conn_classes: Counter = Counter()
    conn_unenum: list[dict] = []
    for bo_n in [n for n in ast.walk(tree) if isinstance(n, ast.BoolOp)]:
        if in_skip(bo_n.lineno):
            continue
        op_s = "and" if isinstance(bo_n.op, ast.And) else "or"
        cur, ctx = bo_n, "other"
        while cur in pm:
            par = pm[cur]
            if isinstance(par, ast.If) and cur is par.test:
                ctx = "if-test"
            elif isinstance(par, ast.While) and cur is par.test:
                ctx = "while-test"
            elif isinstance(par, ast.IfExp) and cur is par.test:
                ctx = "ternary-test"
            elif isinstance(par, ast.Assert):
                ctx = "assert"
            elif isinstance(par, ast.comprehension):
                ctx = "comprehension"
            elif isinstance(par, ast.Return):
                ctx = "return-value"
            elif isinstance(par, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                ctx = "assign-value"
            elif isinstance(par, ast.Call):
                ctx = "call-argument"
            elif isinstance(par, ast.stmt):
                ctx = "other"
            else:
                cur = par
                continue
            break
        boolv = ma._is_boolean_valued_boolop(bo_n)
        fn = enclosing(bo_n, pm, (ast.FunctionDef, ast.AsyncFunctionDef))
        for i in range(len(bo_n.values) - 1):
            lhs, rhs = bo_n.values[i], bo_n.values[i + 1]
            l_end, r_start = (lhs.end_lineno, lhs.end_col_offset), (rhs.lineno, rhs.col_offset)
            t = next((t for t in kw if t.string == op_s and l_end <= t.start and t.end <= r_start), None)
            if t is None:
                continue
            if (t.start[0], t.start[1]) in lg_pos:
                conn_classes[f"MUTATED      {ctx}"] += 1
            else:
                kind = "boolean-valued" if boolv else "value-fallback (`a or default`)"
                conn_classes[f"not mutated  {ctx} / {kind}"] += 1
                if boolv and ctx in ("if-test", "assign-value", "return-value", "ternary-test"):
                    conn_unenum.append({"target": tk, "file": ma.TARGET_FILES[tk], "line": t.start[0], "col": t.start[1], "op": op_s, "ctx": ctx,
                                        "function": fn.name if fn else "<module>", "text": lines[t.start[0] - 1].strip()[:150]})
    return {"target": tk, "enumerated": dict(by_op), "connective_classes": dict(conn_classes), "unenumerated_connectives": conn_unenum,
            "code_literals": {"total": lit_total, "enumerated": lit_enum, "unenumerated_by_class": dict(lit_classes)},
            "refusing_statements": {"total": rr_total, "enumerated": rr_enum, "unenumerated_by_class": dict(rr_classes)},
            "comparisons": {"lt_le_gt_ge_total": cmp_total, "enumerated": cmp_enum, "eq_ne_total_never_mutated": eq_total},
            "connectives": {"and_or_total": bo_total, "enumerated": bo_enum}, "unenumerated_literals": lit_unenum}


def probe_one(args):
    repo, site, new_code, timeout = args
    tmp = Path(tempfile.mkdtemp(prefix="census-probe-"))
    try:
        cp_dir = tmp / "repo"
        cp_dir.mkdir()
        for entry in repo.iterdir():
            if entry.name in (".git", "site", "dist", "__pycache__", ".temp", "audit-artifacts"):
                continue
            if entry.name == "tools":
                shutil.copytree(entry, cp_dir / "tools", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            else:
                os.symlink(entry, cp_dir / entry.name)
        f = cp_dir / site["file"]
        ls = f.read_text(encoding="utf-8").split("\n")
        ln = ls[site["line"] - 1]
        old_tok = site.get("code") or site["op"]
        c0 = site["col"] + (1 if "code" in site else 0)
        assert ln[c0:c0 + len(old_tok)] == old_tok, (site, ln[c0:c0 + 40])
        ls[site["line"] - 1] = ln[:c0] + new_code + ln[c0 + len(old_tok):]
        f.write_text("\n".join(ls), encoding="utf-8")
        oracle = ([sys.executable, "-B", "tools/nc_rpc_adapter.py"] if site["target"] == "adapter"
                  else [sys.executable, "-B", "tools/speclint.py", "--require-jsonschema", "--fail-fast"])
        try:
            cp = subprocess.run(oracle, cwd=cp_dir, capture_output=True, text=True, timeout=timeout,
                                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
            comb = (cp.stdout + "\n" + cp.stderr).strip()
            out = comb.splitlines()
            outcome = "survived" if cp.returncode == 0 else ("exception" if "Traceback (most recent call last):" in comb and "AssertionError" not in comb else "killed")
            return {**site, "new": new_code, "survived": cp.returncode == 0, "outcome": outcome, "tail": (out[-1] if out else "")[:200]}
        except subprocess.TimeoutExpired:
            return {**site, "new": new_code, "survived": False, "outcome": "timeout", "tail": "timeout"}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    ap.add_argument("--probe", type=int, default=0, help="probe up to N un-enumerated code literals per (target, class) with the full oracle")
    ap.add_argument("--probe-logic", type=int, default=0, help="probe up to N boolean-valued connectives per target that the `logic` operator skips")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--json-out")
    ap.add_argument("--seed", type=int, default=20)
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(Path(__file__).resolve().parent)
    ma = load_ma(repo)
    reg = sorted(ma._load_registered_refusal_codes())
    res = [census(repo, ma, tk) for tk in ("verifier", "ref", "adapter")]
    tot_lit = tot_lit_enum = tot_real_unenum = 0
    for r in res:
        cl, rs, cm, bo = r["code_literals"], r["refusing_statements"], r["comparisons"], r["connectives"]
        print(f"\n## {ma.TARGET_FILES[r['target']]}   enumerated sites: {r['enumerated']}")
        print(f"  registered refusal-code string literals : {cl['total']:5d}   mutated by `wrong-code`: {cl['enumerated']:5d}   NOT mutated: {cl['total'] - cl['enumerated']:5d}")
        for k, v in sorted(cl["unenumerated_by_class"].items(), key=lambda kv: -kv[1]):
            print(f"      {v:5d}  {k}")
        print(f"  refusing return/raise statements        : {rs['total']:5d}   mutated by `refusal-return`: {rs['enumerated']:5d}   NOT mutated: {rs['total'] - rs['enumerated']:5d}")
        for k, v in sorted(rs["unenumerated_by_class"].items(), key=lambda kv: -kv[1]):
            print(f"      {v:5d}  {k}")
        print(f"  < <= > >= operators                     : {cm['lt_le_gt_ge_total']:5d}   mutated by `boundary`: {cm['enumerated']:5d}   (== / != never mutated: {cm['eq_ne_total_never_mutated']})")
        print(f"  and / or connectives                    : {bo['and_or_total']:5d}   mutated by `logic`: {bo['enumerated']:5d}")
        for k, v in sorted(r["connective_classes"].items(), key=lambda kv: (not kv[0].startswith("MUTATED"), -kv[1])):
            print(f"      {v:5d}  {k}")
        tot_lit += cl["total"]
        tot_lit_enum += cl["enumerated"]
        tot_real_unenum += sum(v for k, v in cl["unenumerated_by_class"].items() if "excluded by design" not in k)
    probes = []
    if a.probe:
        rnd = random.Random(a.seed)
        todo = []
        for r in res:
            by_cls: dict[str, list] = {}
            for s in r["unenumerated_literals"]:
                if "excluded by design" in s["class"] or "comparison operand" in s["class"]:
                    continue
                by_cls.setdefault(s["class"], []).append(s)
            for cls, ss in sorted(by_cls.items()):
                for s in rnd.sample(ss, min(a.probe, len(ss))):
                    new = "WIRE_JSON" if s["code"] != "WIRE_JSON" else "WIRE_SIZE"
                    todo.append((repo, s, new, 900))
        print(f"\n## Probing {len(todo)} un-enumerated refusal-code literals with the FULL oracle (same substitution the `wrong-code` operator uses)")
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
            probes = list(ex.map(probe_one, todo))
        for p in probes:
            print(f"  {'SURVIVED' if p['survived'] else 'killed  '} {p['file']}:{p['line']} [{p['function']}] {p['code']} -> {p['new']} | {p['class']} | {p['text'][:90]}")
        n_surv = sum(p["survived"] for p in probes)
        print(f"\n  {n_surv}/{len(probes)} probed un-enumerated literals SURVIVE the full oracle (speclint incl. self-tests and meta-tests)")
    lprobes = []
    if a.probe_logic:
        rnd = random.Random(a.seed + 1)
        todo = []
        for r in res:
            ss = r["unenumerated_connectives"]
            for s in rnd.sample(ss, min(a.probe_logic, len(ss))):
                todo.append((repo, s, "or" if s["op"] == "and" else "and", 900))
        print(f"\n## Probing {len(todo)} boolean-valued connectives that the `logic` operator skips (and <-> or), FULL oracle")
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
            lprobes = list(ex.map(probe_one, todo))
        for p in lprobes:
            print(f"  {p['outcome']:9s} {p['file']}:{p['line']} [{p['function']}] {p['op']} -> {p['new']} ({p['ctx']}) | {p['text'][:100]}")
        oc = Counter(p["outcome"] for p in lprobes)
        print(f"\n  outcomes of {len(lprobes)} skipped connectives under the full oracle: {dict(oc)}")
        probes = probes + lprobes
    if a.json_out:
        Path(a.json_out).write_text(json.dumps({"census": res, "probes": probes}, indent=1))
    print(f"\nCENSUS: {tot_lit_enum}/{tot_lit} registered refusal-code literals in the three audited files are `wrong-code` mutation sites; "
          f"{tot_real_unenum} literals outside self-test helpers are never mutated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
