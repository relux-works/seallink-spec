#!/usr/bin/env python3
"""gate_harness.py - shared helpers for the vectors-physical PoCs.

* locates the repo root (walks up to tools/seallink_verifier.py, or --repo PATH);
* extracts the repository's Physical-Consistency Gate `_audit_chainview_integrity` (a closure nested inside
  tools/speclint.py::main, D20-FIX-19) *and* the real dispatch loop that decides which fixtures are positive /
  waived, straight from the speclint source via `ast`, so both can be executed on in-memory vectors without
  running the rest of speclint and without writing anything;
* drives the real reference (`tools/build_security_suite.py::execute_security_case` -> `Tier1Verifier`).

Read-only with respect to the repository (imports with sys.dont_write_bytecode = True).
"""
import argparse
import ast
import contextlib
import io
import json
import os
import sys
from typing import Any

sys.dont_write_bytecode = True


def find_repo(argv=None):
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args(argv)
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("cannot locate repo root (use --repo PATH)")
        d = nd


def _import_tools(repo):
    tools = os.path.join(repo, "tools")
    if tools not in sys.path:
        sys.path.insert(0, tools)
    import seallink_ref as sl
    import seallink_verifier as sv
    import build_security_suite as sec
    return sl, sv, sec


def load_gate(repo):
    """Return (gate(ch, ctx, **kw) -> errors, dispatch(vectors) -> errors, (fn_first, fn_last, disp_first, disp_last))."""
    sl, sv, _ = _import_tools(repo)
    path = os.path.join(repo, "tools", "speclint.py")
    tree = ast.parse(open(path).read())
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    idx = next(i for i, n in enumerate(main.body) if isinstance(n, ast.FunctionDef) and n.name == "_audit_chainview_integrity")

    def _assigns_ndjson(node):
        if isinstance(node, ast.AnnAssign):
            return getattr(node.target, "id", None) == "ndjson_rows"
        if isinstance(node, ast.Assign):
            return any(getattr(t, "id", None) == "ndjson_rows" for t in node.targets)
        return False
    end = next(i for i in range(idx + 1, len(main.body)) if _assigns_ndjson(main.body[i]))
    fn_mod = ast.Module(body=[main.body[idx]], type_ignores=[])
    disp_mod = ast.Module(body=main.body[idx + 1:end], type_ignores=[])
    fn_code = compile(fn_mod, "tools/speclint.py::_audit_chainview_integrity", "exec")
    disp_code = compile(disp_mod, "tools/speclint.py::physical-gate-dispatch", "exec")
    lines = (main.body[idx].lineno, main.body[idx].end_lineno, main.body[idx + 1].lineno, main.body[end - 1].end_lineno)

    def gate(ch, ctx="poc", **kw):
        ns = {"errors": [], "sl": sl, "sv": sv, "Any": Any}
        exec(fn_code, ns)
        ns["_audit_chainview_integrity"](ch, ctx, **kw)
        return ns["errors"]

    def dispatch(vectors):
        ns = {"errors": [], "sl": sl, "sv": sv, "Any": Any, "vectors": vectors}
        exec(fn_code, ns)
        exec(disp_code, ns)
        return ns["errors"]
    return gate, dispatch, lines


def load_vectors(repo, only=None):
    out = {}
    vdir = os.path.join(repo, "vectors")
    for f in sorted(os.listdir(vdir)):
        if f.endswith(".json") and (only is None or f in only):
            with open(os.path.join(vdir, f), "rb") as fh:
                out[f] = json.loads(fh.read())
    return out


def run_reference(repo, case):
    """Execute one security-conformance case through the real reference; returns (verdict, refusal)."""
    _, _, sec = _import_tools(repo)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            return sec.execute_security_case(case, require_jsonschema=True)
    except Exception as exc:  # noqa: BLE001 - PoC reporting
        return ("EXCEPTION", type(exc).__name__ + ": " + str(exc)[:80])


def chain_observation(repo, case_inputs, chain, risk_class=1):
    """The reference's own SPEC-02 §4 observation check on one ChainView (constructed like the security runner)."""
    _, sv, sec = _import_tools(repo)
    v = sv.Tier1Verifier(
        pinned_network=case_inputs.get("pinned_network", "main"),
        pinned_genesis=case_inputs.get("pinned_genesis", sec.GENESIS_MAIN),
        enforce_schemas=True,
        require_jsonschema=True,
        require_observation_bracket=case_inputs.get("require_observation_bracket", True),
    )
    return v.check_chain_observation(sv.ChainView(chain), risk_class=risk_class)


def tx_by_prefix(cv, prefix):
    hits = [t for t in cv["txs"] if t.startswith(prefix)]
    if len(hits) != 1:
        raise KeyError("tx prefix %s matches %d txs" % (prefix, len(hits)))
    return hits[0]
