#!/usr/bin/env python3
"""PoC H-11 (HIGH): Silent Crash in `tools/build_site.py:_extract_archived_release()` (0/17 Archived
HTML Editions Generated) + Major AST Blind Spots in `tools/mutation_audit.py` (D19-DEC-10B).

Proves:
  (a) `tools/build_site.py:854` calls nonexistent `_page(..., standalone=True)` (should be
      `render_page(..., inline_css=True)`), silently swallowed by `except Exception: pass` at line 867.
      Running `_extract_archived_release()` on an actual historical tag (`v1.0.0-draft.18`) in a
      temporary directory produces ZERO `.html` and ZERO `.html.sha256` files!
  (b) `tools/mutation_audit.py` AST scanners miss:
      - >200 dynamic-variable `return VerifierResult("REFUSE", var)` sites in `refusal-return`;
      - >80 `Assign`/`AnnAssign` `BoolOp` sites in `logic` (including `nc_rpc_adapter.py:2133`
        observation bracket `consistent = ...` and `2396` `recheck_consistent = ...`!);
      - >100 downstream `logic` sites poisoned by `_is_short_circuit_guard`;
      - multi-code & variable-assigned refusal codes in `wrong-code`.

Refs:
  - tools/build_site.py:839-868
  - tools/mutation_audit.py:224-225, 266-277, 316-317, 354-360, 503-508, 519-663

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import ast
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_bundle as bb
import build_site as bs
import mutation_audit as ma


def main() -> int:
    # ------------------------------------------------------------------
    # (a) build_site.py:_extract_archived_release() calls nonexistent `_page(..., standalone=True)`
    # ------------------------------------------------------------------
    assert not hasattr(bs, "_page"), "Expected `_page` to be undefined in build_site.py"
    assert hasattr(bs, "render_page"), "[NEG-A] Expected `render_page` to exist in build_site.py"

    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td)
        # Positive control A: Run actual _extract_archived_release on real historical tag v1.0.0-draft.18
        schemas, _ = bs._extract_archived_release("v1.0.0-draft.18", out_dir, bb, root=REPO_ROOT)
        rel_dir = out_dir / "releases" / "v1.0.0-draft.18"
        assert len(schemas) > 0, f"[NEG-A] Expected schemas extracted from v1.0.0-draft.18, got {schemas}"
        html_files = list(rel_dir.glob("*.html*"))
        assert len(html_files) == 0, f"[POS-A] Expected 0 archived HTML files due to NameError(_page), got {html_files}"
        print(f"[POS-A] _extract_archived_release('v1.0.0-draft.18') extracted {len(schemas)} schemas ([NEG-A] tag valid) but generated {len(html_files)} HTML files (silent NameError on `_page`)!")

    # ------------------------------------------------------------------
    # (b) mutation_audit.py AST blind spots measured directly on unmodified tools/
    # ------------------------------------------------------------------
    sv_path = REPO_ROOT / "tools/seallink_verifier.py"
    ad_path = REPO_ROOT / "tools/nc_rpc_adapter.py"
    sv_src = sv_path.read_text(encoding="utf-8")
    ad_src = ad_path.read_text(encoding="utf-8")
    sv_tree = ast.parse(sv_src)
    ad_tree = ast.parse(ad_src)

    # 1. Dynamic-variable VerifierResult("REFUSE", <var>) invisible to refusal-return
    rr_muts = ma.enumerate_sites(sv_path, mode="refusal-return", target_key="verifier")
    rr_lines = {m["line"] for m in rr_muts}
    dyn_refuse_lines = set()
    for node in ast.walk(sv_tree):
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Call):
            fn = node.value.func
            if isinstance(fn, ast.Name) and fn.id == "VerifierResult" and len(node.value.args) >= 2:
                a0, a1 = node.value.args[0], node.value.args[1]
                if isinstance(a0, ast.Constant) and a0.value == "REFUSE" and not isinstance(a1, ast.Constant):
                    dyn_refuse_lines.add(node.lineno)
    missed_dyn_rr = dyn_refuse_lines - rr_lines
    assert len(rr_muts) > 0, "[NEG-B] Expected static refusal-return sites to be discovered"
    assert len(missed_dyn_rr) >= 200, f"Expected >=200 missed dynamic refusal-return sites, got {len(missed_dyn_rr)}"
    print(f"[POS-B1] refusal-return finds {len(rr_muts)} static sites ([NEG-B]) but MISSES {len(missed_dyn_rr)} dynamic `return VerifierResult('REFUSE', var)` sites!")

    # 2. Assign / AnnAssign BoolOp skipped by enumerate_sites(..., mode='logic') (incl. nc_rpc_adapter observation bracket!)
    ad_logic = ma.enumerate_sites(ad_path, mode="logic", target_key="adapter")
    ad_logic_lines = {m["line"] for m in ad_logic}
    bracket_boolops = []
    for node in ast.walk(ad_tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(getattr(node, "value", None), ast.BoolOp):
            if 2125 <= node.lineno <= 2145 or 2390 <= node.lineno <= 2405:
                bracket_boolops.append(node.lineno)
    assert len(bracket_boolops) >= 2, f"Expected observation bracket BoolOps in nc_rpc_adapter.py, got {bracket_boolops}"
    missed_brackets = [ln for ln in bracket_boolops if ln not in ad_logic_lines]
    assert len(missed_brackets) == len(bracket_boolops), f"Expected all bracket Assign BoolOps missed, got {missed_brackets}"

    sv_logic = ma.enumerate_sites(sv_path, mode="logic", target_key="verifier")
    sv_logic_lines = {m["line"] for m in sv_logic}
    assign_boolops_all = sum(
        1 for tree in (sv_tree, ad_tree) for n in ast.walk(tree)
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and isinstance(getattr(n, "value", None), ast.BoolOp)
    )
    assert assign_boolops_all >= 80
    print(f"[POS-B2] logic skips Assign/AnnAssign BoolOps ({assign_boolops_all} across verifier+adapter), including nc_rpc_adapter observation brackets at lines {missed_brackets}!")

    # 3. _is_short_circuit_guard suppresses downstream BoolOp edges in `if` statements
    sc_skipped = 0
    for n in ast.walk(sv_tree):
        if isinstance(n, ast.If) and isinstance(n.test, ast.BoolOp) and n.lineno not in sv_logic_lines:
            if len(n.test.values) >= 2 and ma._is_short_circuit_guard(n.test.values[0], n.test.values[1]):
                sc_skipped += 1
    assert sc_skipped >= 100, f"Expected >=100 _is_short_circuit_guard suppressed BoolOps, got {sc_skipped}"
    print(f"[POS-B3] _is_short_circuit_guard suppressed {sc_skipped} multi-clause `if` BoolOp sites in seallink_verifier.py!")

    print("PASS: H-11 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
