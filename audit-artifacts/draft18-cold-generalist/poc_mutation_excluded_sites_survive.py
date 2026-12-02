#!/usr/bin/env python3
"""PoC: security-relevant boolean connectives that mutation_audit.py never enumerates are ALSO not pinned by
the CI oracle -- i.e. the advertised "100.0% (3499/3499)" says nothing about them.

For each selected site in tools/seallink_verifier.py the script swaps ONE `and`<->`or` connective (exactly what
the `logic` operator would do), then runs the very oracle CI uses for verifier mutants
(`python3 -B tools/speclint.py --require-jsonschema --fail-fast`, which also runs the in-file self_test()).
Exit code 0 == mutant SURVIVED the full CI oracle.

The sites are taken from poc_mutation_site_exclusions.py output (connectives dropped by
`_is_short_circuit_guard_operand` / `_is_null_or_type_guard`) and chosen so that the swap cannot raise
(no attribute/subscript access on a None-guarded name).

Usage: python3 poc_mutation_excluded_sites_survive.py --repo <clean checkout of 4522c4b> [--jobs 4]

Auditor's manual review of the observed run (logs/poc_mutation_excluded_sites_survive.log): 6/8 excluded
connectives are killed by the existing oracle; the 2 survivors (verifier :4558 and :7705) are EQUIVALENT
mutants - :4558 is subsumed by the full-window B_2 re-check at :5873-5877 (its only caller is :5857), and :7705
is subsumed by `anc_ok = icp["log_id"] in valid_lids` (:7699) / same-log identity.  So this spot check shows the
exclusion is a scope limitation of the "100%" claim, NOT a demonstrated untested security property.
"""
from __future__ import annotations

import argparse
import ast
import concurrent.futures
import importlib.util
import io
import shutil
import subprocess
import sys
import tempfile
import tokenize
from pathlib import Path

TARGET = "tools/seallink_verifier.py"
# (line, lhs-source-prefix) of excluded connectives; the connective right after that lhs is swapped
SITES = [
    (2368, "not spent_by"),
    (4511, 'cand["seq"] != prev_active_seq + 1'),
    (4558, 'b2_st != "valid"'),
    (4832, 'bseal_out.get("script_pubkey_hex") != bs_spk.hex()'),
    (4833, "not spent_match"),
    (6064, "awaiting_activation"),
    (7704, 'icp["log_id"] not in valid_lids'),
    (1374, "not self.is_regtest"),
]


def find_connective(text: str, line: int, lhs_prefix: str):
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, ast.BoolOp):
            for i in range(len(node.values) - 1):
                lhs, rhs = node.values[i], node.values[i + 1]
                if lhs.lineno != line:
                    continue
                src = " ".join((ast.get_source_segment(text, lhs) or "").split())
                if not src.startswith(lhs_prefix):
                    continue
                op = "and" if isinstance(node.op, ast.And) else "or"
                l_end = (lhs.end_lineno, lhs.end_col_offset)
                r_start = (rhs.lineno, rhs.col_offset)
                for tok in tokenize.generate_tokens(io.StringIO(text).readline):
                    if tok.type == tokenize.NAME and tok.string == op and l_end <= tok.start and tok.end <= r_start:
                        return tok.start[0], tok.start[1], op, f"({src}) {op} ({' '.join((ast.get_source_segment(text, rhs) or '').split())})"
    return None


def run_site(repo: Path, site) -> tuple:
    line, prefix = site
    text = (repo / TARGET).read_text(encoding="utf-8")
    hit = find_connective(text, line, prefix)
    if hit is None:
        return (line, "SITE-NOT-FOUND", prefix, "")
    ln, col, op, desc = hit
    new = "or" if op == "and" else "and"
    lines = text.splitlines(keepends=True)
    lines[ln - 1] = lines[ln - 1][:col] + new + lines[ln - 1][col + len(op):]
    tmp = Path(tempfile.mkdtemp(prefix="sl-excl-mut-"))
    try:
        dst = tmp / "repo"
        shutil.copytree(repo, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", "site", "dist", ".temp", "cleanroom-impl", "audit-artifacts"))
        (dst / TARGET).write_text("".join(lines), encoding="utf-8")
        p = subprocess.run([sys.executable, "-B", "tools/speclint.py", "--require-jsonschema", "--fail-fast"],
                           cwd=dst, capture_output=True, text=True, timeout=1800)
        outcome = "SURVIVED" if p.returncode == 0 else "killed"
        tail = (p.stdout + p.stderr).strip().splitlines()[-1][:120] if (p.stdout + p.stderr).strip() else ""
        return (ln, outcome, f"{op}->{new}", desc[:150] + ("" if outcome == "SURVIVED" else f"  [{tail}]"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--jobs", type=int, default=4)
    a = ap.parse_args()
    repo = Path(a.repo).resolve()
    spec = importlib.util.spec_from_file_location("mutation_audit", repo / "tools" / "mutation_audit.py")
    ma = importlib.util.module_from_spec(spec)
    sys.modules["mutation_audit"] = ma
    spec.loader.exec_module(ma)
    enumerated = {(s["line"], s["c0"]) for s in ma.enumerate_sites(repo / TARGET, mode="logic", target_key="verifier")}
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        results = list(ex.map(lambda s: run_site(repo, s), SITES))
    survivors = 0
    text = (repo / TARGET).read_text(encoding="utf-8")
    for (ln, outcome, swap, desc), site in zip(results, SITES):
        hit = find_connective(text, site[0], site[1])
        in_ci = hit is not None and (hit[0], hit[1]) in enumerated
        survivors += outcome == "SURVIVED"
        print(f"{TARGET}:{ln:<5} {swap:9s} enumerated_by_CI={in_ci!s:5s} {outcome:8s} {desc}")
    print("RESULT: " + (f"CONFIRMED {survivors}/{len(SITES)} security connectives excluded from the CI logic operator also "
                        "SURVIVE the full CI oracle (incl. self_test) when mutated" if survivors else "NOT CONFIRMED"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
