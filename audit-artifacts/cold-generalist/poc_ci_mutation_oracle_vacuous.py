#!/usr/bin/env python3
"""
PoC (CI/tooling slice): tools/mutation_audit.py reports "100.0% killed" (and exits 0 under
`--min-kill-pct 100`, the exact CI invocation) in two situations where it has proven nothing.

  A. NO BASELINE RUN. The kill oracle is "speclint exited non-zero" (mutation_audit.py:185-192, :231).
     The auditor never checks that the UNMUTATED tree passes speclint. If the gate is already red for
     an unrelated reason, every mutant is "killed". Demo: one stale version string is appended to
     CONFORMANCE.md in a temp copy (speclint check #6 fails, nothing to do with the verifier) ->
     `mutation_audit.py --target ref --mode wrong-code --min-kill-pct 100` prints 150/150 (100.0%), exit 0,
     although a share of those mutants ended with the unrelated error as the ONLY error on record
     (with --fail-fast the vector sections that could judge them never ran).
     In ci.yml the three `ref_mutation_audit` jobs do not `needs:` the lint job, so they go green on a
     red tree; exception and timeout outcomes are also counted as kills (:231 `outcome != "survived"`).

  B. NO FLOOR ON THE DENOMINATOR. `pct = 100.0 if total == 0` (mutation_audit.py:289) and sites are
     found by a per-line text filter (single-line statements with balanced parentheses, :83-88).
     Demo: a behaviour-preserving re-wrap of every refusal statement in seallink_ref.py (a line
     break inside the parentheses, as a formatter may do) -> speclint still PASSES on the copy,
     the `wrong-code` population drops 150 -> 0 and the audit prints "0/0 killed (100.0%)", exit 0.

Nothing in the repo is modified (two tempfile.mkdtemp() copies; the shipped auditor is executed
unmodified from inside each copy). Runtime: ~2-4 min on a busy machine (150 short fail-fast speclint
runs + two full speclint runs). Exit 0 + "RESULT: CONFIRMED" when A and B both reproduce.
"""
from __future__ import annotations

import collections
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
IGN = shutil.ignore_patterns(".git", "site", "__pycache__", "*.pyc", "dist", ".temp", "audit-artifacts", ".claude")
CI_CMD = 'python3 tools/mutation_audit.py --target ref --mode "${{ matrix.mode }}" --min-kill-pct 100'


def run(repo: Path, *argv: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", *argv], cwd=repo, env=ENV, capture_output=True, text=True)


def last(p: subprocess.CompletedProcess) -> str:
    out = (p.stdout + p.stderr).strip().splitlines()
    return out[-1][:160] if out else ""


def main() -> int:
    assert CI_CMD in (ROOT / ".github/workflows/ci.yml").read_text(), "ci.yml invocation changed"
    workers = str(max(2, min(8, (os.cpu_count() or 4) // 2)))
    tmp = Path(tempfile.mkdtemp(prefix="poc-ci-oracle-"))
    try:
        # ---------------------------------------------------------------- A
        print("=== A. Baseline is red for an unrelated reason -> audit says 100% ===")
        repo_a = tmp / "a"
        shutil.copytree(ROOT, repo_a, ignore=IGN)
        with (repo_a / "CONFORMANCE.md").open("a", encoding="utf-8") as fh:
            fh.write("\n<!-- editorial slip: this paragraph still says 1.0.0-draft.1 -->\n")
        base = run(repo_a, "tools/speclint.py", "--require-jsonschema", "--fail-fast")
        errs = [ln for ln in (base.stdout + base.stderr).splitlines() if ln.startswith("ERROR")]
        print(f"unmutated copy: speclint exit={base.returncode}; first error: {errs[0][:150] if errs else None}")
        rep_a = tmp / "a.json"
        aud = run(repo_a, "tools/mutation_audit.py", "--target", "ref", "--mode", "wrong-code", "--min-kill-pct", "100", "--workers", workers, "--json-out", str(rep_a))
        print(f"mutation_audit exit={aud.returncode}: {aud.stdout.strip().splitlines()[0][:200] if aud.stdout.strip() else aud.stderr.strip()[-200:]}")
        ja = json.loads(rep_a.read_text()) if rep_a.is_file() else {}
        tails = collections.Counter(r["tail"] for r in ja.get("results", []))
        outcomes = collections.Counter(r["outcome"] for r in ja.get("results", []))
        only_unrelated = tails.get("FAILED with 1 error(s).", 0)
        print(f"outcomes: {dict(outcomes)}")
        print(f"kills whose run ended with exactly ONE error on record (= only the unrelated CONFORMANCE.md one; with --fail-fast the vector")
        print(f"  sections that could have judged the mutant were skipped): {only_unrelated} of {ja.get('total')}  -> counted as killed, never actually tested")
        print(f"other kill tails (genuine early kills by seallink_ref.self_test etc.): {[(t[:70], n) for t, n in tails.most_common(4) if t != 'FAILED with 1 error(s).']}")
        ok_a = (base.returncode != 0 and aud.returncode == 0 and ja.get("total", 0) > 0 and ja.get("killed") == ja.get("total")
                and ja.get("kill_pct") == 100.0 and only_unrelated > 0)
        print(f"A reproduced (red baseline, {ja.get('killed')}/{ja.get('total')} 'killed', audit exit 0, {only_unrelated} untested kills): {ok_a}")

        # ---------------------------------------------------------------- B
        print("\n=== B. Behaviour-preserving re-wrap empties the population -> '0/0 killed (100.0%)' ===")
        repo_b = tmp / "b"
        shutil.copytree(ROOT, repo_b, ignore=IGN)
        sys.path.insert(0, str(ROOT / "tools"))
        sys.dont_write_bytecode = True
        import mutation_audit as ma  # noqa: E402  (read-only: enumerate the shipped population)

        ref = repo_b / "tools" / "seallink_ref.py"
        before = len(ma.enumerate_sites(ROOT / "tools/seallink_ref.py", mode="wrong-code", target_key="ref"))
        site_lines = {s["line"] for s in ma.enumerate_sites(ROOT / "tools/seallink_ref.py", mode="wrong-code", target_key="ref")}
        new_lines = []
        for i, line in enumerate(ref.read_text(encoding="utf-8").splitlines(), 1):
            if i in site_lines:
                indent = line[: len(line) - len(line.lstrip())]
                s = line.strip()
                if s.startswith("raise ValueError("):
                    new_lines += [indent + "raise ValueError(", indent + "    " + s[len("raise ValueError("):]]  # raise ValueError(   /   "CODE")
                elif s.startswith("return "):
                    new_lines += [indent + "return (" + s[len("return "):], indent + ")"]  # return (EXPR   /   )
                else:
                    new_lines.append(line)
            else:
                new_lines.append(line)
        ref.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        rewrapped = len(new_lines) - len((ROOT / "tools/seallink_ref.py").read_text(encoding="utf-8").splitlines())
        print(f"re-wrapped refusal statements in the copy of seallink_ref.py (`return (False, \"CODE\"` / `)` and `raise ValueError(` / `\"CODE\")`); pristine wrong-code population: {before}")
        sl_b = run(repo_b, "tools/speclint.py", "--require-jsonschema")
        print(f"speclint on re-wrapped copy: exit={sl_b.returncode} | {last(sl_b)}  (behaviour preserved)")
        rep_b = tmp / "b.json"
        aud_b = run(repo_b, "tools/mutation_audit.py", "--target", "ref", "--mode", "wrong-code", "--min-kill-pct", "100", "--workers", workers, "--json-out", str(rep_b))
        jb = json.loads(rep_b.read_text()) if rep_b.is_file() else {}
        print(f"mutation_audit exit={aud_b.returncode}: {aud_b.stdout.strip().splitlines()[0][:200] if aud_b.stdout.strip() else aud_b.stderr.strip()[-200:]}")
        ok_b = sl_b.returncode == 0 and aud_b.returncode == 0 and jb.get("total") == 0 and before > 0
        print(f"B reproduced (population {before} -> {jb.get('total')}, kill_pct={jb.get('kill_pct')}, audit exit 0, lines moved: {rewrapped}): {ok_b}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    print("RESULT: CONFIRMED" if ok_a and ok_b else "RESULT: NOT REPRODUCED")
    return 0 if ok_a and ok_b else 1


if __name__ == "__main__":
    sys.exit(main())
