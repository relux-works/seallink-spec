#!/usr/bin/env python3
"""Does `tools/mutation_audit.py::enumerate_sites` see the constructs the draft.20 notes say it now sees — and which
refusal-relevant constructs does it still not see?

A synthetic target file with one construct per line is enumerated by the REAL `enumerate_sites` (loaded from the
repo, run inside a throw-away root so that `relative_to(ROOT)` works). No repository file is touched.

Claimed closed in draft.20 (CHANGELOG.md:15, D20-DEC-10 "closed all 4 AST blind spots"):
  A1 multi-code ternaries                       A2 dynamic `VerifierResult("REFUSE", var)`
  A3 boolean `Assign` / `AnnAssign` `BoolOp`s   A4 trailing clauses after a short-circuit guard
Residual constructs probed (not claimed):
  R1 inline `if c: return <refusal>` on one line        R2 refusal code assigned to a variable / table
  R3 `x is not None and <predicate on x>` in an `if`    R4 `while a and b` test
  R5 `==` / `!=` comparisons                             R6 numeric limits (constants)

Usage: python3 check_ast_blind_spots.py [--repo PATH]
Ends with `BLIND-SPOT-CHECK: claimed 4/4 closed; residual n/6 not enumerated` (exit 0 when the four claimed ones hold).
"""
from __future__ import annotations

import argparse
import importlib.util
import shutil
import sys
import tempfile
from collections import Counter
from pathlib import Path

TOY = '''\
def f(a, b, x, flag, err, items):
    if a:
        return VerifierResult("REFUSE", "WIRE_JSON" if b else "WIRE_SIZE")      # A1
    if b:
        return VerifierResult("REFUSE", err)                                    # A2
    ok = a == 1 and b == 2                                                      # A3 assign
    ok2: bool = a == 1 or b == 2                                                # A3 annassign
    if x is not None and x.a == 1 and flag == 2:                                # A4
        return VerifierResult("REFUSE", "WIRE_TYPE")
    if a == 3: return VerifierResult("REFUSE", "WIRE_MEMBER")                   # R1
    code = "WIRE_STRING"                                                        # R2
    if x is not None and x.seq > 4096:                                          # R3
        return VerifierResult("REFUSE", code)
    while a < 5 and b < 7:                                                      # R4
        a += 1
    if a == 9 or b != 9:                                                        # R5
        return VerifierResult("REFUSE", "WIRE_KEY")
    if len(items) > 16384:                                                      # R6
        return VerifierResult("REFUSE", "WIRE_SIZE")
    return VerifierResult("ADMIT", None)
'''


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found; pass --repo")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(Path(__file__).resolve().parent)
    tmp = Path(tempfile.mkdtemp(prefix="blind-spots-"))
    try:
        (tmp / "tools").mkdir()
        (tmp / "registry").mkdir()
        (tmp / "conformance").mkdir()
        shutil.copy(repo / "tools" / "mutation_audit.py", tmp / "tools" / "mutation_audit.py")
        shutil.copy(repo / "registry" / "refusal-codes.json", tmp / "registry" / "refusal-codes.json")
        shutil.copy(repo / "conformance" / "floor.json", tmp / "conformance" / "floor.json")
        toy = tmp / "tools" / "toy_target.py"
        toy.write_text(TOY)
        spec = importlib.util.spec_from_file_location("ma_toy", tmp / "tools" / "mutation_audit.py")
        ma = importlib.util.module_from_spec(spec)
        sys.modules["ma_toy"] = ma
        spec.loader.exec_module(ma)  # type: ignore[union-attr]
        sites = ma.enumerate_sites(toy, mode="all", target_key="verifier")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    lines = TOY.splitlines()
    by_line: dict[int, Counter] = {}
    for s in sites:
        by_line.setdefault(s["line"], Counter())[s["op"]] += 1

    def at(tag: str) -> list[int]:
        return [i for i, ln in enumerate(lines, 1) if ln.rstrip().endswith(f"# {tag}") or f"# {tag} " in ln]

    def show(tag, desc, want, ops):
        res = []
        for ln in at(tag):
            c = by_line.get(ln, Counter())
            nxt = by_line.get(ln + 1, Counter())  # the refusing return under an `if`
            res.append((ln, dict(c), dict(nxt)))
        got = sum(by_line.get(ln, Counter()).get(op, 0) for ln in at(tag) for op in ops)
        ok = got >= want
        print(f"  {tag:3s} {desc:58s} sites on the line for {ops}: {got} (need >= {want})  -> {'enumerated' if ok else 'NOT ENUMERATED'}   {res}")
        return ok

    print("Claimed closed:")
    c1 = show("A1", "multi-code ternary: both literals wrong-code sites", 2, ["wrong-code"])
    c2 = show("A2", "dynamic VerifierResult(\"REFUSE\", var)", 1, ["refusal-return"])
    c3 = show("A3", "boolean Assign / AnnAssign BoolOp", 2, ["logic"])
    c4 = show("A4", "trailing clause after a null guard (`... and flag == 2`)", 1, ["logic"])
    print("Residual (not claimed):")
    r = [
        show("R1", "inline `if c: return REFUSE` on one line", 1, ["refusal-return", "wrong-code"]),
        show("R2", "refusal code assigned to a variable", 1, ["wrong-code"]),
        show("R3", "`x is not None and x.seq > 4096` connective", 1, ["logic"]),
        show("R4", "`while a < 5 and b < 7` connective / `<` operators", 1, ["logic", "boundary"]),
        show("R5", "`==` / `!=` comparison operators", 1, ["boundary"]),
        show("R6", "numeric limit constant 16384 (only `>` is swapped)", 2, ["boundary"]),
    ]
    claimed = sum([c1, c2, c3, c4])
    print(f"\nBLIND-SPOT-CHECK: claimed {claimed}/4 closed; residual {sum(1 for x in r if not x)}/6 not enumerated")
    return 0 if claimed == 4 else 1


if __name__ == "__main__":
    sys.exit(main())
