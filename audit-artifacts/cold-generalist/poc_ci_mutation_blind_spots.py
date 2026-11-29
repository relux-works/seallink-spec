#!/usr/bin/env python3
"""
PoC (CI/tooling slice): "100.0% 3-mode mutation audit, 2067/2067, 0 survivors" does not mean the
security checks of tools/seallink_verifier.py are pinned by the conformance suite.

tools/mutation_audit.py only mutates
  * single-line `return ...` / `raise ValueError(...)` statements that contain a quoted refusal code
    (plus bare `return False` -- but ONLY when --target ref, mutation_audit.py:118),
  * the first refusal-code literal on such a line (always replaced by WIRE_JSON),
  * the four ordering operators < <= > >=.
Everything else (==, !=, in, not in, is, not, and/or, and every `return False` rejection inside
seallink_verifier.py) is outside the mutant population, so it cannot lower the kill percentage.

Part A quantifies the population against the AST of both target files.
Part B takes five security checks in seallink_verifier.py, deletes each one with the audit's OWN
`refusal-return` operator (mutation_audit._apply_mutation), and proves for every mutant:
  1. the mutated line is not a site in any of the three CI modes (so it is not among the 1427),
  2. the mutant is not equivalent: a concrete hostile input is rejected by the original function and
     accepted by the mutant,
  3. the complete gate `speclint.py --require-jsonschema` (the audit's kill oracle, without
     --fail-fast) still prints "PASS: 0 errors." and exits 0.

Nothing in the repo is modified: each mutant lives in its own tempfile.mkdtemp() copy.
Runtime: ~60-90 s (five full speclint runs in parallel). Exit 0 + "RESULT: CONFIRMED" when at least
one mutant satisfies 1-3 (all five did when this was written).
"""
from __future__ import annotations

import ast
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.dont_write_bytecode = True
import mutation_audit as ma  # noqa: E402  (read-only reuse of the shipped auditor)

ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
CI_MODES = ("refusal-return", "wrong-code", "boundary")
VERIFIER = "tools/seallink_verifier.py"

PRELUDE = """
import json, sys
sys.path.insert(0, "tools")
import seallink_ref as sl, seallink_verifier as sv
pk = lambda label: sl.compressed_pubkey(sl.deterministic_privkey(label))
DER = "3006020101020101"  # minimal strict BIP-66 DER (r=1, s=1); append the sighash byte
"""

# (id, function, guard line that must directly precede `return False`, what the check enforces, witness expression)
MUTANTS = [
    (
        "M1-where-constraint",
        "_match_capability_where",
        "if not sl.match_predicate(pred, arguments[arg_k]):",
        "grant capability `where` predicate on invocation arguments (SPEC-06 constraint algebra)",
        'sv.Tier1Verifier._match_capability_where("mail/send", {"where": {"to": {"eq": "boss@example.com"}}}, {"to": "attacker@evil.example"})',
    ),
    (
        "M2-witness-w-sighash",
        "_tx_satisfies_witness_w",
        "if parsed[2] != 0x01:",
        "Witness Profile W: every DER signature must be SIGHASH_ALL (SPEC-02 seal attribution)",
        'sv.Tier1Verifier()._tx_satisfies_witness_w({"inputs": [{"script_sig_hex": "", "witness": [DER + "02", pk("w")]}]})  # SIGHASH_NONE',
    ),
    (
        "M3-owner-policy-equality",
        "_is_owner_authored_update",
        "if wit_spk != prev_spk:",
        "SL-LDGR-007: NAME_UPDATE must be authored by the PREVIOUS owner policy",
        'sv.Tier1Verifier()._is_owner_authored_update('
        '{"op": "NAME_UPDATE", "prev_input": {"txid": "aa" * 32, "vout": 0, "witness_policy": {"kind": "key", "pk": pk("attacker")}, "sighash_bytes": [1]}}, '
        '{"txid": "aa" * 32, "vout": 0, "owner_policy": {"kind": "key", "pk": pk("owner")}})',
    ),
    (
        "M4-guardian-csv-delay",
        "_is_0x0e_guardian_csv_branch",
        "if (seq & (1 << 31)) != 0 or (seq & (1 << 22)) != 0 or (seq & 0xFFFF) < delay_blocks:",
        "0x0e guardian activation: BIP-68 relative lock >= delay_blocks (guardian succession delay)",
        '(lambda pol: sv.Tier1Verifier._is_0x0e_guardian_csv_branch('
        '{"inputs": [{"prev_txid": "bb" * 32, "prev_vout": 2, "script_sig_hex": "", "sequence": 1, '
        '"witness": [DER + "01", "", "", sl.compile_script_policy(pol)[1].hex()]}]}, {"txid": "bb" * 32, "vout": 2}, pol, 128))('
        '{"delay_blocks": 128, "keys": {"challenger": pk("c"), "disposer": pk("d"), "guardian": pk("g")}, "kind": "branch", "template": "guardian_slot_pending"})'
        "  # nSequence=1 against a 128-block delay",
    ),
    (
        "M5-locator-userinfo",
        "_validate_locator_uri_step9b",
        'if not auth or any(ch in auth for ch in "@\\\\?#"):',
        "Step 9b LocatorUri: no userinfo/backslash/?/# in authority (SSRF / host-confusion rule)",
        'sv._validate_locator_uri_step9b("https://seallink.org@evil.example/x")',
    ),
]


def quantify() -> None:
    reg = {e["code"] for e in json.loads((ROOT / "registry/refusal-codes.json").read_text())["codes"]}
    for tk, rel in ma.TARGET_FILES.items():
        p = ROOT / rel
        tree = ast.parse(p.read_text(encoding="utf-8"))
        n = {m: len(ma.enumerate_sites(p, mode=m, target_key=tk)) for m in (*CI_MODES, "logic")}
        ci_lines: set[int] = set()
        for m in CI_MODES:
            ci_lines |= {s["line"] for s in ma.enumerate_sites(p, mode=m, target_key=tk)}
        rr_lines = {s["line"] for s in ma.enumerate_sites(p, mode="refusal-return", target_key=tk)}
        ops: dict[str, int] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Compare):
                for o in node.ops:
                    ops[type(o).__name__] = ops.get(type(o).__name__, 0) + 1
        ordered = sum(ops.get(k, 0) for k in ("Lt", "LtE", "Gt", "GtE"))
        rets = [x for x in ast.walk(tree) if isinstance(x, ast.Return)]
        ret_false = [x for x in rets if isinstance(x.value, ast.Constant) and x.value.value is False]
        fns = [x for x in ast.walk(tree) if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef))]
        zero = [f for f in fns if not any(ln in ci_lines for ln in range(f.lineno, (f.end_lineno or f.lineno) + 1))]
        print(f"[{rel}]")
        print(f"  audit population (the claimed denominator): refusal-return={n['refusal-return']} wrong-code={n['wrong-code']} boundary={n['boundary']}"
              f" -> {sum(n[m] for m in CI_MODES)}   | `logic` mode (implemented, never run in CI, not in the claim): {n['logic']} sites")
        print(f"  comparison operators in AST: {sum(ops.values())} {dict(sorted(ops.items()))}")
        print(f"    mutated by `boundary` (< <= > >=): {ordered}   never mutated (== != in not-in is is-not): {sum(ops.values()) - ordered}")
        print(f"  `return False` statements: {len(ret_false)}, of which in the population: {sum(1 for x in ret_false if x.lineno in rr_lines)}")
        print(f"  unary `not`: {sum(1 for x in ast.walk(tree) if isinstance(x, ast.UnaryOp) and isinstance(x.op, ast.Not))} (never mutated)")
        print(f"  functions: {len(fns)}, with ZERO mutation sites in all three CI modes: {len(zero)}")
        _ = reg


def locate(lines: list[str], func: str, guard: str) -> int:
    tree = ast.parse("\n".join(lines))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == func:
            for ln in range(node.lineno, (node.end_lineno or node.lineno)):
                if lines[ln - 1].strip() == guard and lines[ln].strip() == "return False":
                    return ln + 1  # 1-based line of the `return False`
    raise RuntimeError(f"anchor not found: {func} / {guard}")


def witness(repo: Path, expr: str) -> str:
    code = PRELUDE + f"print(json.dumps({expr.split('  #')[0]}))\n"
    r = subprocess.run([sys.executable, "-B", "-c", code], cwd=repo, env=ENV, capture_output=True, text=True)
    return r.stdout.strip().splitlines()[-1] if r.returncode == 0 and r.stdout.strip() else f"<error: {(r.stderr.strip().splitlines() or ['?'])[-1][:160]}>"


def run_mutant(spec: tuple[str, str, str, str, str]) -> dict:
    mid, func, guard, what, expr = spec
    orig_lines = (ROOT / VERIFIER).read_text(encoding="utf-8").splitlines()
    line = locate(orig_lines, func, guard)
    in_pop = {m: any(s["line"] == line for s in ma.enumerate_sites(ROOT / VERIFIER, mode=m, target_key="verifier")) for m in CI_MODES}
    tmp = Path(tempfile.mkdtemp(prefix=f"poc-ci-mut-{mid}-"))
    try:
        repo = tmp / "repo"
        shutil.copytree(ROOT, repo, ignore=shutil.ignore_patterns(".git", "site", "__pycache__", "*.pyc", "dist", ".temp", "audit-artifacts", ".claude"))
        mutated = ma._apply_mutation(orig_lines, {"op": "refusal-return", "line": line})  # the shipped operator
        (repo / VERIFIER).write_text(mutated, encoding="utf-8")
        w_orig = witness(ROOT, expr)
        w_mut = witness(repo, expr)
        r = subprocess.run([sys.executable, "-B", "tools/speclint.py", "--require-jsonschema"], cwd=repo, env=ENV, capture_output=True, text=True)
        out_lines = (r.stdout + r.stderr).strip().splitlines()
        return {
            "id": mid, "function": func, "line": line, "guard": guard, "what": what, "expr": expr, "in_population": in_pop,
            "witness_original": w_orig, "witness_mutant": w_mut, "speclint_exit": r.returncode,
            "speclint_summary": next((x for x in out_lines if x.startswith("SealLink speclint:")), "")[:230],
            "speclint_last": out_lines[-1] if out_lines else "",
            "mutated_line_now": mutated.splitlines()[line - 1].strip(),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    print("=== A. What the audit mutates vs. what exists (static, pristine tree) ===")
    quantify()

    print("\n=== B. Five deleted security checks in seallink_verifier.py ===")
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(MUTANTS)) as ex:
        results = list(ex.map(run_mutant, MUTANTS))
    confirmed = 0
    for r in results:
        outside = not any(r["in_population"].values())
        differs = r["witness_original"] == "false" and r["witness_mutant"] == "true"
        survives = r["speclint_exit"] == 0 and r["speclint_last"].startswith("PASS")
        good = outside and differs and survives
        confirmed += good
        print(f"\n[{r['id']}] {VERIFIER}:{r['line']}  in {r['function']}()")
        print(f"  check deleted      : {r['guard']}  ->  return False   (now: `{r['mutated_line_now']}`)")
        print(f"  enforces           : {r['what']}")
        print(f"  1. site in CI modes: {r['in_population']}  -> outside population: {outside}")
        print(f"  2. hostile input   : {r['expr'][:170]}")
        print(f"     original -> {r['witness_original']}   mutant -> {r['witness_mutant']}   (behavioural difference: {differs})")
        print(f"  3. full gate       : exit={r['speclint_exit']}  {r['speclint_last']}")
        print(f"     {r['speclint_summary']}")
        print(f"  => undetected security regression outside the '100%' denominator: {good}")
    print(f"\nmutants satisfying all three conditions: {confirmed}/{len(results)}")
    print("RESULT: CONFIRMED" if confirmed >= 1 else "RESULT: NOT REPRODUCED")
    return 0 if confirmed >= 1 else 1


if __name__ == "__main__":
    sys.exit(main())
