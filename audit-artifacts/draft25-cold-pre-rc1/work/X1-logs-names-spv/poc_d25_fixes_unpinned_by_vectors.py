#!/usr/bin/env python3
"""X1 PoC (c): draft.25 log/name/SPV fixes that the PORTABLE vectors do not pin.

For each mutant in x1mut.MUTANTS (one D25 fix neutralized in memory), recompute the vectors-only NDJSON rows of every
security-shard case in the affected domain (log: 629 log/TEA/handover/fraud/credential/notary/release/ticket cases;
name: 802 origin_status/name_resolve/tier2 cases) plus the 4 traces, and compare byte-for-byte with the unmutated
reference.  A mutant whose rows are byte-identical is a fix that a clean-room implementation may omit while still
attesting the canonical NDJSON.  (Rows for unaffected suites cannot change: the mutant only touches the patched code.)
Usage: python -P -s poc_d25_fixes_unpinned_by_vectors.py [checkout] [mutant,...]
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import x1mut  # noqa: E402

PY = sys.executable


def run_child(repo: str, mutant: str, cs: str) -> dict:
    p = subprocess.run([PY, "-P", "-s", os.path.join(HERE, "x1mut.py"), "child", repo, mutant, cs],
                       capture_output=True, text=True, timeout=3600)
    if p.returncode != 0:
        raise RuntimeError(f"child {mutant}/{cs} rc={p.returncode}: {p.stderr[-800:]}")
    return json.loads(p.stdout.strip().splitlines()[-1])


def main() -> int:
    repo = sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-x1"
    sel = sys.argv[2].split(",") if len(sys.argv) > 2 else list(x1mut.MUTANTS)
    base = {}
    for cs in ("log", "name"):
        base[cs] = run_child(repo, "baseline", cs)
        nok = sum(1 for r in base[cs]["rows"] if '"ok": false' in r)
        print(f"baseline {cs:4s}: {base[cs]['n']} rows sha256={base[cs]['sha256'][:16]} not-ok={nok}", flush=True)
    survivors = []
    for m in sel:
        spec = x1mut.MUTANTS[m]
        flips = []
        for cs in spec["sets"]:
            r = run_child(repo, m, cs)
            assert r["applied"] == len(spec["patches"]), f"{m}: patch not applied"
            for a, b in zip(base[cs]["rows"], r["rows"]):
                if a != b:
                    flips.append((json.loads(a), json.loads(b)))
        tag = "SURVIVES (no row changes)" if not flips else f"killed by {len(flips)} row(s)"
        print(f"[{m}] {spec['fix']}\n    sets={spec['sets']} -> {tag}", flush=True)
        for a, b in flips[:4]:
            print(f"      {a['suite'][21:23]} {a['id']}: {a['verdict']}/{a['refusal_code'] or '-'} -> {b['verdict']}/{b['refusal_code'] or '-'}")
        if not flips:
            survivors.append(m)
    print(f"survivors: {len(survivors)}/{len(sel)}: {survivors}")
    if survivors:
        print(f"RESULT: CONFIRMED {len(survivors)}/{len(sel)} neutralized draft.25 fixes leave every affected vectors-only row byte-identical: {', '.join(survivors)}")
        return 0
    print("RESULT: NOT-CONFIRMED every neutralized fix changes at least one portable row")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
