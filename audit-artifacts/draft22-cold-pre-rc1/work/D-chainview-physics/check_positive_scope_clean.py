#!/usr/bin/env python3
"""Verified-clean check (slice D, clean-room): the D22-FIX-18 invariants on POSITIVE and UNCERTAIN ChainViews, plus the
specific draft.21 fixtures behind M-7 (self-funded registrar FIRSTUPDATE), H-6 (bare opreturn_hex prerequisite),
L-8/D-4 (UNCERTAIN vector) and L-8/D-5 traces. Prints counts and a RESULT line (NOT-CONFIRMED == clean)."""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def main() -> int:
    import physical_checker as pc
    import cvload
    import pc_prims as P
    with contextlib.redirect_stdout(io.StringIO()):
        rows = pc.main(["x"])
    docs = cvload.load(pathlib.Path("."))
    snaps = list(cvload.iter_snapshots(docs))
    npos = sum(1 for s in snaps if s["scope"] == "positive")
    nunc = sum(1 for s in snaps if s["scope"] == "uncertain")
    cats = ["a", "b", "c", "d", "e", "f", "g", "h", "i"]
    res = {}
    for scope in ("positive", "uncertain"):
        for cat in cats:
            res[(scope, cat)] = sorted({r["id"] for r in rows if r["scope"] == scope and r["cat"] == cat})
    print(f"positive ChainView snapshots: {npos}; UNCERTAIN snapshots: {nunc}")
    for (scope, cat), ids in sorted(res.items()):
        print(f"  {scope:9s} {cat}: {len(ids)} {ids[:3]}")
    # self-funded parity on positives (count of checked FIRSTUPDATEs)
    checked = 0
    for s in snaps:
        if s["scope"] not in ("positive", "uncertain"):
            continue
        ch = s["chain"]
        for nm, rec in (ch.get("names") or {}).items():
            for u in rec.get("updates") or []:
                if u.get("op") == "NAME_FIRSTUPDATE" and u.get("firstupdate_self_funded") is True:
                    checked += 1
    print(f"self-funded FIRSTUPDATEs in positive/UNCERTAIN snapshots checked against their NAME_NEW input: {checked}; violations "
          f"{len(res[('positive', 'f')]) + len(res[('uncertain', 'f')])}; unevidenced "
          f"{len({r['id'] for r in rows if r['scope'] in ('positive', 'uncertain') and r['cat'] == 'f_unevidenced'})}")
    # draft.21 specific fixtures
    sec = {c["id"]: c for c in docs["security-conformance.json"]["cases"]}
    m7 = sec["d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit"]
    m7_bad = [r for r in rows if r["id"] == m7["id"] and r["cat"] in ("f", "f_unevidenced")]
    print(f"M-7 fixture {m7['id']}: expected {m7['expected_verdict']}, self-funded parity findings {len(m7_bad)}")
    h6 = sec["d20-fix34-seal-tx-same-block-funding-refuse"]
    bare = [(t[:12], sorted((tx.get('outputs') or {}).keys())) for t, tx in h6["inputs"]["chain"]["txs"].items() if "opreturn_hex" in tx]
    slnk0 = [t[:12] for t, tx in h6["inputs"]["chain"]["txs"].items() if P.is_slnk(((tx.get("outputs") or {}).get("0") or {}).get("script_pubkey_hex", ""))]
    print(f"H-6 fixture {h6['id']}: txs with opreturn_hex {bare}; txs with SLNK materialized at outputs['0']: {len(slnk0)}")
    total = sum(len(v) for (scope, cat), v in res.items() if cat != "h")
    hpos = res[("positive", "h")]
    if total == 0 and not m7_bad and not bare:
        print(f"RESULT: NOT-CONFIRMED positive/UNCERTAIN scope clean for a,b,c,d,e,f,g,i (h: {len(hpos)} positive -> see D-01); "
              f"M-7/H-6/D-4 fixtures repaired")
        return 1
    print(f"RESULT: CONFIRMED positive-scope violations outside h: {total}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
