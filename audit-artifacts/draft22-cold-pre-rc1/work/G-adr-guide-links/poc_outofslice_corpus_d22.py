#!/usr/bin/env python3
"""Slice G: re-check on draft.22 of the three draft.21 out-of-slice items X-01..X-03 (draft.21 REPORT L-7), replacing the
draft.21 slice-C poc_outofslice_corpus.py, which hard-codes draft.21 line numbers / schema shapes and errors on the new tree.

  X-01  SPEC-06 cites `schemas/invocation.schema.json#/$defs/ClosureCause` -> does the $def exist now (D22-FIX-11)?
  X-02  SPEC-00 summarised the 0x14 catch-up as "4-site" while SPEC-05 / PROFILE-artifact say 5 -> still?
  X-03  conformance/traces-regtest/README.md:3 described an older run -> does it now match observed-traces.json?
Line numbers are located dynamically. Run from repo root with the venv python.
Ends with one RESULT line: CONFIRMED (exit 0) if any of the three still holds, NOT-CONFIRMED (exit 1) if all are fixed, 2 on error.
"""
import json
import re
import sys


def rd(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def where(p, needle):
    return [i for i, l in enumerate(rd(p).split("\n"), 1) if needle in l]


def main():
    still = {}
    inv = json.loads(rd("schemas/invocation.schema.json"))
    cites = where("spec/SPEC-06-grants-and-delegation.md", "schemas/invocation.schema.json#/$defs/ClosureCause")
    has = "ClosureCause" in inv["$defs"]
    still["X-01"] = bool(cites) and not has
    print(f"[X-01] SPEC-06 cites $defs/ClosureCause at lines {cites}; $defs/ClosureCause exists: {has} "
          f"(enum {inv['$defs'].get('ClosureCause', {}).get('enum')})")
    four = where("spec/SPEC-00-architecture.md", "4-site")
    five = where("spec/SPEC-00-architecture.md", "5-site stateful catch-up")
    still["X-02"] = bool(four)
    print(f"[X-02] SPEC-00 '4-site' lines: {four}; '5-site stateful catch-up' lines: {five}")
    r = rd("conformance/traces-regtest/README.md").split("\n")[2]
    d = json.loads(rd("conformance/traces-regtest/observed-traces.json"))
    verdicts = sum(len(v["verdicts"]) for k, v in d.items() if k.startswith("trace_") and isinstance(v.get("verdicts"), dict))
    txs = sum(d["live_opreturn_action_counts"].values())
    ev = {"spec_version": d["spec_version"], "verdicts": verdicts, "txs": txs, "tip": d["final_tip_height"], "elapsed": d["elapsed_seconds"]}
    readme = {"spec_version": (re.search(r"`v(1\.0\.0-draft\.\d+)`", r) or [None, None])[1],
              "verdicts": int(re.search(r"\*\*(\d+) live cold-observed", r).group(1)),
              "txs": int(re.search(r"`(\d+)` transactions dynamically decoded", r).group(1)),
              "tip": int(re.search(r"`final_tip_height: (\d+)`", r).group(1)),
              "elapsed": float(re.search(r"`elapsed_seconds: ([0-9.]+)`", r).group(1))}
    still["X-03"] = readme != ev
    print(f"[X-03] traces README:3 {readme}; observed-traces.json {ev}")
    for k, v in sorted(still.items()):
        print(f"   {k}: {'STILL PRESENT' if v else 'fixed'}")
    bad = sorted(k for k, v in still.items() if v)
    if bad:
        print(f"RESULT: CONFIRMED still present on draft.22: {bad}")
        return 0
    print("RESULT: NOT-CONFIRMED X-01, X-02, X-03 are all fixed on draft.22")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
