#!/usr/bin/env python3
"""Merge the per-group result files of rc1_gate_dryrun25.py (the final run of each group) into
rc1_gate_dryrun25_results.json and print the scenario table (expected PASS / expected FAIL-closed / observations /
UNEXPECTED) with the report finding IDs.

Harness label -> report ID: R-shadow -> R-01, R-alias24 -> R-02, R-p2a / R-rtr / R-p2a/R-rtr -> R-04.
Regression labels (H-1-regression, BLK-4-regression, M-25/M-26/M-27-regression, M-1-regression) only appear on a
scenario if it was UNEXPECTED (i.e. the draft.23 issue re-opened); none did in the final runs.
"""
from __future__ import annotations

import json
import sys
from collections import Counter, OrderedDict
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCES = OrderedDict([(g, f"rc1_gate_dryrun25_results_{g}.json") for g in
                       ("G0", "G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8", "G9", "G10", "G11")])
IDMAP = {"R25-old-workflows": "R25-01", "R25-gitlink": "R25-02"}


def main() -> int:
    rows, meta = [], {}
    for g, fn in SOURCES.items():
        p = HERE / fn
        if not p.exists():
            print(f"# missing {fn} for {g}")
            continue
        d = json.loads(p.read_text())
        meta[g] = {"file": fn, "seconds": d.get("seconds"), "live": d.get("live")}
        for r in d["scenarios"]:
            if r["group"] != g:
                continue
            r = dict(r)
            if r.get("finding"):
                r["finding"] = IDMAP.get(r["finding"], r["finding"])
            rows.append(r)
    table = OrderedDict()
    for g in SOURCES:
        c = Counter(r["label"] for r in rows if r["group"] == g)
        table[g] = {"total": sum(c.values()), "PASS-as-expected": c["PASS-as-expected"], "FAIL-as-expected": c["FAIL-as-expected"],
                    "observations": c["PASS-observation"] + c["FAIL-observation"], "UNEXPECTED": c["UNEXPECTED"]}
    tot = {k: sum(v[k] for v in table.values()) for k in ("total", "PASS-as-expected", "FAIL-as-expected", "observations", "UNEXPECTED")}
    unexpected = [r for r in rows if r["label"] == "UNEXPECTED"]
    by_f = Counter(r["finding"] or "harness" for r in unexpected)
    out = {"groups": table, "total": tot, "unexpected_by_finding": dict(sorted(by_f.items())), "sources": meta,
           "unexpected": [{k: r[k] for k in ("group", "id", "tag", "finding", "description", "message")} for r in unexpected],
           "scenarios": rows}
    (HERE / "rc1_gate_dryrun25_results.json").write_text(json.dumps(out, indent=2, default=str) + "\n")
    print(f"{'group':6s} {'total':>6s} {'PASS-exp':>9s} {'FAIL-exp':>9s} {'obs':>5s} {'UNEXP':>6s}")
    for g, v in table.items():
        print(f"{g:6s} {v['total']:6d} {v['PASS-as-expected']:9d} {v['FAIL-as-expected']:9d} {v['observations']:5d} {v['UNEXPECTED']:6d}")
    print(f"{'all':6s} {tot['total']:6d} {tot['PASS-as-expected']:9d} {tot['FAIL-as-expected']:9d} {tot['observations']:5d} {tot['UNEXPECTED']:6d}")
    print("UNEXPECTED by finding:", json.dumps(dict(sorted(by_f.items()))))
    for r in unexpected:
        print(f"  {r['finding'] or 'harness':8s} [{r['group']}] {r['id']:58s} {r['tag']:16s} {r['message'][:110]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
