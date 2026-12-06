#!/usr/bin/env python3
"""Merge the per-group result files of rc1_gate_dryrun.py (latest run per group) into rc1_gate_dryrun_results.json and
print the scenario table (expected PASS / expected FAIL-closed / observations / UNEXPECTED) with final finding IDs.

Harness label -> report ID: R-split -> R-01, R-04 (normalization) -> R-02, R-alias -> R-03, R-sums -> R-04,
R-rcsel -> R-05, R-tools -> R-06.
Documented correction: G1 `W1-release.yml:gate(LIVE)` exited 0 but was labelled UNEXPECTED only because the first run's
`why` regex expected stderr ("Good "git" signature") before stdout ("OK: ..."); the step log
(h/wf/w1-final/logs/w1-gate.log, lines 14-16) contains both, so it is re-labelled PASS-as-expected (regex fixed in the
harness since).
"""
from __future__ import annotations

import json
import sys
from collections import Counter, OrderedDict
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCES = OrderedDict([
    ("G0", "rc1_gate_dryrun_results_G0.json"),
    ("G1", "rc1_gate_dryrun_results_G1.json"),
    ("G2", "rc1_gate_dryrun_results_G2.json"),
    ("G3", "rc1_gate_dryrun_results_G3_G5_G7.json"),
    ("G4", "rc1_gate_dryrun_results_G3_G4_G5_G6_G7.json"),
    ("G5", "rc1_gate_dryrun_results_G5.json"),
    ("G6", "rc1_gate_dryrun_results_G3_G4_G5_G6_G7.json"),
    ("G7", "rc1_gate_dryrun_results_G3_G5_G7.json"),
])
IDMAP = {"R-split": "R-01", "R-04": "R-02", "R-alias": "R-03", "R-sums": "R-04", "R-rcsel": "R-05", "R-tools": "R-06"}


def main() -> int:
    rows, meta = [], {}
    for g, fn in SOURCES.items():
        d = json.loads((HERE / fn).read_text())
        meta[g] = {"file": fn, "seconds": d.get("seconds"), "live": d.get("live")}
        for r in d["scenarios"]:
            if r["group"] != g:
                continue
            r = dict(r)
            if g == "G1" and r["id"].startswith("W1-release.yml:gate") and r["rc"] == 0 and r["label"] == "UNEXPECTED":
                r["label"], r["finding"] = "PASS-as-expected", None
                r["note"] = "re-labelled: stdout/stderr order artifact of the first-run regex; step log shows OK + RC tag signature + worktree"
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
    (HERE / "rc1_gate_dryrun_results.json").write_text(json.dumps(out, indent=2, default=str) + "\n")
    print(f"{'group':6s} {'total':>6s} {'PASS-exp':>9s} {'FAIL-exp':>9s} {'obs':>5s} {'UNEXP':>6s}")
    for g, v in table.items():
        print(f"{g:6s} {v['total']:6d} {v['PASS-as-expected']:9d} {v['FAIL-as-expected']:9d} {v['observations']:5d} {v['UNEXPECTED']:6d}")
    print(f"{'all':6s} {tot['total']:6d} {tot['PASS-as-expected']:9d} {tot['FAIL-as-expected']:9d} {tot['observations']:5d} {tot['UNEXPECTED']:6d}")
    print("UNEXPECTED by finding:", json.dumps(dict(sorted(by_f.items()))))
    for r in unexpected:
        print(f"  {r['finding'] or 'harness':8s} [{r['group']}] {r['id']:52s} {r['tag']:16s} {r['message'][:110]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
