"""Render results/sweep_results.json as a Markdown scenario table on stdout (not persisted; the TSV in results/ is the stored form).

Usage: python -I summarize.py results/sweep_results.json
"""
from __future__ import annotations

import json
import sys
from collections import Counter


def esc(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def main() -> int:
    d = json.load(open(sys.argv[1]))
    sc = d["scenarios"]
    tot = Counter(r["verdict"] for r in sc)
    by_group = Counter(r["group"] for r in sc)
    print(f"Scenarios: {len(sc)} | verdicts: " + ", ".join(f"{k}={v}" for k, v in sorted(tot.items())))
    print()
    print("Groups: " + ", ".join(f"{k}={v}" for k, v in sorted(by_group.items())))
    print()
    print("| # | Scenario | Group | Expected (contract) | Actual (gate/workflow) | Verdict | Gate / workflow message (truncated) |")
    print("|---|---|---|---|---|---|---|")
    for i, r in enumerate(sc, 1):
        msg = esc(r.get("gate_message", ""))[:170]
        print(f"| {i} | `{r['name']}` | {r['group']} | {r['expect']} | {r['actual']} | {r['verdict']} | {msg} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
