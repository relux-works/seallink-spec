"""Summarize mutation_audit.py --json-out and independently check the tagged floors."""
import argparse
from collections import Counter
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODES = ("refusal-return", "wrong-code", "boundary", "logic")
OUTCOMES = ("semantic_fail", "exception", "timeout", "survived")


def checked(rows, minimum):
    counts = Counter(row["outcome"] for row in rows)
    total = len(rows)
    assert total and not counts["timeout"]
    assert set(counts).issubset(OUTCOMES)
    assert counts["semantic_fail"] * 100 >= minimum * total
    return {"total": total, **{k: counts[k] for k in OUTCOMES}, "minimum_pct": minimum}


def summarize(report, floors):
    channel = "vectors_only" if report["vectors_only"] else "full"
    targets = ("ref", "verifier") if report["vectors_only"] else ("adapter", "ref", "verifier")
    assert report["target"] == "all" and report["mode"] == "all" and report["strict_semantic"]
    rows = report["results"]
    assert len(rows) == report["total"]
    assert all(r["killed"] == (r["outcome"] == "semantic_fail") for r in rows)
    assert sum(r["killed"] for r in rows) == report["killed"]
    assert all(r["target"] in targets and r["op"] in MODES for r in rows)
    digest = {}
    for target in targets:
        target_rows = [r for r in rows if r["target"] == target]
        thresholds = floors["mutation_min_kill_pct"][channel][target]
        table = {}
        for op in MODES:
            group = [r for r in target_rows if r["op"] == op]
            assert len(group) >= floors["mutation_min_sites"][target].get(op, 0)
            if group:
                table[op] = checked(group, thresholds[op] if isinstance(thresholds, dict) else thresholds)
        table["all"] = checked(target_rows, thresholds["all"] if isinstance(thresholds, dict) else thresholds)
        digest[target] = table
    return channel, digest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", type=Path)
    args = parser.parse_args()
    floors = json.loads((ROOT / "conformance/floor.json").read_bytes())
    summary = dict(summarize(json.loads(path.read_bytes()), floors) for path in args.reports)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
