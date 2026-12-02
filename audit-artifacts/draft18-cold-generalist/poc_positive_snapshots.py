#!/usr/bin/env python3
"""Check internal ledger facts in unchanged, expected-ADMIT fixtures. No verifier or node required."""

from collections import defaultdict
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def inspect(snapshot):
    transactions = snapshot["txs"]
    heights = snapshot["blocks"]
    spenders = defaultdict(set)
    times = defaultdict(set)
    problems = {}

    def active_height(tx):
        height = tx.get("confirmed_height")
        if height is not None and heights.get(tx.get("block_hash")) == height:
            if 0 <= height <= snapshot["tip_height"]:
                return height
        return None

    for txid, tx in transactions.items():
        child_height = active_height(tx)
        if child_height is None:
            continue
        if "block_time" in tx:
            times[child_height].add(tx["block_time"])
        for txin in tx.get("inputs", []):
            parent_id = txin.get("prev_txid")
            parent = transactions.get(parent_id, {})
            parent_height = active_height(parent)
            output = str(txin.get("prev_vout"))
            if parent_height is None or output not in parent.get("outputs", {}):
                continue
            outpoint = (parent_id, int(output))
            spenders[outpoint].add((txid, child_height))
            if parent_height > child_height:
                problems.setdefault("child before funding", (outpoint, parent_height, txid, child_height))
    for outpoint, children in spenders.items():
        if len(children) > 1:
            problems.setdefault("multiple confirmed spenders", (outpoint, sorted(children)))
    for height, mtp in snapshot.get("block_times", {}).items():
        times[int(height)].add(mtp)
    items = sorted(times.items())
    for (height, stamps), (next_height, next_stamps) in zip(items, items[1:]):
        if min(stamps) > max(next_stamps):
            problems.setdefault("decreasing MTP", (height, min(stamps), next_height, max(next_stamps)))
    return problems


def main():
    cases = json.loads((ROOT / "vectors/security-conformance.json").read_text())["cases"]
    accepted = [case for case in cases if case["expected_verdict"] == "ADMIT"]
    examples = defaultdict(list)
    scanned = affected = 0
    for case in accepted:
        chain = case["inputs"].get("chain")
        if not isinstance(chain, dict) or not {"blocks", "txs"} <= chain.keys():
            continue
        scanned += 1
        problems = inspect(chain)
        affected += bool(problems)
        for label, detail in problems.items():
            examples[label].append((case["id"], detail))
    print(f"{len(accepted)} expected-ADMIT cases; {scanned} with a direct chain including blocks and txs.")
    print(f"{affected} distinct cases show at least one inconsistency; categories overlap.")
    for label, findings in sorted(examples.items()):
        print(f"{label}: {len(findings)}. First example: {findings[0]}")
    assert examples["multiple confirmed spenders"]
    assert examples["child before funding"]
    assert examples["decreasing MTP"]


if __name__ == "__main__":
    main()
