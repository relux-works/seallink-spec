#!/usr/bin/env python3
"""Check positive, published snapshots. Count only spent pointers whose target transaction supplies inputs."""
from pathlib import Path
import json

root = Path(__file__).resolve().parents[2]
cases = json.loads((root / "vectors/security-conformance.json").read_bytes())["cases"]
good = 0
bad = []
for case in cases:
    if not case["expected_verdict"].startswith("ADMIT"):
        continue
    txs = case["inputs"].get("chain", {}).get("txs", {})
    for prev, tx in txs.items():
        for vout, output in tx.get("outputs", {}).items():
            spend = output.get("spent_by_txid")
            inputs = txs.get(spend, {}).get("inputs", [])
            if not inputs:
                continue
            if any(x.get("prev_txid") == prev and str(x.get("prev_vout")) == vout for x in inputs):
                good += 1
            else:
                bad.append((case["id"], prev, vout, spend, len(inputs)))
assert good and bad
for case, prev, vout, spend, n in bad:
    print(f"{case}: {prev}:{vout} names {spend} as spender; none of {n} listed input(s) spends it")
print(f"matching back-references={good}; conflicting={len(bad)} in {len(set(b[0] for b in bad))} cases")
