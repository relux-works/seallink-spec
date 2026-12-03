#!/usr/bin/env python3
"""Cross-check only facts already present in positive, published observation snapshots."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    rows = json.loads((ROOT / "vectors/security-conformance.json").read_bytes())["cases"]
    bad_rows = set()
    edges = positive = 0
    for row in rows:
        chain = row.get("inputs", {}).get("chain")
        if not row["expected_verdict"].startswith("ADMIT") or not isinstance(chain, dict):
            continue
        positive += 1
        txs = chain.get("txs", {})
        for parent_id, parent in txs.items():
            for index, output in parent.get("outputs", {}).items():
                child_id = output.get("spent_by_txid")
                child = txs.get(child_id, {})
                if any(t.get("confirmed_height") is None for t in (parent, child)) or not child.get("inputs"):
                    continue
                actual = {(vin.get("prev_txid"), vin.get("prev_vout")) for vin in child["inputs"]}
                if (parent_id, int(index)) in actual:
                    continue
                bad_rows.add(row["id"])
                edges += 1
                print(f"{row['id']}  {row['expected_verdict']}")
                print(f"  {parent_id}:{index} at {parent['confirmed_height']} -> "
                      f"{child_id} at {child['confirmed_height']}; no matching vin among {len(actual)}.")
    print(f"{positive} positive top-level security snapshots checked; {len(bad_rows)} cases, {edges} conflicting edges.")
    assert (len(bad_rows), edges) == (5, 6)
    case = next(r for r in rows if r["id"] == "d17-mut-confirmed-height-zero-admit")
    ch = case["inputs"]["chain"]
    funding_id, funding = next((tid, tx) for tid, tx in ch["txs"].items()
                               if tx.get("confirmed_height") == 0)
    spender_id = funding["outputs"]["0"]["spent_by_txid"]
    spender = ch["txs"][spender_id]
    assert funding["block_hash"] == ch["genesis"] and ch["network"] == "main"
    assert spender["confirmed_height"] == 1
    assert (funding_id, 0) in {(i["prev_txid"], i["prev_vout"]) for i in spender["inputs"]}
    print("Additional forward edge in the height-zero case: a genesis output is spent at height 1.")
    print("nc28.0 skips genesis transaction connection (validation.cpp:2562).")


if __name__ == "__main__":
    main()
