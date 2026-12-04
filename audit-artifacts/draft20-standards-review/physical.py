"""Count independently checkable MTP and outpoint relationships in the positive fixtures."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "vectors"


def patch(base, change):
    if not isinstance(change, dict):
        return deepcopy(change)
    result = deepcopy(base) if isinstance(base, dict) else {}
    for key, value in change.items():
        if value is None:
            result.pop(key, None)
        else:
            result[key] = patch(result.get(key), value)
    return result


def fixtures():
    for src in sorted(ROOT.glob("trace-*.json")):
        d = json.loads(src.read_bytes())
        chain = d.get("initial_chain_state") or d["chain_state"]
        yield src.name, chain
        for i, step in enumerate(d.get("steps", []), 1):
            if "chain_patch" in step:
                chain = patch(chain, step["chain_patch"])
                yield (src.name, i), chain
        for key, branch in d.get("name_recovery_positive_traces", {}).items():
            if isinstance(branch, dict) and "chain_state" in branch:
                yield (src.name, key), branch["chain_state"]
        if "confirm_use_tx_patch" in d:
            chain = patch(chain, d["confirm_use_tx_patch"])
            yield (src.name, "confirm"), chain
            chain = patch(chain, d["child_1_trace"]["step_f_new_nonce_replay"]["chain_patch"])
            yield (src.name, "new nonce"), chain
    for case in json.loads((ROOT / "security-conformance.json").read_bytes())["cases"]:
        if not case["expected_verdict"].startswith("ADMIT"):
            continue
        inputs = case["inputs"]
        if "chain" in inputs:
            yield case["id"], inputs["chain"]
        for key in ("steps", "pre_restart_steps", "post_restart_steps"):
            for i, step in enumerate(inputs.get(key, [])):
                if "chain" in step and step.get("want_verdict", "ADMIT").startswith("ADMIT"):
                    yield (case["id"], key, i), step["chain"]


def count(chain, counts):
    counts["snapshots"] += 1
    mtps = {}
    def record(h, t):
        if type(h) is int and type(t) is int:
            if h in mtps and mtps[h] != t:
                counts["mtp_conflict"] += 1
            mtps[h] = t
    for k, v in chain.get("block_times", {}).items():
        record(int(k), v)
    record(chain.get("tip_height"), chain.get("tip_median_time_past"))
    records = list(chain.get("names", {}).values())
    for registrations in chain.get("name_registrations", {}).values():
        records.extend(registrations)
    for rec in records:
        for upd in rec.get("updates", []):
            record(upd.get("confirmed_height"), upd.get("block_time"))
    txs = chain.get("txs", {})
    for txid, tx in txs.items():
        height = tx.get("confirmed_height")
        record(height, tx.get("block_time"))
        for n, out in tx.get("outputs", {}).items():
            spender = out.get("spent_by_txid")
            if not spender:
                continue
            if spender not in txs:
                counts["spender_tx_unmaterialized"] += 1
                continue
            stx = txs[spender]
            sh = stx.get("confirmed_height")
            if type(height) is int and type(sh) is int:
                counts["heights_compared"] += 1
                counts["spender_before_output"] += sh < height
            if not stx.get("inputs"):
                counts["spender_inputs_unmaterialized_or_empty"] += 1
                continue
            counts["forward_edges_compared"] += 1
            counts["forward_disagreement"] += not any(i.get("prev_txid") == txid and i.get("prev_vout") == int(n) for i in stx["inputs"])
        if type(height) is int:
            for inp in tx.get("inputs", []):
                ptx = txs.get(inp.get("prev_txid"), {})
                out = ptx.get("outputs", {}).get(str(inp.get("prev_vout")))
                if out is None:
                    counts["prevout_unmaterialized"] += 1
                    continue
                counts["reverse_edges_compared"] += 1
                counts["reverse_disagreement"] += out.get("spent_by_txid") != txid
    times = [v for _, v in sorted(mtps.items())]
    counts["mtp_adjacent_pairs"] += max(0, len(times) - 1)
    counts["mtp_decrease"] += sum(a > b for a, b in zip(times, times[1:]))


if __name__ == "__main__":
    totals = Counter()
    for label, snapshot in fixtures():
        count(snapshot, totals)
    print(json.dumps(totals, indent=2, sort_keys=True))
