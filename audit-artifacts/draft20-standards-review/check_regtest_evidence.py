"""Summarize a completed draft.20 trace run and check its preserved transaction bytes."""

import argparse
import hashlib
import io
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def read_outputs(raw_hex):
    """Return non-witness txid and outputs, skipping SegWit stacks."""
    data = bytes.fromhex(raw_hex)
    stream = io.BytesIO(data)

    def take(size):
        out = stream.read(size)
        if len(out) != size:
            raise ValueError("short transaction")
        return out

    def compact_size():
        tag = take(1)[0]
        if tag < 253:
            return tag
        return int.from_bytes(take({253: 2, 254: 4, 255: 8}[tag]), "little")

    version = take(4)
    witness = data[4:6] == b"\x00\x01"
    if witness:
        take(2)
    base_start = stream.tell()
    inputs = compact_size()
    for _ in range(inputs):
        take(36)
        take(compact_size())
        take(4)
    outputs = []
    for _ in range(compact_size()):
        sat = int.from_bytes(take(8), "little")
        outputs.append((sat, take(compact_size())))
    base_end = stream.tell()
    if witness:
        for _ in range(inputs):
            for _ in range(compact_size()):
                take(compact_size())
    base_tx = version + data[base_start:base_end] + take(4)
    assert stream.tell() == len(data)
    txid = hashlib.sha256(hashlib.sha256(base_tx).digest()).digest()[::-1].hex()
    return txid, outputs


def check(report):
    doc = json.loads(report.read_bytes())
    assert doc["spec_version"] == "1.0.0-draft.20"
    assert doc["chain"] == "regtest" and doc["node_meta"]["version"] == 280000
    assert doc["stopped_all_owned_processes"] and doc["node_b_rpcwhitelist_enforced"]
    hashes = doc["artifact_sha256"]
    assert len(hashes) == 21
    for name, expected in sorted(hashes.items()):
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == expected, name

    registry = json.loads((ROOT / "registry/opreturn-actions.json").read_bytes())
    codes = {record["code"] for record in registry["actions"] if record["status"] != "reserved"}
    provenance = doc["live_opreturn_provenance"]
    assert len(codes) == 19 and set(provenance) == codes
    assert set(doc["live_opreturn_action_counts"]) == set(doc["live_opreturn_actions_covered"]) == codes
    frame_sizes = {}
    for code, record in sorted(provenance.items()):
        txid, outputs = read_outputs(record["raw_tx_hex"])
        assert txid == record["txid"]
        script = outputs[record["vout"]][1]
        assert script[:7] == b"\x6a\x05SLNK" + bytes.fromhex(code[2:])
        assert record["observation"] in {"confirmed", "mempool"}
        frame_sizes[code] = len(script)
    assert frame_sizes["0x0c"] == 78 and frame_sizes["0x13"] == 82
    traces = [doc[key] for key in sorted(doc) if key.startswith("trace_")]
    counts = [len(trace["verdicts"]) for trace in traces]
    assert counts == [5, 10, 13, 3, 10, 9, 15, 21, 22]
    assert len(traces[7]["offline_supplementary_checks"]) == 4
    verdict_items = [v for trace in traces for v in trace["verdicts"].values()]
    direct = sum(isinstance(v, dict) and "verdict" in v for v in verdict_items)
    booleans = sum(isinstance(v, bool) for v in verdict_items)
    t3 = traces[2]
    parent_txid, parent_vout = read_outputs(t3["truc_v3_p2a_parent_raw_hex"])
    assert parent_txid == t3["truc_v3_p2a_parent_txid"]
    assert (240, bytes.fromhex("51024e73")) in parent_vout
    assert t3["truc_v3_p2a_239_sat_reject_reason"] == "dust"
    assert t3["truc_v3_p2a_peer_b_mempool_before_mining"] and t3["truc_v3_p2a_both_confirmed_on_peer_b"]
    print(f"{report.name} sha256={hashlib.sha256(report.read_bytes()).hexdigest()}")
    print(f"Node B height {doc['final_tip_height']}, elapsed {doc['elapsed_seconds']} s, 21/21 source hashes, 19/19 raw transaction txids, vouts and action bytes")
    print(f"Decoded sample sizes: 0x0c = {frame_sizes['0x0c']} B, 0x13 = {frame_sizes['0x13']} B. P2A = 240 sat; 239 sat = dust")
    print(f"Reported action occurrences = {sum(doc['live_opreturn_action_counts'].values())}; one raw sample retained per code")
    print(f"Traces 01..09 = {counts}, total={sum(counts)}, direct verdict field={direct}, booleans={booleans}, other composite entries={sum(counts)-direct-booleans}, separate offline checks=4")
    return doc


def compare_results(fresh, archived):
    fields = ("verdicts", "offline_supplementary_checks")
    for name in sorted(key for key in archived if key.startswith("trace_")):
        for field in fields:
            assert fresh[name].get(field) == archived[name].get(field), (name, field)
    assert fresh["live_opreturn_action_counts"] == archived["live_opreturn_action_counts"]
    print("108/108 named results, 4/4 offline results and all occurrence counts agree with comparison file")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--compare", type=Path, help="compare named outcomes to a prior trace report")
    args = parser.parse_args()
    result = check(args.report)
    if args.compare:
        compare_results(result, json.loads(args.compare.read_bytes()))
