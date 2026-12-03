#!/usr/bin/env python3
"""Independently read transaction boundaries, txids and SLNK action bytes in both raw reports."""
from collections import Counter
import hashlib
from io import BytesIO
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def take(stream, n):
    part = stream.read(n)
    if len(part) != n:
        raise ValueError("truncated transaction")
    return part


def compact(stream):
    first = take(stream, 1)[0]
    if first < 253:
        return first
    return int.from_bytes(take(stream, {253: 2, 254: 4, 255: 8}[first]), "little")


def txid_and_scripts(raw):
    stream = BytesIO(raw)
    version = take(stream, 4)
    witness = raw[4:6] == bytes((0, 1))
    if witness:
        take(stream, 2)
    start = stream.tell()
    n_inputs = compact(stream)
    for _ in range(n_inputs):
        take(stream, 36)
        take(stream, compact(stream))
        take(stream, 4)
    scripts = []
    for _ in range(compact(stream)):
        take(stream, 8)
        scripts.append(take(stream, compact(stream)))
    end = stream.tell()
    if witness:
        for _ in range(n_inputs):
            for _ in range(compact(stream)):
                take(stream, compact(stream))
    stripped = version + raw[start:end] + take(stream, 4)
    assert not stream.read(1)
    txid = hashlib.sha256(hashlib.sha256(stripped).digest()).digest()[::-1].hex()
    return txid, scripts


def main():
    actions = json.loads((ROOT / "registry/opreturn-actions.json").read_bytes())["actions"]
    expected = {int(action["code"], 16) for action in actions if action["status"] != "reserved"}
    paths = (ROOT / "conformance/traces-regtest/observed-traces.json", HERE / "logs/live-traces.json")
    examples = []
    for path in paths:
        report = json.loads(path.read_bytes())
        observations = Counter()
        decoded = set()
        for code, record in report["live_opreturn_provenance"].items():
            txid, outputs = txid_and_scripts(bytes.fromhex(record["raw_tx_hex"]))
            script = outputs[record["vout"]]
            assert txid == record["txid"] and script.startswith(bytes.fromhex("6a05") + b"SLNK")
            assert script[6] == int(code, 16) and script[7] == len(script) - 8 and script[8] == 1
            decoded.add(script[6])
            observations[record["observation"]] += 1
        examples.append({key: item["txid"] for key, item in report["live_opreturn_provenance"].items()})
        assert decoded == expected and len(decoded) == 19
        assert report["node_b_rpcwhitelist_enforced"] and report["stopped_all_owned_processes"]
        traces = [k for k in report if k.startswith("trace_")]
        assert len(traces) == 9
        for filename, digest in report["artifact_sha256"].items():
            assert hashlib.sha256((ROOT / filename).read_bytes()).hexdigest() == digest
        print(f"{path.name}: {len(traces)} traces, height {report['final_tip_height']}, "
              f"{len(decoded)} recomputed txids and directly decoded action bytes, {dict(observations)}; "
              f"runner counted {sum(report['live_opreturn_action_counts'].values())} matching outputs.")
    distinct = sum(examples[0][code] != examples[1][code] for code in examples[0])
    print(f"{distinct} of {len(expected)} representative transaction IDs differ between the two runs.")
    schema = json.loads((ROOT / "schemas/runner-contract.schema.json").read_bytes())
    names = set()
    for name in ("MatrixCase", "SecurityCase"):
        branches = schema["$defs"][name]["allOf"]
        for branch in branches:
            entry = branch["then"]["properties"]["inputs"]
            assert entry["type"] == "object" and entry["additionalProperties"] is False and entry["properties"]
            names.add(branch["if"]["properties"]["runner"]["const"])
        print(f"{name}: {len(branches)} closed runner input branches.")
    print(f"{len(names)} distinct runner labels across both documents.")
    adrs = sorted((ROOT / "decisions").glob("ADR-*.md"))
    assert [int(p.name.split("-")[1]) for p in adrs] == list(range(1,39))
    print(f"{len(adrs)} consecutively numbered ADR files.")

    identifiers = re.compile(r"\bSL-[A-Z]+-\d{3}\b")
    normative = [*ROOT.glob("spec/SPEC-*.md"), *ROOT.glob("profiles/PROFILE-*.md")]
    rule_ids = set().union(*(set(identifiers.findall(p.read_text())) for p in normative))
    adr_ids = set()
    paths_checked = 0
    for adr in adrs:
        document = adr.read_text()
        adr_ids.update(identifiers.findall(document))
        for url in re.findall(r"\[[^\]]*\]\(([^) ]+)\)", document):
            if url.startswith(("https:", "http:", "mailto:", "#")):
                continue
            assert (adr.parent / url.split("#")[0]).exists(), (adr.name, url)
            paths_checked += 1
    assert adr_ids <= rule_ids
    print(f"{paths_checked} ADR relative link paths resolve. All {len(adr_ids)} cited rule IDs occur in normative documents.")


if __name__ == "__main__":
    main()
