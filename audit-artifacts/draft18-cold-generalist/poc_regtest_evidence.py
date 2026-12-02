#!/usr/bin/env python3
"""Read-only audit of action-coverage provenance and the published P2A control."""

import ast
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TRACE = ROOT / "conformance/traces-regtest"
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as ref


def check_manifest(directory):
    for line in (directory / "SHA256SUMS").read_text().splitlines():
        expected, filename = line.split()
        assert hashlib.sha256((directory / filename).read_bytes()).hexdigest() == expected
        print(f"SHA-256 verified: {directory.name}/{filename}")


def inspect_raw_transactions(record):
    actions = set()
    count = 0
    for key, value in record.items():
        if isinstance(value, dict):
            nested_actions, nested_count = inspect_raw_transactions(value)
            actions.update(nested_actions)
            count += nested_count
        elif key.endswith("raw_hex"):
            tx = ref.parse_raw_tx(bytes.fromhex(value))
            count += 1
            for output in tx["vout"]:
                script = output["script_pubkey"]
                if ref.is_slnk_opreturn(script):
                    actions.add(ref.decode_opreturn(script)["action"])
    return actions, count


def main():
    check_manifest(TRACE)
    check_manifest(ROOT / "conformance/p2a-regtest")
    observed = json.loads((TRACE / "observed-traces.json").read_text())
    for filename, digest in observed["artifact_sha256"].items():
        assert hashlib.sha256((ROOT / filename).read_bytes()).hexdigest() == digest
    print(f"Verified embedded hashes: {len(observed['artifact_sha256'])}")
    traces = [record for key, record in observed.items() if key.startswith("trace_")]
    print("Named verdict entries by trace:", [len(row["verdicts"]) for row in traces])
    print("Offline supplementary entries:", sum(len(row.get("offline_supplementary_checks", {})) for row in traces))

    runner = TRACE / "run_traces_regtest.py"
    tree = ast.parse(runner.read_text())
    assignment, = [
        statement for statement in ast.walk(tree)
        if isinstance(statement, ast.Assign)
        and any(isinstance(name, ast.Name) and name.id == "live_actions_covered" for name in statement.targets)
    ]
    assert isinstance(assignment.value, ast.Call) and isinstance(assignment.value.func, ast.Name)
    assert assignment.value.func.id == "sorted" and len(assignment.value.args) == 1
    literal = ast.literal_eval(assignment.value.args[0])
    registry = ROOT / "registry/opreturn-actions.json"
    registered = {row["code"] for row in json.loads(registry.read_text())["actions"] if row["status"] != "reserved"}
    assert literal == registered == set(observed["live_opreturn_actions_covered"])
    print(f"Coverage expression at runner line {assignment.lineno}: sorted(set literal), {len(literal)} registered codes")
    raw_actions, count = inspect_raw_transactions(observed)
    print(f"Distinct action codes in {count} raw transactions published in observed-traces.json: {sorted(raw_actions)}")
    print("Action codes with no raw transaction in this capture:", sorted(registered - raw_actions))
    for path in (runner, registry):
        name = str(path.relative_to(ROOT))
        print(f"Embedded capture hash for {name}: {observed['artifact_sha256'].get(name, 'absent')}")

    trace3 = observed["trace_03_delegation_depth2_restart_single_use_p2a"]
    parent = ref.parse_raw_tx(bytes.fromhex(trace3["truc_v3_p2a_parent_raw_hex"]))
    child = ref.parse_raw_tx(bytes.fromhex(trace3["truc_v3_p2a_child_raw_hex"]))
    assert parent["version"] == child["version"] == 3
    assert parent["txid"] == trace3["truc_v3_p2a_parent_txid"]
    assert child["txid"] == trace3["truc_v3_p2a_child_txid"]
    anchor, = [output for output in parent["vout"] if output["script_pubkey"] == bytes.fromhex("51024e73")]
    assert any(inp["prev_txid"] == parent["txid"] and inp["prev_vout"] == anchor["n"] for inp in child["vin"])
    assert anchor["value_sat"] == 240
    print(f"Raw P2A parent anchor: {anchor['value_sat']} sat. Raw v3 child spends this output in the published parent.")
    print("Archived 239-sat result:", trace3["truc_v3_p2a_239_sat_reject_reason"])
    print("Archived peer observed both in mempool / block:", trace3["truc_v3_p2a_peer_b_mempool_before_mining"], trace3["truc_v3_p2a_both_confirmed_on_peer_b"])


if __name__ == "__main__":
    main()
