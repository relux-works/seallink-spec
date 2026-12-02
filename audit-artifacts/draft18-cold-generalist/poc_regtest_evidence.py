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


def recorded_transactions(value, key=""):
    if isinstance(value, dict):
        for child_key, child in value.items():
            yield from recorded_transactions(child, child_key)
    elif isinstance(value, list):
        for child in value:
            yield from recorded_transactions(child, key)
    elif key.endswith("raw_hex") and isinstance(value, str):
        yield ref.parse_raw_tx(bytes.fromhex(value))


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
    transactions = list(recorded_transactions(observed))
    count = len(transactions)
    raw_actions = {
        ref.decode_opreturn(output["script_pubkey"])["action"]
        for tx in transactions
        for output in tx["vout"]
        if ref.is_slnk_opreturn(output["script_pubkey"])
    }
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

    trace6 = observed["trace_06_voluntary_rebind_0x13_and_alien_p2pkh_hijack"]
    rebind = ref.parse_raw_tx(bytes.fromhex(trace6["t_rebind_raw_hex"]))
    assert rebind["txid"] == trace6["t_rebind_txid"]
    assert any(txin["prev_txid"] == trace6["t_offer_txid"] for txin in rebind["vin"])
    frame, = [out["script_pubkey"] for out in rebind["vout"]
              if out["script_pubkey"].startswith(bytes.fromhex("6a05534c4e4b13"))]
    assert len(frame) == trace6["t_rebind_0x13_spk_bytes"] == 80
    assert frame[7:9] == bytes.fromhex("4801") and frame[79] == 0
    delay = int.from_bytes(frame[75:79], "little")
    assert trace6["t_rebind_height"] + delay == trace6["quiet_maturity_height"]
    print(f"Trace 06 raw 0x13: {len(frame)} bytes; spends recorded T_offer; "
          f"encoded delay {delay} gives quiet maturity at {trace6['quiet_maturity_height']}.")


if __name__ == "__main__":
    main()
