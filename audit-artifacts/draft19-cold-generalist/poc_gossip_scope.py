#!/usr/bin/env python3
"""Audit which committed identity fields reach the Gatekeeper's supersession comparison."""
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    nodes = ast.parse((ROOT / "tools/seallink_verifier.py").read_text())
    method = next(n for n in ast.walk(nodes)
                  if isinstance(n, ast.FunctionDef) and n.name == "verify_artifact_ticket")
    deferred = []
    stores = []
    lookups = []
    for n in ast.walk(method):
        if isinstance(n, ast.Call) and ast.unparse(n.func) == "valid_gossip_vetoes.append":
            deferred.append(ast.unparse(n.args[0]))
        if isinstance(n, ast.Call) and ast.unparse(n.func) == "verified_head_state_seq.get":
            lookups.append(ast.unparse(n.args[0]))
        if isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store) and ast.unparse(n.value) == "verified_head_state_seq":
            stores.append(ast.unparse(n.slice))
    assert len(deferred) == 1 and len(stores) == 4 and len(lookups) == 1
    assert all("log_id" not in expr for expr in deferred + stores + lookups)
    rows = json.loads((ROOT / "vectors/security-conformance.json").read_bytes())["cases"]
    control = next(row for row in rows if row["id"] == "d19-mc4-ticket-gossip-state-seq-equal-head-refuse")
    revocation = control["inputs"]["provisional_revocations"][0]["payload"]
    assert "log_id" in revocation and revocation["state_seq"] == 2
    print("Published control includes a signed log_id and state_seq=2. Expected:", control["expected_refusal"])
    print("Deferred fields:", *deferred)
    print("Head keys:", *sorted(stores), sep="\n  ")
    print("Comparison lookup:", *lookups)
    print("Neither the originating log ID nor an authenticated lineage reaches the numeric comparison.")


if __name__ == "__main__":
    main()
