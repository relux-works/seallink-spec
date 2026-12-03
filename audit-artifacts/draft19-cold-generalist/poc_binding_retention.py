#!/usr/bin/env python3
"""Replay the published B3 custody example with each documented backup inventory."""
from copy import deepcopy
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from build_security_suite import execute_security_case


def main():
    cases = json.loads((ROOT / "vectors/security-conformance.json").read_bytes())["cases"]
    row = next(c for c in cases if c["id"] == "d19-dec2b-self-sufficient-b3-omitting-b2-admit")
    row["inputs"]["enabled_modules"] = ["core"]
    bundle = row["inputs"]["origin_bundle"]
    print("Original bundle contains B1 at name_binding and voluntary bindings",
          [item["seq"] for item in bundle["voluntary_rebind_bindings"]])
    assert bundle["name_binding"]["seq"] == 1
    assert [item["seq"] for item in bundle["voluntary_rebind_bindings"]] == [3]
    full = execute_security_case(row)
    assert full == ("ADMIT_AUTONOMOUS", None)
    print("Published backup with B1 and B3:", full)
    reduced = deepcopy(row)
    del reduced["inputs"]["origin_bundle"]["name_binding"]
    pruned = execute_security_case(reduced)
    print("Same chain, origin, genesis txid and B3, with B1 JSON omitted:", pruned)
    assert pruned == ("REFUSE", "ORIGIN_BINDING_INVALID")


if __name__ == "__main__":
    main()
