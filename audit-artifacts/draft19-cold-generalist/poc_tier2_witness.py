#!/usr/bin/env python3
"""Observe the existing accepted legacy registrar self-test without creating any transactions."""
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as ref


def main():
    docs = json.loads((ROOT / "schemas/profile-artifact.schema.json").read_bytes())
    required = set(docs["$defs"]["SegWitNameUpdateProof"]["required"])
    assert {"wtxid_branch", "wtxid_coinbase_branch", "coinbase_tx_hex"} <= required
    seen = []

    def observe(frame, event, result):
        if event != "return" or frame.f_code is not ref.verify_segwit_name_update_proof.__code__:
            return
        caller = frame.f_back
        if caller is None or caller.f_code.co_name != "_self_test_impl":
            return
        example = caller.f_locals.get("_pf_leg_reg")
        if example is None or not any(value is example for value in frame.f_locals.values()):
            return
        tx = ref.parse_raw_tx(bytes.fromhex(example["tx_hex"]))
        cb = ref.parse_raw_tx(bytes.fromhex(example["coinbase_tx_hex"]))
        marker = bytes.fromhex("6a24aa21a9ed")
        committed = any(output["script_pubkey"].startswith(marker) for output in cb["vout"])
        seen.append((result[0], result[1]["owner_authored"], tx["has_witness"], committed))

    sys.setprofile(observe)
    try:
        ref.self_test()
    finally:
        sys.setprofile(None)
    assert seen == [(True, False, False, True)], seen
    print("Published legacy FIRSTUPDATE case: accepted=True, owner_authored=False, "
          "transaction has witness=False, coinbase has commitment=True.")
    print("The closed proof requires both wtxid branches. The Python verifier requires the coinbase commitment.")
    print("BIP141 and nc28.0 validation.cpp:4094-4104 allow an all-witnessless block without that commitment.")


if __name__ == "__main__":
    main()
