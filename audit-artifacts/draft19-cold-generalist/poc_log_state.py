#!/usr/bin/env python3
"""Compare a published Mode 3 expectation with the adjacent-record equation in SPEC-05."""
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as wire


def main():
    cases = json.loads((ROOT / "vectors/security-conformance.json").read_bytes())["cases"]
    row = next(c for c in cases if c["id"] == "d12-b8-unchanged-rec-after-rotation-not-fraud-refuse")
    evidence = row["inputs"]["fraud"]
    a, b = (evidence[f"cp_{side}"]["payload"] for side in ("a", "b"))
    old, new = (evidence[f"rec_{side}"] for side in ("a", "b"))
    assert a["log_id"] == b["log_id"] and b["seq"] == a["seq"] + 1
    assert wire.jcs_encode(old) == wire.jcs_encode(new)
    for side, record, checkpoint in (("a", old, a), ("b", new, b)):
        proof = evidence[f"smt_proof_{side}"]
        assert proof["state"] == "included" and proof["root"] == checkpoint["denials_root"]
        assert wire.smt_verify_proof(proof) and wire.content_addr(record) == proof["value"]
    op, np = old["payload"], new["payload"]
    literal_bad = np["state_seq"] != op["state_seq"] + 1 or np.get("prev_record_id") != wire.content_addr(old)
    assert literal_bad and (row["expected_verdict"], row["expected_refusal"]) == ("REFUSE", "CHAIN_FRAME_INVALID")
    print(row["id"])
    print(f"Same log, adjacent checkpoints {a['seq']} and {b['seq']}. Both included SMT proofs verify.")
    print(f"Same record {wire.content_addr(old)}; state_seq {op['state_seq']} -> {np['state_seq']}.")
    print("SPEC-05 line 203 literal (3c) = true; line 208 consequence = durable LOG_COMPROMISED.")
    print("Published expected result =", row["expected_verdict"], row["expected_refusal"])


if __name__ == "__main__":
    main()
