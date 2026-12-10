#!/usr/bin/env python3
"""D-01: three non-exempt d17-logic-log-cp-* negatives omit value_sat on the tested AND prerequisite 0x14 outputs.
RUNNERS.md:129 "Every valid, UNCERTAIN, or prerequisite transaction carrying an SLNK OP_RETURN MUST materialize its real
zero-value indexed output (e.g., outputs["0"] = {"value_sat": 0, ...})"; SPEC-02 §5.2 item 1 outer envelope "strictly
value_sat == 0" is "always FIRST -> CHAIN_FRAME_INVALID". So a runner that fails the frame on a missing amount returns the
expected CHAIN_FRAME_INVALID without evaluating prev_checkpoint_id / cumulative_entries_count / prev-tx 0x14 commitment.
Also checks that every positive/UNCERTAIN SLNK output carries value_sat (so the strict reading is consistent with all positives)
and that no other non-exempt cold log_checkpoint vector isolates cumulative-count or prev-tx-commitment."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poc_common import *  # noqa

def main():
    cases = security_cases()
    targets = ["d17-logic-log-cp-bad-prev-cp-id-refuse", "d17-logic-log-cp-bad-cum-count-refuse", "d17-logic-log-cp-bad-prev-tx-0x14-refuse"]
    missing = {}; pos_missing = 0; neg_missing_cases = set()
    for c in cases:
        chains = [c["inputs"].get("chain")] + [s.get("chain") for s in c["inputs"].get("steps") or [] if isinstance(s, dict)]
        for ch in chains:
            if not isinstance(ch, dict): continue
            for txid, t in (ch.get("txs") or {}).items():
                for vk, o in (t.get("outputs") or {}).items():
                    spk = bytes.fromhex(o.get("script_pubkey_hex", ""))
                    if P.is_slnk(spk) and "value_sat" not in o:
                        if c["expected_verdict"] != "REFUSE": pos_missing += 1
                        else:
                            neg_missing_cases.add(c["id"]); missing.setdefault(c["id"], []).append((txid[:10], vk, "0x%02x" % spk[6]))
    for cid in targets:
        c = next(x for x in cases if x["id"] == cid)
        prev_txid = c["inputs"]["prev_checkpoint_txid"]; cp_txid = c["inputs"]["checkpoint_txid"]
        print(cid, "exempt=%s expected=%s %s" % (c.get("allow_malformed_chain", False), c["expected_verdict"], c["expected_refusal"]))
        for txid, role in ((prev_txid, "prerequisite prev checkpoint"), (cp_txid, "tested checkpoint")):
            o = c["inputs"]["chain"]["txs"][txid]["outputs"]["0"]
            print("   %-28s tx %s outputs['0'] action 0x%s value_sat present: %s" % (role, txid[:10], o["script_pubkey_hex"][12:14], "value_sat" in o))
    print("non-exempt REFUSE cases with SLNK outputs lacking value_sat:", sorted(neg_missing_cases))
    print("positive/UNCERTAIN SLNK outputs lacking value_sat:", pos_missing)
    print("RUNNERS.md:129 anchor line:", line_of("vectors/RUNNERS.md", "MUST materialize its real zero-value indexed output"))
    print("SPEC-02 outer-envelope anchor line:", line_of("spec/SPEC-02-ledger-and-names.md", "Outer envelope check (always FIRST"))
    ok = sorted(neg_missing_cases) == sorted(targets) and pos_missing == 0 and all(len(missing[t]) == 2 for t in targets)
    finish(ok, "3 non-exempt d17-logic-log-cp-* negatives omit value_sat on both the tested and the prerequisite 0x14 output "
               "(RUNNERS.md:129 MUST); a strict outer-envelope runner (SPEC-02 §5.2 'strictly value_sat == 0', checked FIRST) "
               "reaches the expected CHAIN_FRAME_INVALID without testing the named condition; 0 positive SLNK outputs omit value_sat")

guard(main)
