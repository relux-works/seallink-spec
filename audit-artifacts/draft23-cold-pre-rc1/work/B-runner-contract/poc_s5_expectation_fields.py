#!/usr/bin/env python3
"""PoC B-03: RUNNERS §5.2 expectation-field names do not match vectors/ledger-scripts-and-opreturn.json.
(a) opreturn_criticality[] "asserts expected_action, expected_criticality, expected_loc_type" - no item carries them
    (items carry decoded.{action, critical_scope | advisory, commitment, loc_type, version});
(b) opreturn_frames[] "decoded ... reg_txid/reg_vout [on 0x0c/0x13]" - the 0x13 items use b2_reg_txid/b2_reg_vout
    (SPEC-02 names: target_reg_* for 0x0c, b2_reg_* for 0x13).
Lead cross-checks #2/#3. Run from repo root with the venv python. Exit 0 = CONFIRMED.
"""
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402


def main():
    try:
        L = B.runners_lines()
        l307 = B.find_line("- `opreturn_criticality[]`:", L)
        l308 = B.find_line("- `opreturn_frames[]`:", L)
        led = B.load("vectors/ledger-scripts-and-opreturn.json")
        s2 = open("spec/SPEC-02-ledger-and-names.md", encoding="utf-8").read()
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    print("RUNNERS.md:%d %s" % (l307, L[l307 - 1][:200]))
    print("RUNNERS.md:%d %s" % (l308, L[l308 - 1][:260]))
    crit = led["opreturn_criticality"]
    want = ("expected_action", "expected_criticality", "expected_loc_type")
    missing = [it["id"] for it in crit if not any(k in it for k in want)]
    vocab = collections.Counter(k for it in crit for k in it.get("decoded", {}))
    print("(a) opreturn_criticality: %d items; items lacking all of %s: %d; decoded vocabulary: %s"
          % (len(crit), list(want), len(missing), dict(vocab)))
    fr = led["opreturn_frames"]
    bad = []
    for it in fr:
        dec = it.get("decoded", {})
        if dec.get("action") in ("0x0c", "0x13") and not ("reg_txid" in dec and "reg_vout" in dec):
            bad.append((it["id"], dec.get("action"), sorted(k for k in dec if "reg" in k)))
    fv = collections.Counter(k for it in fr for k in it.get("decoded", {}))
    print("(b) opreturn_frames 0x0c/0x13 items without decoded.reg_txid/reg_vout: %s" % bad)
    print("    decoded vocabulary over %d frames: %s (RUNNERS lists action, commitment, loc_type, pointer, h_c, reg_txid/reg_vout, delay_blocks; not 'version')" % (len(fr), dict(fv)))
    print("    SPEC-02 field names: target_reg_txid x%d, b2_reg_txid x%d" % (s2.count("target_reg_txid"), s2.count("b2_reg_txid")))
    if len(missing) == len(crit) == 7 and len(bad) == 2:
        print("RESULT: CONFIRMED 7/7 opreturn_criticality rows lack the asserted expected_* fields and 2/2 0x13 opreturn_frames rows use "
              "b2_reg_* instead of RUNNERS' reg_*; a literal runner fails to execute 9 rows")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
