#!/usr/bin/env python3
"""Regression of draft.23 slice-D D-01 / REPORT H-5: lineage prev_input.sighash_bytes vs materialized witness.
Fixed iff (a) RUNNERS.md:130 now requires consistency, (b) the two positives' witnesses carry the tested sighash
(0x81 / 0x02) and (c) the full-suite I11 comparison (check_chainview_physics) finds 0 set-mismatches."""
import os, sys, gzip, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poc_common import *  # noqa
def main():
    txt = open("vectors/RUNNERS.md", encoding="utf-8").read()
    a = "non-exempt fixtures MUST keep `prev_input.sighash_bytes` consistent with the materialized witness" in txt
    cs = by_id(security_cases(), "d12-h1-non-sighash-all-0x13-inert-admit", "d19-mc3-v13-t-offer-non-owner-authored-rejected")
    ok_b = []
    for c, want in zip(cs, (0x81, 0x02)):
        ch = c["inputs"]["chain"]
        for n, lin in ch["names"].items():
            for u in lin["updates"]:
                pi = u.get("prev_input")
                if pi and pi.get("sighash_bytes") == [want]:
                    t = ch["txs"][u["txid"]]
                    i = next(i for i in t["inputs"] if (i["prev_txid"], i["prev_vout"]) == (pi["txid"], pi["vout"]))
                    ok_b.append(bytes.fromhex(i["witness"][0])[-1] == want)
                    print(c["id"], "lineage", pi["sighash_bytes"], "witness sighash byte", hex(bytes.fromhex(i["witness"][0])[-1]))
    res = json.load(gzip.open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "check_chainview_physics_results.json.gz"), "rt"))
    i11 = sum(1 for r in res["results"] for x in r["stated"] if x[0] == "I11")
    print("RUNNERS.md:130 consistency rule present:", a, "| full-suite I11 mismatches:", i11, "| comparisons:", res["info"].get("sighash_compared"))
    finish(not (a and len(ok_b) == 2 and all(ok_b) and i11 == 0), "H-5 fixed: witnesses now carry 0x81/0x02, RUNNERS.md:130 requires consistency, 0 of %s lineage/witness comparisons disagree" % res["info"].get("sighash_compared"))
guard(main)
