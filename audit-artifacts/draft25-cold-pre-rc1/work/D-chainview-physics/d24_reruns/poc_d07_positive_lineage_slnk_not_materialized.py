#!/usr/bin/env python3
"""D-07: positive fixtures whose valid name-update tx carries SLNK frames (lineage opreturns[]) that are NOT materialized as
zero-value indexed outputs in txs[txid].outputs, contrary to RUNNERS.md:129 ('Every valid, UNCERTAIN, or prerequisite
transaction carrying an SLNK OP_RETURN MUST materialize its real zero-value indexed output ... agreeing with opreturns[]').
Persisting residue of draft.23 slice-D D-07 / REPORT L-13."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poc_common import *  # noqa

def main():
    hits = []
    for c in security_cases():
        if c["expected_verdict"] not in ("ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "UNCERTAIN"): continue
        chains = [c["inputs"].get("chain")] + [s.get("chain") for s in c["inputs"].get("steps") or [] if isinstance(s, dict) and s.get("want_verdict") != "REFUSE"]
        for ch in chains:
            if not isinstance(ch, dict): continue
            for n, lin in (ch.get("names") or {}).items():
                for u in lin.get("updates") or []:
                    frames = [x.get("script_pubkey_hex") for x in u.get("opreturns") or []] + ([u["opreturn_hex"]] if u.get("opreturn_hex") else [])
                    frames = [f for f in frames if f and P.is_slnk(bytes.fromhex(f))]
                    t = (ch.get("txs") or {}).get(u["txid"])
                    if not frames or not isinstance(t, dict): continue
                    have = [o.get("script_pubkey_hex") for o in (t.get("outputs") or {}).values()] + [o.get("script_pubkey_hex") for o in t.get("opreturns") or []]
                    miss = [f for f in frames if f not in have]
                    if miss: hits.append((c["id"], n, u["txid"][:10], len(miss), sorted(t.get("outputs", {}).keys())))
    for h in hits: print("  ", h)
    print("anchor RUNNERS.md:%s" % line_of("vectors/RUNNERS.md", "MUST materialize its real zero-value indexed output"))
    finish(len(hits) >= 1, "%d positive fixture(s) carry lineage SLNK frames absent from the materialized tx outputs: %s" % (len(set(h[0] for h in hits)), sorted(set(h[0] for h in hits))))

guard(main)
