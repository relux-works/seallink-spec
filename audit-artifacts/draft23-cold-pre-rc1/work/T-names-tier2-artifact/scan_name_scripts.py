#!/usr/bin/env python3
"""Scan every runner-level name script (ChainView lineage output_script_hex + Tier-2 page tx outputs) for
non-standard CNameScript forms (non-minimal pushes, alternative drop/NOP runs, OP_NOP-only runs, empty or
unsupported tails) and record authorship context (self-update with all-SIGHASH_ALL prev_input vs not)."""
import json, os, sys, collections
W = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, W)
import t2lib as L, scan_custody as SC
d = json.load(open("vectors/security-conformance.json"))
stats = collections.Counter(); ex = {}
def note(k, cid):
    stats[k] += 1; ex.setdefault(k, set()).add(cid)
for c in d["cases"]:
    sink = []; SC.walk(c, "", sink, None)
    for path, nm, lin, txs in sink:
        prev_tail = None
        for i, u in enumerate(lin["updates"]):
            try: s = bytes.fromhex(u.get("output_script_hex", ""))
            except ValueError: continue
            p = L.spec_cnamescript(s)
            if p is None: continue
            sh = (u.get("prev_input") or {}).get("sighash_bytes")
            oa = i > 0 and prev_tail is not None and p["tail"] == prev_tail and bool(sh) and all(x == 1 for x in sh)
            who = "owner" if oa else ("firstupdate" if i == 0 else "non-owner")
            if not p["minimal"]: note("nonminimal_push/%s" % who, c["id"])
            if not p["standard_drop"]: note("alt_drop/%s" % who, c["id"])
            if set(p["run"]) == {0x61}: note("op_nop_only/%s" % who, c["id"])
            if p["tail"] == b"": note("empty_tail/%s" % who, c["id"])
            prev_tail = p["tail"]
    if c["runner"] == "tier2_name_history":
        for u in c["inputs"]["page"].get("updates", []):
            try: tx = L.parse_tx(bytes.fromhex(u["tx_hex"]))
            except Exception: continue
            for o in tx["vout"]:
                p = L.spec_cnamescript(o["spk"])
                if p is None: continue
                if not p["minimal"]: note("tier2_nonminimal_push", c["id"])
                if not p["standard_drop"]: note("tier2_alt_drop", c["id"])
                if set(p["run"]) == {0x61}: note("tier2_op_nop_only", c["id"])
for k in sorted(stats): print("%-32s %5d  e.g. %s" % (k, stats[k], sorted(ex[k])[:3]))
