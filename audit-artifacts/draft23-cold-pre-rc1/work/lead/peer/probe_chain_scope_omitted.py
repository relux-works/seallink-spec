#!/usr/bin/env python3
"""Probe (lead, draft.23): how does the reference treat an OMITTED JournalSeed.chain_scope vs RUNNERS:91
("when chain_scope is omitted ... ALWAYS defaults unconditionally to the verifier's (pinned_network, pinned_genesis)")?
Variants on the two draft.22 BLK-4 rows, which draft.23 re-fixtured with an explicit "chain_scope": null."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ref_probe_lib as rp
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
res = {}
for cid in ("d19-mc1-inv-unbound-journal-ew-wrong-net", "d19-mc1-inv-unbound-journal-ew-wrong-gen"):
    c = rp.cases()[cid]
    j = c["inputs"]["journal"]
    pub = rp.run(c)
    def omit(cc): cc["inputs"]["journal"].pop("chain_scope", None)
    def bound(cc): cc["inputs"]["journal"]["chain_scope"] = [cc["inputs"].get("pinned_network", "main"), cc["inputs"].get("pinned_genesis", GEN)]
    r_om = rp.variant(cid, omit); r_b = rp.variant(cid, bound)
    res[cid] = (pub, r_om, r_b)
    print(f"{cid}: published chain_scope={j.get('chain_scope', '<omitted>')!r} -> {pub} | omitted -> {r_om} | explicit verifier scope (RUNNERS:91 default) -> {r_b} | expected {c['expected_verdict']} {c.get('expected_refusal')}")
same = all(v[1] == v[2] for v in res.values())
print("RESULT:", "NOT-CONFIRMED omitted chain_scope behaves exactly like the documented default (bound to verifier scope)" if same
      else "CONFIRMED reference treats an omitted chain_scope differently from the RUNNERS:91 default")
sys.exit(1 if same else 0)
