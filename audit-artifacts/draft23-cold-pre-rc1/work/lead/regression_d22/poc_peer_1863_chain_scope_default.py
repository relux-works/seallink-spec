#!/usr/bin/env python3
"""Go-only rows: `d19-mc1-inv-unbound-journal-ew-wrong-net` / `-wrong-gen` (security-conformance.json:1863/1864).
Text: vectors/RUNNERS.md:91 JournalSeed "optional `network` & `genesis` or `chain_scope` (`null` or `[network, genesis]`;
defaults to verifier `(pinned_network, pinned_genesis)`)"; spec/SPEC-06-grants-and-delegation.md:216 continuity
precedence: (1) bound chain_scope must match; unbound (`null`) binds only if external_witness.{network,genesis} match,
else CHAIN_MISMATCH; (2) "... matching journal_id & (network, genesis) -> else JOURNAL_LOST".
The seeds OMIT chain_scope (=> bound to verifier scope by RUNNERS:91) and carry a foreign external_witness network/genesis,
so the text-derived first refusal is (2) JOURNAL_LOST, while the vectors (notes: "Unbound journal ... (L885/886)", i.e.
citing implementation lines) expect CHAIN_MISMATCH.
Probe: reference verdict as published, with chain_scope explicitly = RUNNERS default [pinned_network, pinned_genesis],
and with chain_scope = null."""
import sys
from ref_probe_lib import cases, run, variant
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
res = {}
for cid in ("d19-mc1-inv-unbound-journal-ew-wrong-net", "d19-mc1-inv-unbound-journal-ew-wrong-gen"):
    c = cases()[cid]
    print(cid, "| journal keys:", sorted(c["inputs"]["journal"]), "| expected:", c["expected_verdict"], c.get("expected_refusal"))
    pub = run(c)
    bound = variant(cid, lambda x: x["inputs"]["journal"].__setitem__("chain_scope", ["main", GEN]))
    unbound = variant(cid, lambda x: x["inputs"]["journal"].__setitem__("chain_scope", None))
    print(f"   reference: published={pub} | chain_scope=[main, genesis] (RUNNERS:91 default)={bound} | chain_scope=null={unbound}")
    res[cid] = (pub, bound, unbound)
conf = all(p == ("REFUSE", "CHAIN_MISMATCH") and b != p for p, b, u in res.values())
print(f"RESULT: {'CONFIRMED' if conf else 'NOT-CONFIRMED'} the reference treats an omitted chain_scope as UNBOUND (null), contradicting the documented default (bound to the verifier scope); applying the documented default changes the first refusal")
sys.exit(0 if conf else 1)
