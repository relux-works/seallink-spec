#!/usr/bin/env python3
"""Lead verification of slice C-01 against the REFERENCE (tools/build_security_suite.execute_security_case):
take the published interior-ancestor freeze / closure REFUSE vectors and drop ONLY
`trusted_epoch_anchor.ancestor_log_ids` (the schema makes it optional; SPEC-05:155/:157 define a "compact TEA").
If the reference then ADMITs, the false ADMIT is not only spec-literal but present in the reference itself.
If the reference still refuses, the defect is confined to the normative text (a spec-literal implementation
false-ADMITs; reference behaviour relies on an unstated rule) - like draft.21 BLK-5."""
import sys
from ref_probe_lib import cases, run, variant

rows = {}
for cid in ("d22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse", "d22-fix04-tea-interior-l1-closure-behind-tea-refuse"):
    c = cases()[cid]
    pub = run(c)
    compact = variant(cid, lambda x: x["inputs"]["trusted_epoch_anchor"].pop("ancestor_log_ids"))
    # also drop the presented predecessor_chain entries below the TEA, keeping only what a compact-TEA presenter must send
    print(f"{cid}: expected {c['expected_verdict']} {c.get('expected_refusal')} | reference published {pub} | compact TEA (no ancestor_log_ids) {compact}")
    rows[cid] = (pub, compact)
ctrl = cases()["d22-fix04-tea-6epoch-ancestors-expected-l1-admit"]
print("control ADMIT vector:", run(ctrl))
ref_false_admit = any(cmp[0].startswith("ADMIT") for _, cmp in rows.values())
print(f"RESULT: {'CONFIRMED' if ref_false_admit else 'NOT-CONFIRMED'} reference {'ADMITS' if ref_false_admit else 'still refuses'} the frozen/closed descendant under a compact TEA "
      f"({ {k[:40]: v[1] for k, v in rows.items()} })")
sys.exit(0 if ref_false_admit else 1)
