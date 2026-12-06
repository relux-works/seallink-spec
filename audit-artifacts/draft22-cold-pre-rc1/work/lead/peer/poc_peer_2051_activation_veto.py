#!/usr/bin/env python3
"""Rust-only row (slice F-10): `d19-mc3-awaiting-activation-unresolved-in-automaton-refuse` (security-conformance.json:2051).
b2_reg `id/alice-v2` history after 0x13 (h_13=749500, D=144, maturity 749644):
  #2 749645 SIGHASH_ALL self-update writing {"link":{"origin":origin_id}}  -> SPEC-04:251/:256 Step-3 activation (Phase 1)
  #3 749645 sighash 0x02 (non-ALL) writing {}                             -> SPEC-02:151-152 inert / suspends writer_verified
  #4 749650 SIGHASH_ALL self-update writing {}                            -> removes link.origin (SPEC-04:62 "NEVER unbinds")
Canonical: REFUSE ORIGIN_BINDING_INVALID (= "awaiting_activation==True", note cites implementation line L6637).
Probe the reference with surgical variants to show which unstated rule produces the canonical code."""
import copy
import sys
from ref_probe_lib import cases, run

cid = "d19-mc3-awaiting-activation-unresolved-in-automaton-refuse"
base = cases()[cid]


def mk(drop_idx: list[int]):
    c = copy.deepcopy(base)
    ups = c["inputs"]["chain"]["names"]["id/alice-v2"]["updates"]
    kept = [u for i, u in enumerate(ups) if i not in drop_idx]
    # keep name-coin linearity for the probe: each NAME_UPDATE spends the previous kept update
    for j in range(1, len(kept)):
        if kept[j].get("op") == "NAME_UPDATE" and isinstance(kept[j].get("prev_input"), dict):
            kept[j]["prev_input"] = {**kept[j]["prev_input"], "txid": kept[j - 1]["txid"], "vout": kept[j - 1]["vout"]}
    c["inputs"]["chain"]["names"]["id/alice-v2"]["updates"] = kept
    return c


r_pub = run(base)
r_no3 = run(mk([3]))      # drop the same-block non-SIGHASH_ALL update
r_no4 = run(mk([4]))      # drop the later {} self-update
r_no34 = run(mk([3, 4]))  # activation write is the last update
print(f"published (#2 activate, #3 non-ALL same block, #4 {{}} later): {r_pub}")
print(f"drop #3 (same-block non-ALL):                                {r_no3}")
print(f"drop #4 (later owner-authored {{}}):                            {r_no4}")
print(f"drop #3 and #4 (activation write is final):                 {r_no34}")
# Text-derived: #2 clears awaiting_activation (SPEC-04:251, Phase 1 per :256/:258); #3 inert; #4 removal never unbinds (:62)
# => ADMIT_AUTONOMOUS (or ORIGIN_UNVERIFIED by analogy with :256's alien-link rule); never "awaiting_activation" (ORIGIN_BINDING_INVALID).
veto_by_same_block_non_all = r_pub == ("REFUSE", "ORIGIN_BINDING_INVALID") and r_no3 != r_pub
print("same-block non-SIGHASH_ALL update vetoes a qualifying Step-3 activation in the reference:", veto_by_same_block_non_all)
conf = r_pub == ("REFUSE", "ORIGIN_BINDING_INVALID") and (r_no3 != r_pub or r_no4 != r_pub)
print(f"RESULT: {'CONFIRMED' if conf else 'NOT-CONFIRMED'} canonical ORIGIN_BINDING_INVALID depends on an unstated activation rule "
      f"(drop #3 -> {r_no3}; drop #4 -> {r_no4}; drop both -> {r_no34})")
sys.exit(0 if conf else 1)
