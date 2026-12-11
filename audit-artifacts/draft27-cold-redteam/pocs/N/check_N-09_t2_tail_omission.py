#!/usr/bin/env python3
"""N-09 check (Class III, acknowledged SPV trust boundary) — Tier-2 tail omission is undetectable per page.

A presenter can end the update list before a real post-at_height 0x0b (or before a later rotation) and
still present the full, fresh honest header chain: the page ADMITs.  Spec acknowledges this boundary:
PROFILE-artifact-v1.md:102 (a page proves only "prefix authenticity"; "tail completeness ... MUST rely on
cross-querying k >= 2 independent providers or a Tier-1 full node"), :164 (production Tier-2 Gatekeepers
MUST cross-check k >= 2), OPEN-QUESTIONS.md:13 (OQ-002: Tier-1 remains required for all effect executors),
SPEC-02:29.  Documentation note: PROFILE:69's "(proving ... zero hidden 0x0b breaks)" only holds BETWEEN
listed updates, not for the tail.  Code: tools/seallink_verifier.py:17219-17404 (no tail proof possible).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv = U.H, U.sl, U.sv
R = H.Result("N-09")
NM = "id/n09-iss"
V, K = U.kp("n09-V"), U.kp("n09-K")
POL = U.pol_key(V)


def ow(u, v):
    return U.honest_witness(POL, [V["sk"]], u, v)


ch = U.Chain()
fu = U.make_firstupdate("n09", NM, POL, [V["sk"]], b"{}")
ch.add_block([fu])                                                         # h1
u1 = U.make_update(fu, NM, POL, sl.jcs_encode({"link": {"cred": K["xonly"]}}), witness_fn=ow)
ch.add_block([u1])                                                         # h2
ch.add_empty(2)
brk = bytes.fromhex(U.opret_0x0b(NM, {"txid": fu.txid, "vout": 0}, "cred", {"m": 1, "pks": [K["xonly"]]}, {"txid": u1.txid, "vout": 0}, 2))
u2 = U.make_update(u1, NM, POL, sl.jcs_encode({"link": {"cred": K["xonly"]}}), witness_fn=ow, opreturns=[brk])
ch.add_block([u2])                                                         # h5: owner's 0x0b(h_c=2)
ch.add_empty(5)
REG = {"txid": fu.txid, "vout": 0}
NOW = ch.time_of(ch.tip) + 30
hdrs = ch.header_entries(0, ch.tip)
full = U.page(NM, REG, hdrs, [ch.proofs[fu.txid], ch.proofs[u1.txid], ch.proofs[u2.txid]])
omit = U.page(NM, REG, hdrs, [ch.proofs[fu.txid], ch.proofs[u1.txid]])
for lbl, pg in (("full history", full), ("tail omitted (0x0b hidden)", omit)):
    c = U.t2_case(pg, POL, require_writer=True, at_height=3, current_time=NOW, expected_registration=REG)
    d = U.t2_details(c).details
    frames = [u.get("slnk_frame", {}).get("h_c") for u in d.get("verified_updates", []) if "slnk_frame" in u]
    R.check(f"{lbl}: at_height=3 page ADMITs", U.run(c), ("ADMIT", None))
    R.check(f"{lbl}: collected post-at_height 0x0b frames", frames, [2] if pg is full else [])
R.finish("CLASS III (documented prefix-only SPV boundary; k>=2 / Tier-1 mandated)")
