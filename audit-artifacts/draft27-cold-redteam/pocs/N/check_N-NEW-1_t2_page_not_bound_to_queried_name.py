#!/usr/bin/env python3
"""N-NEW-1 check (LOW, API binding gap) — a Tier-2 page is not bound to the name the caller asked about.

verify_tier2_name_history_page(page, expected_owner_policy, ...) has no expected-name input
(tools/seallink_verifier.py:16849-16864; runner contract vectors/RUNNERS.md / schemas/runner-contract
tier2_name_history: only page + expected_owner_policy + optional pins); page 1 takes `page.name` from the
presenter and only continuation pages compare it (to the verifier-carried cursor, :17121).  With the
OPTIONAL expected_registration omitted (PROFILE:66), a presenter can answer a query for id/a with a
GENUINE page for another name owned by the same owner_policy (e.g. a stale sibling identity id/a-old
whose link.cred is a compromised key) -> ADMIT, writer_verified=true; only details["name"] reveals it.
Negative control: pinning expected_registration (unique per name) refuses.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv = U.H, U.sl, U.sv
R = H.Result("N-NEW-1")
V = U.kp("nn1-V")
POL = U.pol_key(V)
K_NEW, K_OLD = U.kp("nn1-Knew"), U.kp("nn1-Kold-compromised")


def owner(u, v):
    return U.honest_witness(POL, [V["sk"]], u, v)


ch = U.Chain()
fa = U.make_firstupdate("nn1-a", "id/a", POL, [V["sk"]], sl.jcs_encode({"link": {"cred": K_NEW["xonly"]}}))
fb = U.make_firstupdate("nn1-b", "id/a-old", POL, [V["sk"]], sl.jcs_encode({"link": {"cred": K_OLD["xonly"]}}))
ch.add_block([fa, fb])
ch.add_empty(2)
NOW = ch.time_of(ch.tip) + 30
hdrs = ch.header_entries(0, ch.tip)
REG_A, REG_B = {"txid": fa.txid, "vout": 0}, {"txid": fb.txid, "vout": 0}
page_b = U.page("id/a-old", REG_B, hdrs, [ch.proofs[fb.txid]])
c = U.t2_case(page_b, POL, require_writer=True, current_time=NOW)          # caller is asking about "id/a"
R.check("caller asking for id/a receives a genuine id/a-old page -> ADMIT", U.run(c), ("ADMIT", None))
d = U.t2_details(c).details
R.check("... writer_verified, tip value carries the stale/compromised K_old", (d["writer_verified"], K_OLD["xonly"] in d["verified_updates"][-1]["value"]), (True, True))
R.check("... only details['name'] differs from the query", d["name"], "id/a-old")
R.check("negative control: expected_registration pinned to id/a -> TICKET_PROOF_INVALID",
        U.run(U.t2_case(page_b, POL, require_writer=True, current_time=NOW, expected_registration=REG_A)), ("REFUSE", "TICKET_PROOF_INVALID"))
R.finish("LOW (API binding gap: add a mandatory expected name or mandatory expected_registration)")
