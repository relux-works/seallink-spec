#!/usr/bin/env python3
"""N-14 check (Class III for spec-defined consumers; LOW hardening) — Tier-2 cannot see the name DB.

A private-fork block can carry a consensus-INVALID OP_NAME_FIRSTUPDATE of an already-registered name
(NAME_NEW prevout is never block-proven: PROFILE:67/:81).  Without the OPTIONAL `expected_registration`
(PROFILE:66) the page verifier accepts it.  Concrete abuse: the current holder of a stolen name (custody
broken on the real chain by a non-SIGHASH_ALL transfer) presents a fake, self-funded re-registration
=> custody_broken=false, writer_verified=true ("custody laundering") to callers that pin only
(name, owner_policy).  All spec-defined consumers pin the registration (ActorRegistrationPin / NamePin /
TrustedOriginIssuerPin: PROFILE:27/:31, SPEC-03:135, SPEC-04:35), which defeats it (negative control).
Code: tools/seallink_verifier.py:16876-16877 (pin only checked when supplied).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv = U.H, U.sl, U.sv
R = H.Result("N-14")
NM = "id/n14-victim"
V, T = U.kp("n14-V"), U.kp("n14-thief")
PV, PT = U.pol_key(V), U.pol_key(T)

# honest chain: real registration by V, then a SIGHASH_SINGLE|ACP name-trade completion moving it to T (custody break)
honest = U.Chain()
fu = U.make_firstupdate("n14-real", NM, PV, [V["sk"]], b"{}")
honest.add_block([fu])
steal = U.make_update(fu, NM, PT, b"{}", witness_fn=lambda u, v: U.honest_witness(PV, [V["sk"]], u, v, sht=0x83))
honest.add_block([steal])
honest.add_empty(3)
REG = {"txid": fu.txid, "vout": 0}
NOW = honest.time_of(honest.tip) + 30
hp = U.page(NM, REG, honest.header_entries(0, honest.tip), [honest.proofs[fu.txid], honest.proofs[steal.txid]])
R.check("honest chain: T's custody is broken -> NAME_WRITER_UNVERIFIED",
        U.run(U.t2_case(hp, PT, require_custody_chain=True, current_time=NOW)), ("REFUSE", "NAME_WRITER_UNVERIFIED"))

# thief's private fork from genesis: a fake self-funded FIRSTUPDATE of the same live name to T
fork = U.Chain()
fake = U.make_firstupdate("n14-fake", NM, PT, [T["sk"]], sl.jcs_encode({"link": {"cred": U.kp("n14-tk")["xonly"]}}))
fork.add_block([fake], ntime=NOW - 1200)
fork.add_empty(2)
FREG = {"txid": fake.txid, "vout": 0}
fp = U.page(NM, FREG, fork.header_entries(0, fork.tip), [fork.proofs[fake.txid]])
c_unpinned = U.t2_case(fp, PT, require_custody_chain=True, require_writer=True, current_time=NOW)
R.check("unpinned caller: fake re-registration ADMITs (custody laundered, writer_verified)", U.run(c_unpinned), ("ADMIT", None))
d = U.t2_details(c_unpinned).details
R.check("unpinned caller: custody_broken / writer_verified", (d["custody_broken"], d["writer_verified"]), (False, True))
R.check("registration-pinned caller (spec consumers): TICKET_PROOF_INVALID",
        U.run(U.t2_case(fp, PT, require_custody_chain=True, require_writer=True, current_time=NOW, expected_registration=REG)),
        ("REFUSE", "TICKET_PROOF_INVALID"))
R.finish("CLASS III (spec-defined consumers pin registration; make expected_registration mandatory as hardening)")
