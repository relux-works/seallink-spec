#!/usr/bin/env python3
"""N-08 check (Class III, documented design boundary) — a holder of the cold owner key can back-date 0x0b.

A thief (or buyer) holding the cold owner_policy key performs a SIGHASH_ALL transfer (NOT a custody break:
SPEC-02:156 keys custody on sighash/witness authorization, not key continuity) and then a self-update with
0x0b(role=cred, h_c = reg_h): every historical eternal credential anchored at >= reg_h is closed.
The spec documents this power: SPEC-05:111 (reg_h <= h_c is the only lower bound), SPEC-05:112 (owners
"MUST NEVER sell or transfer ... since the buyer inherits 0x0b break authority"), HYPOTHESES X-12(b).
Code: tools/seallink_verifier.py:4445-4473 (break collected, no lower bound other than reg_h/h_seg),
:5218-5237 (CRED_ISSUER_CLOSED).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv = U.H, U.sl, U.sv
R = H.Result("N-08")
OWN, THIEF = U.kp("n08-owner"), U.kp("n08-thief")
PO, PT = U.pol_key(OWN), U.pol_key(THIEF)


def world(with_backdate: bool):
    iss = U.T1Issuer("n08-" + ("b" if with_backdate else "n"), PO)
    iss.cred("eternal-diploma", 749500)
    xfer = iss.add_update("theft-xfer", 749600, {}, owner_policy=PT, witness_policy=PO)   # SIGHASH_ALL by stolen key
    if with_backdate:
        iss.add_update(
            "backdate", 749700, {}, owner_policy=PT, witness_policy=PT,
            opreturn_hex=U.opret_0x0b(iss.name, iss.reg, "cred", sv._normalize_policy(iss.role_pol), {"txid": xfer["txid"], "vout": 0}, iss.first_height),
        )
    return iss, iss.chain()


i0, c0 = world(False)
i1, c1 = world(True)
R.check("no back-dated 0x0b: historical eternal credential ADMIT after the theft transfer", H.run(i0.cred_case("eternal-diploma", c0)), ("ADMIT", None))
R.check("thief back-dates 0x0b(h_c=reg_h): the 2-year-old diploma -> CRED_ISSUER_CLOSED", H.run(i1.cred_case("eternal-diploma", c1)), ("REFUSE", "CRED_ISSUER_CLOSED"))
rec, err = i1.resolve(c1, expected_owner_policy=PT)
R.check("theft transfer is not a custody break (thief resolves as live owner)", (err, rec["updates"][-2]["prev_input"]["sighash_bytes"]), (None, [1]))
R.finish("CLASS III (documented owner-key root-of-trust boundary)")
