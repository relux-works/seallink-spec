#!/usr/bin/env python3
"""N-04 check (Class III, design boundary) — owner-authored history survives an authorized transfer.

Confirms the reference does exactly what the spec mandates: frames/values written by a PREVIOUS owner
with SIGHASH_ALL self-updates stay in the registration's history after a previous-owner-authorized
SIGHASH_ALL transfer, so the buyer's live resolution is refused forever:
  (a) seller 0x15 (critical forward-only)  -> ORIGIN_STATUS_INCOMPLETE   (SPEC-02:272)
  (b) seller malformed SLNK                -> CHAIN_FRAME_INVALID        (SPEC-02:269)
  (c) seller non-JCS value '{"a": 1}'      -> NAME_VALUE_INVALID         (SPEC-03:44 "across ALL updates")
These are public, owner-authored facts visible before acquisition; custody continuity across authorized
transfers is intentional (SPEC-02:156) and SPEC-05:112 forbids selling issuer names.  Code:
tools/seallink_verifier.py:4385-4388 (historical JCS), :4427-4441 (frames, not reset by transfer).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv = U.H, U.sl, U.sv
R = H.Result("N-04")
SELLER, BUYER = U.kp("n04-seller"), U.kp("n04-buyer")
PS, PB = U.pol_key(SELLER), U.pol_key(BUYER)
PILLS = {
    "(a) 0x15 forward-only frame": ({"opreturn_hex": "6a05534c4e4b152a01" + "11" * 32 + "00" * 9}, "ORIGIN_STATUS_INCOMPLETE"),
    "(b) malformed SLNK": ({"opreturn_hex": "6a4c05534c4e4b0b"}, "CHAIN_FRAME_INVALID"),
    "(c) non-JCS owner value": ({"value": '{"a": 1}'}, "NAME_VALUE_INVALID"),
}
for label, (kw, want) in PILLS.items():
    iss = U.T1Issuer("n04-" + label[1], PS)
    pill = {"value": {"link": {"cred": iss.role["xonly"]}}}
    pill.update(kw)
    iss.add_update("pill", 749100, pill.pop("value"), **pill)
    iss.add_update("sale", 749200, {}, owner_policy=PB, witness_policy=PS)          # SIGHASH_ALL transfer
    iss.add_update("buyer-self", 749300, {}, owner_policy=PB, witness_policy=PB)    # buyer's clean self-update
    ch = iss.chain()
    R.check(f"{label}: buyer's live resolution refused", iss.resolve(ch, expected_owner_policy=PB)[1], want)
    R.check(f"{label}: history before the pill unaffected", iss.resolve(ch, at_height=749050, expected_owner_policy=PS)[1], None)
R.finish("CLASS III (spec-mandated design boundary)")
