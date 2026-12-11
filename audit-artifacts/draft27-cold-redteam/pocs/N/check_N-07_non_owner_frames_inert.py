#!/usr/bin/env python3
"""N-07 check (Class III) — malformed/duplicate SLNK frames on NON-owner-authored updates are inert.

Spec anchors that defeat the literal "outer envelope ALWAYS FIRST on EVERY entry" reading:
  SPEC-02:154  "Values and SLNK frames — including ... malformed ... frames ... carried on ANY non-owner-authored
               update (registrar-funded OP_NAME_FIRSTUPDATE, ownership transfers new_spk != prev_spk, or
               non-SIGHASH_ALL updates) are completely inert ... and MUST NEVER permanently brick the name".
  SPEC-02:269  "any SLNK frame placed inside a non-SIGHASH_ALL or non-owner-authored transaction is completely
               inert"; "Malformed SLNK frames ... on an owner-authored update ... act strictly forward-only".
  PROFILE:71   Tier-2: "SLNK frames are evaluated strictly when owner_authored == true".
Code: tools/seallink_verifier.py:4424 (`if not cls_u["owner_authored"]: continue`) precedes :4426
(_extract_slnk_bytes_strict); Tier-2 :17302-17305 gates frame parsing on spv_res["owner_authored"].
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv = U.H, U.sl, U.sv
R = H.Result("N-07")
BAD = "6a4c05534c4e4b0b"  # non-minimal PUSHDATA1 SLNK prefix: malformed per SPEC-02:270
DUP = "6a05534c4e4b0b"    # 7-byte truncated SLNK: malformed

OWN, OWN2 = U.kp("n07-own"), U.kp("n07-own2")
P1, P2 = U.pol_key(OWN), U.pol_key(OWN2)

# (a) registrar-funded FIRSTUPDATE carrying a malformed SLNK
ia = U.T1Issuer("n07-a", P1)
ch_a = ia.chain(mutate=lambda rec: rec["updates"][0].__setitem__("opreturn_hex", BAD), firstupdate_self_funded=False)
R.check("(a) registrar FIRSTUPDATE + malformed SLNK: issuer still resolves live (inert)", ia.resolve(ch_a)[1], None)

# (b) seller's SIGHASH_ALL transfer P1->P2 carrying a malformed SLNK, then a clean P2 self-update
ib = U.T1Issuer("n07-b", P1)
ib.add_update("xfer", 749100, {"link": {"cred": ib.role["xonly"]}}, owner_policy=P2, witness_policy=P1, opreturn_hex=BAD)
ib.add_update("p2-self", 749200, {"link": {"cred": ib.role["xonly"]}}, owner_policy=P2, witness_policy=P2)
R.check("(b) transfer + malformed SLNK: buyer resolves live (inert)", ib.resolve(ib.chain(), expected_owner_policy=P2)[1], None)

# (c) owner's own SIGHASH_SINGLE|ACP self-update completed by a third party with a malformed SLNK, then clean self-update
ic = U.T1Issuer("n07-c", P1)
ic.add_update("acp", 749100, {"link": {"cred": ic.role["xonly"]}}, sighash_bytes=[0x83], opreturn_hex=DUP)
ic.add_update("clean", 749200, {"link": {"cred": ic.role["xonly"]}})
R.check("(c) non-SIGHASH_ALL update + malformed SLNK: resolves live (inert)", ic.resolve(ic.chain())[1], None)

# control: the same malformed frame on an OWNER-AUTHORED self-update bricks forward-only (spec-mandated)
ik = U.T1Issuer("n07-k", P1)
ik.add_update("own", 749100, {"link": {"cred": ik.role["xonly"]}}, opreturn_hex=BAD)
ch_k = ik.chain()
R.check("control: owner-authored malformed SLNK -> live CHAIN_FRAME_INVALID", ik.resolve(ch_k)[1], "CHAIN_FRAME_INVALID")
R.check("control: ... but history before h_frame unaffected", ik.resolve(ch_k, at_height=749050)[1], None)
R.finish("CLASS III (defended by spec + code)")
