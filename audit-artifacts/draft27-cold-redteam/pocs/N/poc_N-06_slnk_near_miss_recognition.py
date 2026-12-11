#!/usr/bin/env python3
"""N-06 — undefined "SLNK OP_RETURN output" recognizer for near-miss scripts (Class II).

Spec: SPEC-02:217/:220 give only the canonical layout `OP_RETURN PUSH5 "SLNK" <action> <PUSH_N> <payload>`;
:270 additionally says implementations must detect "non-minimal OP_PUSHDATA1/OP_PUSHDATA2/OP_PUSHDATA4 pushes
of the 5-byte SLNK<action> prefix ... as malformed SLNK frames rather than ignoring them", and that a malformed
frame on an owner-authored update is a permanent (forward-only) CHAIN_FRAME_INVALID.  Nothing defines whether
an OP_RETURN whose first push is 4 or 6 bytes beginning with "SLNK", or that carries "SLNK" after a leading
push, IS an SLNK output (=> malformed => brick) or is a foreign OP_RETURN (=> ignored).  No vector covers it.
Reference: tools/seallink_ref.py:3064-3078 is_slnk_opreturn (exactly a 5-byte first push, canonical or
PUSHDATA1/2/4); tools/seallink_verifier.py:3285-3325 (dup/zero-value), :4426-4438 (brick on owner updates).

Test: an owner-authored SIGHASH_ALL self-update of a live issuer carries one near-miss OP_RETURN; and a
second history carries a canonical 0x0b PLUS one near-miss OP_RETURN (consensus-valid; a miner can mine it).
  (1) UNMODIFIED reference: near-misses ignored -> issuer resolves live; the 0x0b is effective.
  (2) Two minimal spec-consistent recognizers dropped into the same reference pipeline -- M1 "first data push
      begins with SLNK" (the generalisation :270 suggests) and M2 "carries SLNK" -- brick the same identity
      (live CHAIN_FRAME_INVALID, permanent) and void the 0x0b (duplicate SLNK).
=> one owner-signed transaction yields opposite, permanent verdicts across conforming implementations.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv = U.H, U.sl, U.sv
R = H.Result("N-06")

OWN = U.kp("n06-own")
POL = U.pol_key(OWN)
NEAR = {
    "push6 6a06534c4e4b0b00": "6a06534c4e4b0b00",
    "push4 6a04534c4e4b0b2a": "6a04534c4e4b0b2a",
    "pushdata1-len6 6a4c06534c4e4b0b00": "6a4c06534c4e4b0b00",
}


def _first_push(script: bytes):
    if len(script) < 2 or script[0] != 0x6A:
        return None
    op = script[1]
    if 1 <= op <= 0x4B:
        return script[2:2 + op]
    if op == 0x4C and len(script) >= 3:
        return script[3:3 + script[2]]
    if op == 0x4D and len(script) >= 4:
        return script[4:4 + int.from_bytes(script[2:4], "little")]
    if op == 0x4E and len(script) >= 6:
        return script[6:6 + int.from_bytes(script[2:6], "little")]
    return None


def m1_first_push_begins_slnk(script: bytes) -> bool:
    fp = _first_push(script)
    return fp is not None and fp[:4] == sl.SLNK_MAGIC


def m2_carries_slnk(script: bytes) -> bool:
    return len(script) >= 1 and script[0] == 0x6A and sl.SLNK_MAGIC in script


def with_recognizer(fn, thunk):
    orig = sl.is_slnk_opreturn
    sl.is_slnk_opreturn = fn
    try:
        return thunk()
    finally:
        sl.is_slnk_opreturn = orig


for label, near_hex in NEAR.items():
    iss = U.T1Issuer("n06-" + label.split()[0], POL)
    iss.add_update("renew", 749500, {"link": {"cred": iss.role["xonly"]}}, opreturn_hex=near_hex)
    ch = iss.chain()
    R.check(f"{label}: UNMODIFIED reference ignores it (issuer resolves live)", iss.resolve(ch)[1], None)
    for mname, mfn in (("M1", m1_first_push_begins_slnk), ("M2", m2_carries_slnk)):
        got = with_recognizer(mfn, lambda: iss.resolve(ch)[1])
        R.check(f"{label}: spec-consistent recognizer {mname} bricks the identity", got, "CHAIN_FRAME_INVALID")

# canonical 0x0b + near-miss second OP_RETURN in the same owner-authored update (mined directly)
iss = U.T1Issuer("n06-dual", POL)
u_prev = iss.last_txid()
canon = U.opret_0x0b(iss.name, iss.reg, "cred", sv._normalize_policy(iss.role_pol), {"txid": u_prev, "vout": 0}, 749200)
upd = iss.add_update("brk", 749300, {"link": {"cred": iss.role["xonly"]}})


def _two_oprets(rec):
    u = rec["updates"][-1]
    u["opreturns"] = [
        {"script_pubkey_hex": canon, "value_sat": 0, "vout": 1},
        {"script_pubkey_hex": "6a06534c4e4b0b00", "value_sat": 0, "vout": 2},
    ]


iss.cred("forged", 749250)
ch2 = iss.chain(mutate=_two_oprets)
R.check("dual: UNMODIFIED reference applies the 0x0b (forged cred -> CRED_ISSUER_CLOSED)", H.run(iss.cred_case("forged", ch2)), ("REFUSE", "CRED_ISSUER_CLOSED"))
R.check("dual: UNMODIFIED reference resolves the issuer live", iss.resolve(ch2)[1], None)
R.check("dual: M1 treats it as a duplicate SLNK -> live brick", with_recognizer(m1_first_push_begins_slnk, lambda: iss.resolve(ch2)[1]), "CHAIN_FRAME_INVALID")
R.note("normative fix: define the recognizer (e.g. 'first data push, any push opcode, whose bytes start with 534c4e4b' "
       "=> SLNK output) and add vectors for push4/push6/PUSHDATA1-len6/leading-push shapes")
R.finish("CLASS II LOW CONFIRMED")
