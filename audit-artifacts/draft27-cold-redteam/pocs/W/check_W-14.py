#!/usr/bin/env python3
"""W-14 — FIDO2 authenticatorData extension CBOR and clientDataJSON edge cases (expected Class III).

End-to-end through verify_auth_challenge (fido2-eddsa, module enabled) on freshly signed nameless challenges reusing
published vector d19-mc1-svc-origin-port-65535-exact-admit. Code: tools/seallink_ref.py:1364-1490
(_cbor_consume_item: UTF-8 check on major 3, `ai == 24 and val < 32` simple-value ban, Tag 2/3 must wrap a byte
string, root must be major-5 map in _is_valid_cbor_map), :1653-1700 (_parse_fido2_client_data: duplicate members
rejected), :1530-1560 + :853-855 (origin host must satisfy RP_ID_RE — NUL / LF never match).
Spec: SPEC-01:81-84, :87-93. Residual spec gap (no exploit): numeric-equal keys are only defined across int / float /
Tag 2-3 bignums, so a Tag-4 decimal-fraction key equal to an integer key is NOT a duplicate (reference agrees).
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl = U.H, U.sl
R = H.Result("W-14")
BASE = H.case("d19-mc1-svc-origin-port-65535-exact-admit")
SEED = sl.deterministic_ed25519_seed("w14-soft-authenticator")
SVC, RP, ORIGIN = BASE["inputs"]["service_id"], BASE["inputs"]["challenge"]["payload"]["rp_id"], BASE["inputs"]["service_id"]


def run(tag: str, *, ext: bytes = b"", flags: int = 0x05, client_data: bytes | None = None, origin: str = ORIGIN) -> tuple:
    c = copy.deepcopy(BASE)
    inp = c["inputs"]
    p = copy.deepcopy(inp["challenge"]["payload"])
    nonce = U.rm._h32(tag)
    p.update({"nonce": nonce, "auth_pubkey": sl.ed25519_pubkey(SEED)})
    env = sl.sign_envelope(p, [SEED], alg="fido2-eddsa", rp_id=RP, origin=origin, fido2_flags=flags, extensions_cbor=ext)
    if client_data is not None:   # re-sign over a hand-crafted clientDataJSON
        ad = bytes.fromhex(env["signatures"]["sigs"][0]["authenticator_data_hex"])
        sig = sl.ed25519_sign(ad + sl.sha256(client_data), SEED)
        env["signatures"]["sigs"][0].update({"client_data_hex": client_data.hex(), "sig": sig})
    inp["challenge"] = env
    rec = dict(next(iter(inp["journal"]["auth_nonces"].values())))
    inp["journal"]["auth_nonces"] = {nonce: rec}
    return H.run(c)


R.check("CTRL ED=0 plain assertion", run("w14-ok"), ("ADMIT", None))
R.check("CTRL ED=1 valid map {\"x\":1}", run("w14-ok2", ext=bytes.fromhex("a1617801"), flags=0x85), ("ADMIT", None))
R.check("CTRL ED=1 empty map a0 (spec: 'one deterministic CBOR map')", run("w14-ok3", ext=b"\xa0", flags=0x85), ("ADMIT", None))
for lbl, ext in [("invalid UTF-8 text string", "a16178 62fffe"), ("two-byte simple value f8 10", "a16178f810"),
                 ("Tag 2 wrapping a text string", "a16178c2 6161"), ("root wrapped in self-describe tag 55799", "d9d9f7a1617801"),
                 ("duplicate int/float key 0 vs 0.0", "a2 00 01 f90000 01"), ("non-shortest int key", "a1180001")]:
    R.check(f"ED=1 {lbl}", run("w14-" + lbl, ext=bytes.fromhex(ext.replace(" ", "")), flags=0x85), ("REFUSE", "WIRE_SIGNATURE"))
R.check("SPEC-GAP ED=1 int key 1 + Tag-4 decimal fraction [0,1] (numerically 1) accepted",
        run("w14-tag4", ext=bytes.fromhex("a2 01 01 c48200 01 02".replace(" ", "")), flags=0x85), ("ADMIT", None))

dig = sl.signing_digest({**BASE["inputs"]["challenge"]["payload"], "nonce": U.rm._h32("w14-dup"), "auth_pubkey": sl.ed25519_pubkey(SEED)})
ch = sl.base64url_nopad(dig)
R.check("clientDataJSON duplicate 'type' member", run("w14-dup", client_data=('{"type":"webauthn.get","type":"webauthn.create","challenge":"%s","origin":"%s"}' % (ch, ORIGIN)).encode()), ("REFUSE", "WIRE_SIGNATURE"))
R.check("clientData origin with trailing LF", run("w14-lf", origin=ORIGIN + "\n"), ("REFUSE", "WIRE_SIGNATURE"))
R.check("clientData origin with NUL", run("w14-nul", origin=ORIGIN + "\u0000"), ("REFUSE", "WIRE_SIGNATURE"))

R.finish("CLASS III VERIFIED NO EXPLOIT")
