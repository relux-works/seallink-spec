#!/usr/bin/env python3
"""W-06 — point / signature encoding aliases (expected Class III).

Each alias is (a) shown to be mathematically "valid" for a lax verifier (positive model) and (b) refused by the
reference. Spec anchors: SPEC-01:62 p256 "valid compressed SEC 1 point" (SEC 1 v2 §2.3.4/§2.3.6: x must be a field
element, x < p) + strict low-S; SPEC-01:63-66 Ed25519 strict prime-order A and R, 0 <= S < L, cofactorless; SPEC-01:67
"valid secp256k1 point"; SPEC-01:243 Step 9b.3 WIRE_KEY before 9b.4.
Code: tools/seallink_ref.py:1167-1172 (`x >= _P256_P -> None`), :739-746 (`_lift_x` x < p), :936-938/:1034-1052
(prime-order A and R, S < L), :1247-1262 (`1 <= s <= n/2`).
"""
from __future__ import annotations

import copy
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, rm = U.H, U.sl, U.rm
R = H.Result("W-06")

# ---------------------------------------------------------------- P-256 x+p alias (smallest valid x on the curve)
x = next(x for x in range(1, 1000) if sl._p256_decompress("02" + f"{x:064x}") is not None)
pk_true, pk_alias = "02" + f"{x:064x}", "02" + f"{x + sl._P256_P:064x}"
R.check(f"p256 small-x point x={x} valid", sl.is_valid_p256_compressed_pubkey(pk_true), True)
R.check("p256 alias 02||(x+p) rejected (x >= p)", sl.is_valid_p256_compressed_pubkey(pk_alias), False)
R.check("raw-byte de-dup alone would NOT catch the alias (pk[1:] differ)", sl.has_distinct_canonical_device_pks("p256", [pk_true, pk_alias]), True)

fx = rm._base_invocation_fixture()
gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
sk2 = sl.deterministic_p256_privkey("w06-second")
for lbl, pks, want in [("two-seat group with alias", [pk_true, pk_alias], ("REFUSE", "WIRE_KEY")),
                       ("CTRL two distinct real keys", sorted([pk_true, sl.p256_compressed_pubkey(sk2)]), ("ADMIT", None))]:
    g = copy.deepcopy(gp)
    g["recipient"] = {"mode": "group", "threshold": {"alg": "p256", "m": 2, "pks": pks}}
    env = sl.sign_envelope(g, [rm._kp("alice-grant")["sk"]])
    R.check(f"raw_wire grant {lbl}", H.run({"runner": "raw_wire", "inputs": {"object": env, "expected_type": "seallink-grant/1"}}), want)

# ---------------------------------------------------------------- secp256k1 ScriptPolicy key 02||(x+p)
xs = next(x for x in range(1, 1000) if sl._lift_x(x) is not None)
R.check("secp256k1 02||(x+p) rejected", sl.is_valid_compressed_pubkey("02" + f"{xs + sl._P:064x}"), False)
R.check("secp256k1 02||x accepted (control)", sl.is_valid_compressed_pubkey("02" + f"{xs:064x}"), True)

# ---------------------------------------------------------------- Ed25519 mixed-order key A + T8, ground so 8 | k
seed = sl.deterministic_ed25519_seed("w06-ed")
h = hashlib.sha512(seed).digest()
a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
A = sl._ed_mul(sl._ED_B, a)
T8 = sl._ed_decode_point(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))
A2 = sl._ed_add(A, T8)
A2b = sl._ed_encode_point(A2)
R.check("T8 has order 8 (not identity, [8]T8 = O)", (sl._ed_is_identity(T8), sl._ed_is_identity(sl._ed_mul(T8, 8))), (False, True))
R.check("mixed-order A+T8 rejected as key", sl.is_valid_ed25519_pubkey(A2b.hex()), False)
r = 1234567
Rb = sl._ed_encode_point(sl._ed_mul(sl._ED_B, r))
msg, k = None, None
for i in range(256):
    m_ = f"w06-msg-{i}".encode()
    k_ = int.from_bytes(hashlib.sha512(Rb + A2b + m_).digest(), "little") % sl._ED_L
    if k_ % 8 == 0:
        msg, k = m_, k_
        break
S = (r + k * a) % sl._ED_L
sig = Rb + S.to_bytes(32, "little")
lhs, rhs = sl._ed_mul(sl._ED_B, S), sl._ed_add(sl._ed_decode_point(Rb), sl._ed_mul(A2, k))
lax_ok = sl._ed_encode_point(lhs) == sl._ed_encode_point(rhs)
R.check("LAX model: cofactorless equation holds for A+T8 when 8|k", lax_ok, True)
R.check("REF ed25519_verify rejects signature under mixed-order key", sl.ed25519_verify(msg, A2b.hex(), sig.hex()), False)

# ---------------------------------------------------------------- Ed25519 R = identity, S = k*a
Ab = sl._ed_encode_point(A)
Rid = bytes.fromhex("01" + "00" * 31)
k0 = int.from_bytes(hashlib.sha512(Rid + Ab + b"w06-rid").digest(), "little") % sl._ED_L
S0 = (k0 * a) % sl._ED_L
lax_rid = sl._ed_encode_point(sl._ed_add(sl._ed_mul(sl._ED_B, S0), sl._ed_mul(A, (sl._ED_L - k0) % sl._ED_L))) == Rid
R.check("LAX model: encode([S]B - [k]A) == R for R = O", lax_rid, True)
R.check("REF ed25519_verify rejects R = identity", sl.ed25519_verify(b"w06-rid", Ab.hex(), (Rid + S0.to_bytes(32, "little")).hex()), False)

# ---------------------------------------------------------------- p256 high-S
psk = sl.deterministic_p256_privkey("w06-p256")
ppk = sl.p256_compressed_pubkey(psk)
e = hashlib.sha256(b"w06-highs").digest()
sg = bytes.fromhex(sl.p256_sign_low_s(e, psk))
rr, ss = int.from_bytes(sg[:32], "big"), int.from_bytes(sg[32:], "big")
hi = rr.to_bytes(32, "big") + (sl._P256_N - ss).to_bytes(32, "big")
Q = sl._p256_decompress(ppk)
w = pow(sl._P256_N - ss, sl._P256_N - 2, sl._P256_N)
pt = sl._p256_point_add(sl._p256_point_mul(sl._P256_G, int.from_bytes(e, "big") * w % sl._P256_N), sl._p256_point_mul(Q, rr * w % sl._P256_N))
R.check("LAX model: high-S signature satisfies ECDSA equation", pt[0] % sl._P256_N == rr, True)
R.check("REF p256_verify_low_s rejects high-S", sl.p256_verify_low_s(e, ppk, hi.hex()), False)
R.check("REF p256_verify_low_s accepts low-S (control)", sl.p256_verify_low_s(e, ppk, sg.hex()), True)

R.finish("CLASS III VERIFIED NO EXPLOIT")
