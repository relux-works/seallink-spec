"""Slice H signing helpers (test-only, deterministic) used to build counterexamples: BIP-340 and Ed25519 signing.
Self-tested in hcrypto_selftest.py (BIP-340 vector 0, RFC 8032 TEST 1/2)."""
import hashlib

import hcrypto as C


def bip340_keypair(sk):
    P = C._mul(sk, C.G1, C.P1, 0)
    return P[0].to_bytes(32, "big")


def bip340_sign(sk, msg, aux=bytes(32)):
    P = C._mul(sk, C.G1, C.P1, 0)
    d = sk if P[1] % 2 == 0 else C.N1 - sk
    t = (d ^ int.from_bytes(C.tagged("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    px = P[0].to_bytes(32, "big")
    k0 = int.from_bytes(C.tagged("BIP0340/nonce", t + px + msg), "big") % C.N1
    R = C._mul(k0, C.G1, C.P1, 0)
    k = k0 if R[1] % 2 == 0 else C.N1 - k0
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(C.tagged("BIP0340/challenge", rx + px + msg), "big") % C.N1
    return rx + ((k + e * d) % C.N1).to_bytes(32, "big")


def _enc(P):
    zi = pow(P[2], -1, C.PE)
    x, y = P[0] * zi % C.PE, P[1] * zi % C.PE
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed25519_keypair(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _enc(C._ed_mul(a, C.GE)), (a, h[32:])


def ed25519_sign(seed, msg):
    A, (a, prefix) = ed25519_keypair(seed)
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % C.LE
    R = _enc(C._ed_mul(r, C.GE))
    k = int.from_bytes(hashlib.sha512(R + A + msg).digest(), "little") % C.LE
    return R + ((r + k * a) % C.LE).to_bytes(32, "little")
