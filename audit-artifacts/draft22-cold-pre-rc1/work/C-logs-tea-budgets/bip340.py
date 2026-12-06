# Copied unchanged from draft.21 audit artifact E1-logs-rfc9162/bip340.py (pure-Python BIP-340 per BIP text).
"""Minimal pure-Python BIP-340 verify (and deterministic sign for PoC fixtures), per BIP-340 text.
Used by slice E1 PoCs to check 'operator-signed' conditions in vectors and to build signed fixtures."""
import hashlib

p = 2**256 - 2**32 - 977
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _tag(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()

def _add(P1, P2):
    if P1 is None: return P2
    if P2 is None: return P1
    if P1[0] == P2[0] and P1[1] != P2[1]: return None
    if P1 == P2:
        lam = (3 * P1[0] * P1[0] * pow(2 * P1[1], p - 2, p)) % p
    else:
        lam = ((P2[1] - P1[1]) * pow(P2[0] - P1[0], p - 2, p)) % p
    x3 = (lam * lam - P1[0] - P2[0]) % p
    return (x3, (lam * (P1[0] - x3) - P1[1]) % p)

def _mul(P, k):
    R = None
    while k:
        if k & 1: R = _add(R, P)
        P = _add(P, P); k >>= 1
    return R

def _lift_x(x):
    if x >= p: return None
    c = (pow(x, 3, p) + 7) % p
    y = pow(c, (p + 1) // 4, p)
    if pow(y, 2, p) != c: return None
    return (x, y if y % 2 == 0 else p - y)

def verify(pk32: bytes, msg: bytes, sig64: bytes) -> bool:
    if len(pk32) != 32 or len(sig64) != 64: return False
    P = _lift_x(int.from_bytes(pk32, 'big'))
    if P is None: return False
    r = int.from_bytes(sig64[:32], 'big'); s = int.from_bytes(sig64[32:], 'big')
    if r >= p or s >= n: return False
    e = int.from_bytes(_tag('BIP0340/challenge', sig64[:32] + pk32 + msg), 'big') % n
    R = _add(_mul(G, s), _mul(P, n - e))
    return R is not None and R[1] % 2 == 0 and R[0] == r

def pubkey(sk: int) -> bytes:
    return _mul(G, sk)[0].to_bytes(32, 'big')

def sign(sk: int, msg: bytes, aux: bytes = b'\x00' * 32) -> bytes:
    P = _mul(G, sk); d = sk if P[1] % 2 == 0 else n - sk
    t = (d ^ int.from_bytes(_tag('BIP0340/aux', aux), 'big')).to_bytes(32, 'big')
    k0 = int.from_bytes(_tag('BIP0340/nonce', t + P[0].to_bytes(32, 'big') + msg), 'big') % n
    R = _mul(G, k0); k = k0 if R[1] % 2 == 0 else n - k0
    e = int.from_bytes(_tag('BIP0340/challenge', R[0].to_bytes(32, 'big') + P[0].to_bytes(32, 'big') + msg), 'big') % n
    return R[0].to_bytes(32, 'big') + ((k + e * d) % n).to_bytes(32, 'big')
