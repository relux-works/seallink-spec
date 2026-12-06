"""Slice H clean-room pure-Python crypto per SPEC-01 §4.1 (no third-party code, no tools/ reading).

secp256k1 (BIP-340 verify, x-only lift, compressed point decode), NIST P-256 (strict low-S prehashed ECDSA,
compressed decode), Ed25519 (strict non-small-order cofactorless PureEdDSA per SPEC-01 §4.1), OpenSSH SSHSIG
103-byte preimage, X25519 canonical/low-order checks.  Variable-time; for verification of public vectors only.
"""
import hashlib

# ------------------------------------------------------------------ secp256k1
P1 = 2 ** 256 - 2 ** 32 - 977
N1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G1 = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(P, Q, p, a):
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0:
        return None
    if P == Q:
        lam = (3 * P[0] * P[0] + a) * pow(2 * P[1], -1, p) % p
    else:
        lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
    x = (lam * lam - P[0] - Q[0]) % p
    return (x, (lam * (P[0] - x) - P[1]) % p)


def _mul(k, P, p, a):
    R = None
    while k:
        if k & 1:
            R = _add(R, P, p, a)
        P = _add(P, P, p, a)
        k >>= 1
    return R


def k1_lift_x(x):
    if x >= P1:
        return None
    c = (pow(x, 3, P1) + 7) % P1
    y = pow(c, (P1 + 1) // 4, P1)
    if y * y % P1 != c:
        return None
    return (x, y if y % 2 == 0 else P1 - y)


def k1_decompress(b):
    if len(b) != 33 or b[0] not in (2, 3):
        return None
    x = int.from_bytes(b[1:], "big")
    if x >= P1:
        return None
    c = (pow(x, 3, P1) + 7) % P1
    y = pow(c, (P1 + 1) // 4, P1)
    if y * y % P1 != c:
        return None
    if y % 2 != b[0] % 2:
        y = P1 - y
    return (x, y)


def tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def bip340_verify(pk32, msg, sig64, math=True):
    if len(pk32) != 32 or len(sig64) != 64:
        return False
    P = k1_lift_x(int.from_bytes(pk32, "big"))
    if P is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= P1 or s >= N1:
        return False
    if not math:
        return True
    e = int.from_bytes(tagged("BIP0340/challenge", sig64[:32] + pk32 + msg), "big") % N1
    R = _add(_mul(s, G1, P1, 0), _mul(N1 - e, P, P1, 0), P1, 0)
    if R is None or R[1] % 2 != 0 or R[0] != r:
        return False
    return True


# ------------------------------------------------------------------ NIST P-256
P2 = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A2 = P2 - 3
B2 = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N2 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G2 = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
      0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def p256_decompress(b):
    if len(b) != 33 or b[0] not in (2, 3):
        return None
    x = int.from_bytes(b[1:], "big")
    if x >= P2:
        return None
    c = (pow(x, 3, P2) + A2 * x + B2) % P2
    y = pow(c, (P2 + 1) // 4, P2)
    if y * y % P2 != c:
        return None
    if y % 2 != b[0] % 2:
        y = P2 - y
    return (x, y)


def p256_verify_prehashed(pk33, e_bytes, sig64, low_s=True, math=True):
    Q = p256_decompress(pk33)
    if Q is None or len(sig64) != 64:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if not (1 <= r < N2 and 1 <= s < N2):
        return False
    if low_s and s > N2 // 2:
        return False
    if not math:
        return True
    e = int.from_bytes(e_bytes, "big")  # 256-bit digest, bitlen(n) == 256: no truncation
    w = pow(s, -1, N2)
    R = _add(_mul(e * w % N2, G2, P2, A2), _mul(r * w % N2, Q, P2, A2), P2, A2)
    return R is not None and R[0] % N2 == r


# ------------------------------------------------------------------ Ed25519 (RFC 8032, strict profile)
PE = 2 ** 255 - 19
LE = 2 ** 252 + 27742317777372353535851937790883648493
DE = -121665 * pow(121666, -1, PE) % PE
SQRTM1 = pow(2, (PE - 1) // 4, PE)


def _ed_add(P, Q):
    (x1, y1, z1, t1), (x2, y2, z2, t2) = P, Q
    a = (y1 - x1) * (y2 - x2) % PE
    b = (y1 + x1) * (y2 + x2) % PE
    c = t1 * 2 * DE * t2 % PE
    d = z1 * 2 * z2 % PE
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % PE, g * h % PE, f * g % PE, e * h % PE)


def _ed_mul(s, P):
    Q = (0, 1, 1, 0)
    while s:
        if s & 1:
            Q = _ed_add(Q, P)
        P = _ed_add(P, P)
        s >>= 1
    return Q


def _ed_eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % PE == 0 and (P[1] * Q[2] - Q[1] * P[2]) % PE == 0


def ed_decode(b):
    """Strictly canonical decode (y < p, canonical sign bit). Returns extended point or None."""
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= PE:
        return None
    x2 = (y * y - 1) * pow(DE * y * y + 1, -1, PE) % PE
    if x2 == 0:
        if sign:
            return None  # non-canonical sign bit for x == 0
        x = 0
    else:
        x = pow(x2, (PE + 3) // 8, PE)
        if (x * x - x2) % PE != 0:
            x = x * SQRTM1 % PE
        if (x * x - x2) % PE != 0:
            return None
        if (x & 1) != sign:
            x = PE - x
    return (x, y, 1, x * y % PE)


GE_Y = 4 * pow(5, -1, PE) % PE
GE = ed_decode(GE_Y.to_bytes(32, "little"))
IDENT = (0, 1, 1, 0)


def ed_small_order(P):
    return _ed_eq(_ed_mul(8, P), IDENT)


def ed25519_pubkey_ok(b):
    A = ed_decode(b)
    return A is not None and not ed_small_order(A)


def ed25519_verify_strict(pk32, msg, sig64, math=True):
    if len(sig64) != 64:
        return False
    A = ed_decode(pk32)
    if A is None or ed_small_order(A):
        return False
    R = ed_decode(sig64[:32])
    if R is None or ed_small_order(R):  # includes R == identity and all 8 small-order points
        return False
    S = int.from_bytes(sig64[32:], "little")
    if S >= LE:
        return False
    if not math:
        return True
    k = int.from_bytes(hashlib.sha512(sig64[:32] + pk32 + msg).digest(), "little") % LE
    return _ed_eq(_ed_mul(S, GE), _ed_add(R, _ed_mul(k, A)))


def _sshstr(b):
    return len(b).to_bytes(4, "big") + b


def sshsig_preimage(digest32, namespace=b"seallink-v1"):
    return b"SSHSIG" + _sshstr(namespace) + _sshstr(b"") + _sshstr(b"sha512") + _sshstr(hashlib.sha512(digest32).digest())


# ------------------------------------------------------------------ X25519 key checks (SPEC-01 §4.1 table)
X_LOW = {0, 1, 325606250916557431795983626356110631294008115727848805560023387167927233504,
         39382357235489614581723060781553021112529911719440698176882885853963445705823, 2 ** 255 - 20}


def x25519_key_ok(b):
    if len(b) != 32 or (b[31] & 0x80):
        return False
    u = int.from_bytes(b, "little")
    if u >= PE:
        return False
    return u not in X_LOW


def k1_xonly_ok(b):
    return len(b) == 32 and k1_lift_x(int.from_bytes(b, "big")) is not None


def k1_compressed_ok(b):
    return k1_decompress(b) is not None


def p256_compressed_ok(b):
    return p256_decompress(b) is not None


def _selftest():
    # BIP-340 official test vector 0
    pk = bytes.fromhex("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
    sig = bytes.fromhex("E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0")
    assert bip340_verify(pk, bytes(32), sig)
    assert not bip340_verify(pk, b"\x01" * 32, sig)
    # RFC 8032 test 1
    pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert ed25519_verify_strict(pk, b"", sig)
    assert not ed25519_verify_strict(pk, b"x", sig)
    return True


_selftest()
