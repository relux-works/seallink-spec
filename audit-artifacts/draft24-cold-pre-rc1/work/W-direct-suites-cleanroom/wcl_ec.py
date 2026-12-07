"""Clean-room signature primitives. Copied verbatim from the draft.23 slice-A clean-room audit artifact cl23_ec.py (an audit PoC library, not project code); re-verified by wcl_selftest.py against BIP-340, RFC 8032 and RFC 6979 known answers.
BIP-340 (secp256k1 Schnorr), RFC 8032 Ed25519 in the SPEC-01:63 strict cofactorless non-small-order profile,
SEC1/FIPS 186 P-256 ECDSA over a pre-hashed 32-byte digest with strict low-S, OpenSSH PROTOCOL.sshsig framing
(SPEC-01:64), and compressed secp256k1 point validation.  No implementation code was read.
"""
import hashlib


def sha256(b):
    return hashlib.sha256(b).digest()


def htag(tag, msg):
    t = sha256(tag.encode())
    return sha256(t + t + msg)


# ---------------------------------------------------------------- generic short Weierstrass (affine, None = infinity)
class Curve:
    def __init__(self, p, a, b, n, gx, gy):
        self.p, self.a, self.b, self.n = p, a, b, n
        self.G = (gx, gy)

    def on_curve(self, P):
        if P is None:
            return True
        x, y = P
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def add(self, P, Q):
        p = self.p
        if P is None:
            return Q
        if Q is None:
            return P
        if P[0] == Q[0] and (P[1] + Q[1]) % p == 0:
            return None
        if P == Q:
            lam = (3 * P[0] * P[0] + self.a) * pow(2 * P[1], -1, p) % p
        else:
            lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
        x = (lam * lam - P[0] - Q[0]) % p
        return (x, (lam * (P[0] - x) - P[1]) % p)

    def mul(self, k, P):
        R = None
        while k:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R

    def decompress(self, b33):
        if len(b33) != 33 or b33[0] not in (2, 3):
            return None
        x = int.from_bytes(b33[1:], "big")
        if x >= self.p:
            return None
        y2 = (x * x * x + self.a * x + self.b) % self.p
        y = pow(y2, (self.p + 1) // 4, self.p)  # both p = 3 mod 4
        if y * y % self.p != y2:
            return None
        if (y & 1) != (b33[0] & 1):
            y = self.p - y
        return (x, y)


SECP = Curve(2 ** 256 - 2 ** 32 - 977, 0, 7,
             0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
             0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
             0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
P256 = Curve(2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1, -3,
             0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
             0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
             0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
             0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


# ---------------------------------------------------------------- BIP-340
def bip340_lift_x(x):
    p = SECP.p
    if x >= p:
        return None
    y2 = (pow(x, 3, p) + 7) % p
    y = pow(y2, (p + 1) // 4, p)
    if y * y % p != y2:
        return None
    return (x, y if y % 2 == 0 else p - y)


def bip340_valid_pk(pk_hex):
    try:
        b = bytes.fromhex(pk_hex)
    except ValueError:
        return False
    return len(b) == 32 and bip340_lift_x(int.from_bytes(b, "big")) is not None


def bip340_verify(pk_hex, msg32, sig_hex):
    try:
        pk = bytes.fromhex(pk_hex)
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if len(pk) != 32 or len(sig) != 64:
        return False
    P = bip340_lift_x(int.from_bytes(pk, "big"))
    if P is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= SECP.p or s >= SECP.n:
        return False
    e = int.from_bytes(htag("BIP0340/challenge", sig[:32] + pk + msg32), "big") % SECP.n
    R = SECP.add(SECP.mul(s, SECP.G), SECP.mul(SECP.n - e, P))
    if R is None or R[1] % 2 != 0 or R[0] != r:
        return False
    return True


def secp_compressed_valid(pk_hex):
    try:
        b = bytes.fromhex(pk_hex)
    except ValueError:
        return False
    return SECP.decompress(b) is not None


# ---------------------------------------------------------------- P-256 ECDSA (pre-hashed digest, strict low-S)
def p256_verify(pk_hex, digest32, sig_hex, low_s=True):
    try:
        pk = bytes.fromhex(pk_hex)
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    Q = P256.decompress(pk)
    if Q is None or len(sig) != 64:
        return False
    n = P256.n
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if not (1 <= r < n and 1 <= s < n):
        return False
    if low_s and s > n // 2:
        return False
    e = int.from_bytes(digest32, "big")  # SPEC-01:62: e = big_endian_uint256(digest), no double hashing
    w = pow(s, -1, n)
    X = P256.add(P256.mul(e * w % n, P256.G), P256.mul(r * w % n, Q))
    if X is None:
        return False
    return X[0] % n == r


def p256_valid_pk(pk_hex):
    try:
        return P256.decompress(bytes.fromhex(pk_hex)) is not None
    except ValueError:
        return False


# ---------------------------------------------------------------- Ed25519 (RFC 8032, strict cofactorless profile)
EP = 2 ** 255 - 19
ED_L = 2 ** 252 + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, -1, EP)) % EP
SQRT_M1 = pow(2, (EP - 1) // 4, EP)


def _ed_add(P, Q):
    (x1, y1, z1, t1), (x2, y2, z2, t2) = P, Q
    a = (y1 - x1) * (y2 - x2) % EP
    b = (y1 + x1) * (y2 + x2) % EP
    c = 2 * t1 * t2 * ED_D % EP
    d = 2 * z1 * z2 % EP
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % EP, g * h % EP, f * g % EP, e * h % EP)


def _ed_mul(k, P):
    Q = (0, 1, 1, 0)
    while k:
        if k & 1:
            Q = _ed_add(Q, P)
        P = _ed_add(P, P)
        k >>= 1
    return Q


def _ed_eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % EP == 0 and (P[1] * Q[2] - Q[1] * P[2]) % EP == 0


ED_ID = (0, 1, 1, 0)


def ed_decode(b32, canonical=True):
    """RFC 8032 §5.1.3 decoding with the SPEC-01:63 canonicality requirements (y < p, canonical sign bit)."""
    if len(b32) != 32:
        return None
    y = int.from_bytes(b32, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= EP:
        return None
    x2 = (y * y - 1) * pow(ED_D * y * y + 1, -1, EP) % EP
    if x2 == 0:
        if sign:
            return None  # x = 0 with sign bit 1 is non-canonical
        return (0, y, 1, 0)
    x = pow(x2, (EP + 3) // 8, EP)
    if (x * x - x2) % EP != 0:
        x = x * SQRT_M1 % EP
    if (x * x - x2) % EP != 0:
        return None
    if (x & 1) != sign:
        x = EP - x
    return (x, y, 1, x * y % EP)


def ed_small_order(P):
    return _ed_eq(_ed_mul(8, P), ED_ID)


ED_B = ed_decode(bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666"))


def ed25519_valid_pk(pk_hex):
    try:
        b = bytes.fromhex(pk_hex)
    except ValueError:
        return False
    A = ed_decode(b)
    return A is not None and not ed_small_order(A)


def ed25519_verify(pk_hex, msg, sig_hex, why=None):
    """SPEC-01:63 strict cofactorless PureEdDSA: canonical non-small-order A and R, 0 <= S < L, [S]B == R + [k]A."""
    try:
        pk = bytes.fromhex(pk_hex)
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if len(pk) != 32 or len(sig) != 64:
        return False
    A = ed_decode(pk)
    if A is None or ed_small_order(A):
        if why is not None:
            why.append("A invalid/small-order")
        return False
    R = ed_decode(sig[:32])
    if R is None or ed_small_order(R):
        if why is not None:
            why.append("R invalid/small-order")
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= ED_L:
        if why is not None:
            why.append("S >= L")
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % ED_L
    ok = _ed_eq(_ed_mul(S, ED_B), _ed_add(R, _ed_mul(k, A)))
    if not ok and why is not None:
        why.append("equation")
    return ok


# ---------------------------------------------------------------- SSHSIG (SPEC-01:64)
def sshstr(b):
    return len(b).to_bytes(4, "big") + b


def sshsig_preimage(digest32, namespace=b"seallink-v1"):
    return b"SSHSIG" + sshstr(namespace) + sshstr(b"") + sshstr(b"sha512") + sshstr(hashlib.sha512(digest32).digest())


def ssh_ed25519_verify(pk_hex, digest32, sig_hex, namespace=b"seallink-v1"):
    return ed25519_verify(pk_hex, sshsig_preimage(digest32, namespace), sig_hex)


def parse_sshsig_armor(armored):
    import base64
    lines = [l for l in armored.strip().splitlines() if not l.startswith("-----")]
    blob = base64.b64decode("".join(lines))
    i = 0

    def take(n):
        nonlocal i
        v = blob[i:i + n]
        i += n
        return v

    def string():
        n = int.from_bytes(take(4), "big")
        return take(n)
    magic = take(6)
    ver = int.from_bytes(take(4), "big")
    pub = string()
    ns = string()
    reserved = string()
    halg = string()
    sigblob = string()
    j = 0

    def s2(b):
        nonlocal j
        n = int.from_bytes(b[j:j + 4], "big")
        v = b[j + 4:j + 4 + n]
        j += 4 + n
        return v
    keytype = s2(pub)
    keybytes = s2(pub)
    j = 0
    sigtype = s2(sigblob)
    sigbytes = s2(sigblob)
    return {"magic": magic, "version": ver, "keytype": keytype, "pubkey": keybytes, "namespace": ns,
            "reserved": reserved, "hash_alg": halg, "sigtype": sigtype, "sig": sigbytes, "trailing": len(blob) - i}
