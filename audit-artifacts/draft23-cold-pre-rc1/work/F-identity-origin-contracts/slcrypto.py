"""(copied read-only from the draft.21 audit E3 slice; clean-room helper)"""
"""Minimal pure-Python helpers written from the normative corpus only (SPEC-01 §3/§7, SL-WIRE-011):
Restricted JCS for ASCII/integer documents, BIP-340 tagged hash, object_id, signing digest, BIP-340 verify."""
import hashlib, json

def jcs(obj) -> bytes:
    # Restricted JCS (RFC 8785) for documents with integer numbers only (SealLink forbids floats).
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def h_tag(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode('ascii'))
    return sha256(t + t + msg)

def object_id(payload) -> str:
    return sha256(jcs(payload)).hex()

def signing_digest(payload) -> bytes:
    return h_tag(payload['type'], jcs(payload))

# --- BIP-340 verification (reference algorithm, pure Python) ---
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    if p1[0] == p2[0] and p1[1] != p2[1]: return None
    if p1 == p2:
        lam = (3 * p1[0] * p1[0] * pow(2 * p1[1], P - 2, P)) % P
    else:
        lam = ((p2[1] - p1[1]) * pow(p2[0] - p1[0], P - 2, P)) % P
    x3 = (lam * lam - p1[0] - p2[0]) % P
    return (x3, (lam * (p1[0] - x3) - p1[1]) % P)

def _mul(p, n):
    r = None
    while n:
        if n & 1: r = _add(r, p)
        p = _add(p, p); n >>= 1
    return r

def _lift_x(x):
    if x >= P: return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if pow(y, 2, P) != y_sq: return None
    return (x, y if y % 2 == 0 else P - y)

def bip340_verify(pk_hex: str, msg32: bytes, sig_hex: str) -> bool:
    pk = bytes.fromhex(pk_hex); sig = bytes.fromhex(sig_hex)
    if len(pk) != 32 or len(sig) != 64: return False
    Pp = _lift_x(int.from_bytes(pk, 'big'))
    r = int.from_bytes(sig[:32], 'big'); s = int.from_bytes(sig[32:], 'big')
    if Pp is None or r >= P or s >= N: return False
    e = int.from_bytes(h_tag('BIP0340/challenge', sig[:32] + pk + msg32), 'big') % N
    R = _add(_mul(G, s), _mul(Pp, N - e))
    if R is None or R[1] % 2 != 0 or R[0] != r: return False
    return True

def verify_signature_set(env) -> bool:
    """SL-WIRE-013 self-consistency for a BIP-340 ThresholdPolicy envelope {payload, signatures{policy{m,pks},sigs[]}}."""
    pol = env['signatures']['policy']; sigs = env['signatures']['sigs']
    d = signing_digest(env['payload'])
    ok = 0
    for s in sigs:
        if s['pk'] not in pol['pks']: return False
        if not bip340_verify(s['pk'], d, s['sig']): return False
        ok += 1
    return ok >= pol['m']

def load_cases(ids, path='vectors/security-conformance.json'):
    """Parse the 75 MB suite ONCE and return {id: case} for the requested ids."""
    doc = json.load(open(path, encoding='utf-8'))
    want = set(ids)
    return {c['id']: c for c in doc['cases'] if c['id'] in want}

def bip340_pubkey(sk: int) -> str:
    return _mul(G, sk)[0].to_bytes(32, 'big').hex()

def bip340_sign(sk: int, msg32: bytes, aux: bytes = bytes(32)) -> str:
    """BIP-340 reference signing (used only to build constructed scenarios for PoCs)."""
    Pp = _mul(G, sk)
    d = sk if Pp[1] % 2 == 0 else N - sk
    t = (d ^ int.from_bytes(h_tag('BIP0340/aux', aux), 'big')).to_bytes(32, 'big')
    pk = Pp[0].to_bytes(32, 'big')
    k0 = int.from_bytes(h_tag('BIP0340/nonce', t + pk + msg32), 'big') % N
    R = _mul(G, k0)
    k = k0 if R[1] % 2 == 0 else N - k0
    rb = R[0].to_bytes(32, 'big')
    e = int.from_bytes(h_tag('BIP0340/challenge', rb + pk + msg32), 'big') % N
    return (rb + ((k + e * d) % N).to_bytes(32, 'big')).hex()
