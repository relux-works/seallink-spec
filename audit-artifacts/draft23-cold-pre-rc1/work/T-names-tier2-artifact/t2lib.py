#!/usr/bin/env python3
"""Clean-room primitives for slice T (names / Tier-2 / artifact).

Written ONLY from the normative corpus (SPEC-02 §3, PROFILE-artifact-v1 §3/§3.1/§3.2) plus
public Bitcoin/Namecoin consensus algorithms (BIP-66, BIP-141, BIP-143, secp256k1 ECDSA).
No code from tools/ is read or imported.  Pure Python, deterministic, offline.
"""
import hashlib, json, struct

# ----------------------------------------------------------------------------- hashes
def sha256(b): return hashlib.sha256(b).digest()
def sha256d(b): return sha256(sha256(b))
def ripemd160(b):
    try:
        return hashlib.new("ripemd160", b).digest()
    except Exception:  # pragma: no cover - pure python fallback
        return _rmd160(b)
def hash160(b): return ripemd160(sha256(b))

def _rmd160(msg):  # compact pure-python RIPEMD-160 (fallback only)
    r1 = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13]
    r2 = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11]
    s1 = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6]
    s2 = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11]
    K1 = [0x00000000,0x5A827999,0x6ED9EBA1,0x8F1BBCDC,0xA953FD4E]; K2 = [0x50A28BE6,0x5C4DD124,0x6D703EF3,0x7A6D76E9,0x00000000]
    f = [lambda x,y,z: x^y^z, lambda x,y,z: (x&y)|(~x&z), lambda x,y,z: (x|~y)^z, lambda x,y,z: (x&z)|(y&~z), lambda x,y,z: x^(y|~z)]
    rol = lambda x,n: ((x<<n)|(x>>(32-n))) & 0xffffffff
    h = [0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0]
    ml = len(msg)*8; msg = msg + b"\x80" + b"\x00"*((55-len(msg))%64) + struct.pack("<Q", ml)
    for i in range(0, len(msg), 64):
        X = struct.unpack("<16I", msg[i:i+64]); al,bl,cl,dl,el = h; ar,br,cr,dr,er = h
        for j in range(80):
            rd = j//16
            t = rol((al + (f[rd](bl,cl,dl) & 0xffffffff) + X[r1[j]] + K1[rd]) & 0xffffffff, s1[j]) + el & 0xffffffff
            al,el,dl,cl,bl = el,dl,rol(cl,10),bl,t
            t = rol((ar + (f[4-rd](br,cr,dr) & 0xffffffff) + X[r2[j]] + K2[rd]) & 0xffffffff, s2[j]) + er & 0xffffffff
            ar,er,dr,cr,br = er,dr,rol(cr,10),br,t
        t = (h[1]+cl+dr) & 0xffffffff; h[1] = (h[2]+dl+er) & 0xffffffff; h[2] = (h[3]+el+ar) & 0xffffffff
        h[3] = (h[4]+al+br) & 0xffffffff; h[4] = (h[0]+bl+cr) & 0xffffffff; h[0] = t
    return struct.pack("<5I", *h)

# ----------------------------------------------------------------------------- tx parsing
class ParseError(Exception):
    pass

def read_varint(b, i):
    if i >= len(b): raise ParseError("varint eof")
    n = b[i]
    if n < 0xfd: return n, i+1
    if n == 0xfd:
        if i+3 > len(b): raise ParseError("varint eof")
        return struct.unpack_from("<H", b, i+1)[0], i+3
    if n == 0xfe:
        if i+5 > len(b): raise ParseError("varint eof")
        return struct.unpack_from("<I", b, i+1)[0], i+5
    if i+9 > len(b): raise ParseError("varint eof")
    return struct.unpack_from("<Q", b, i+1)[0], i+9

def ser_varint(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff: return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)

def _take(b, i, n):
    if i + n > len(b): raise ParseError("eof")
    return b[i:i+n], i+n

def parse_tx(raw):
    """Parse a Bitcoin/Namecoin tx.  Returns dict with version, segwit, vin, vout, locktime,
    nonwit (non-witness serialization), full (raw), txid/wtxid (display hex)."""
    i = 0
    ver_b, i = _take(raw, i, 4); version = struct.unpack("<I", ver_b)[0]
    segwit = False
    if i + 2 <= len(raw) and raw[i] == 0 and raw[i+1] == 1:
        segwit = True; i += 2
    nin, i = read_varint(raw, i)
    vin = []
    for _ in range(nin):
        ph, i = _take(raw, i, 32); pv, i = _take(raw, i, 4)
        sl, i = read_varint(raw, i); ss, i = _take(raw, i, sl); sq, i = _take(raw, i, 4)
        vin.append({"prev_txid": ph[::-1].hex(), "prev_vout": struct.unpack("<I", pv)[0],
                    "script_sig": ss, "sequence": struct.unpack("<I", sq)[0], "witness": []})
    nout, i = read_varint(raw, i)
    vout = []
    for _ in range(nout):
        vb, i = _take(raw, i, 8); sl, i = read_varint(raw, i); spk, i = _take(raw, i, sl)
        vout.append({"value": struct.unpack("<q", vb)[0], "spk": spk})
    if segwit:
        for k in range(nin):
            n, i = read_varint(raw, i); items = []
            for _ in range(n):
                l, i = read_varint(raw, i); it, i = _take(raw, i, l); items.append(it)
            vin[k]["witness"] = items
    lt, i = _take(raw, i, 4)
    if i != len(raw): raise ParseError("trailing bytes")
    locktime = struct.unpack("<I", lt)[0]
    nonwit = ser_tx_nonwit(version, vin, vout, locktime)
    return {"version": version, "segwit": segwit, "vin": vin, "vout": vout, "locktime": locktime,
            "nonwit": nonwit, "full": raw, "txid": sha256d(nonwit)[::-1].hex(), "wtxid": sha256d(raw)[::-1].hex()}

def ser_tx_nonwit(version, vin, vout, locktime):
    out = struct.pack("<I", version) + ser_varint(len(vin))
    for x in vin:
        out += bytes.fromhex(x["prev_txid"])[::-1] + struct.pack("<I", x["prev_vout"]) + ser_varint(len(x["script_sig"])) + x["script_sig"] + struct.pack("<I", x["sequence"])
    out += ser_varint(len(vout))
    for o in vout:
        out += struct.pack("<q", o["value"]) + ser_varint(len(o["spk"])) + o["spk"]
    return out + struct.pack("<I", locktime)

# ----------------------------------------------------------------------------- script ops
OP_DROP, OP_2DROP, OP_NOP = 0x75, 0x6d, 0x61
OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4 = 0x4c, 0x4d, 0x4e

def get_op(s, pc):
    """Port of Bitcoin GetScriptOp: returns (ok, opcode, data, new_pc).  On failure the pc is
    advanced exactly as Bitcoin Core does (past the opcode / length bytes already consumed)."""
    if pc >= len(s): return False, None, b"", pc
    op = s[pc]; pc += 1
    data = b""
    if op <= OP_PUSHDATA4:
        if op < OP_PUSHDATA1: n = op
        elif op == OP_PUSHDATA1:
            if len(s) - pc < 1: return False, None, b"", pc
            n = s[pc]; pc += 1
        elif op == OP_PUSHDATA2:
            if len(s) - pc < 2: return False, None, b"", pc
            n = struct.unpack_from("<H", s, pc)[0]; pc += 2
        else:
            if len(s) - pc < 4: return False, None, b"", pc
            n = struct.unpack_from("<I", s, pc)[0]; pc += 4
        if len(s) - pc < n: return False, None, b"", pc
        data = s[pc:pc+n]; pc += n
    return True, op, data, pc

NAME_OPS = {0x51: "NAME_NEW", 0x52: "NAME_FIRSTUPDATE", 0x53: "NAME_UPDATE"}
NARGS = {0x51: 1, 0x52: 3, 0x53: 2}

def nc28_cnamescript(s):
    """Exact port of Namecoin Core nc28.0 CNameScript::CNameScript (src/script/names.cpp:10-65).
    Returns None if not a name op, else dict(op, args, address)."""
    ok, name_op, _, pc = get_op(s, 0)
    if not ok: return None
    args = []
    while True:
        ok, op, data, pc = get_op(s, pc)
        if not ok: return None
        if op in (OP_DROP, OP_2DROP, OP_NOP): break
        if not (0 <= op <= OP_PUSHDATA4): return None
        args.append(data)
    while op in (OP_DROP, OP_2DROP, OP_NOP):
        ok, op, _, pc = get_op(s, pc)
        if not ok: break
    pc -= 1
    if name_op not in NARGS or len(args) != NARGS[name_op]: return None
    return {"op": NAME_OPS[name_op], "args": args, "address": s[pc:]}

def spec_cnamescript(s):
    """SPEC-02 §3.2 grammar: <OP_NAME_*> <push>{N} (OP_DROP|OP_2DROP|OP_NOP)+ <trailing_script_pubkey>
    where <push> is any opcode 0x00..0x4E (incl. non-minimal) and the trailing script is the
    REMAINING byte slice after the maximal drop/NOP run (may be empty).  Also reports whether the
    pushes are minimal and whether the drop run is the standard wallet form."""
    if not s or s[0] not in NARGS: return None
    pc = 1; args = []; minimal = True; push_ops = []
    for _ in range(NARGS[s[0]]):
        ok, op, data, npc = get_op(s, pc)
        if not ok or op is None or op > OP_PUSHDATA4: return None
        if not is_minimal_push(op, data): minimal = False
        push_ops.append(op); args.append(data); pc = npc
    run = []
    while pc < len(s) and s[pc] in (OP_DROP, OP_2DROP, OP_NOP):
        run.append(s[pc]); pc += 1
    if not run: return None
    std = {0x51: [OP_2DROP], 0x52: [OP_2DROP, OP_2DROP], 0x53: [OP_2DROP, OP_DROP]}[s[0]]
    return {"op": NAME_OPS[s[0]], "args": args, "tail": s[pc:], "run": run, "minimal": minimal,
            "standard_drop": run == std}

def is_minimal_push(op, data):
    n = len(data)
    if n == 0: return op == 0x00
    if n == 1 and (1 <= data[0] <= 16 or data[0] == 0x81):
        # BIP-62 minimal would require OP_1..OP_16 / OP_1NEGATE, but those opcodes are NOT
        # CNameScript pushes (>0x4e); SPEC-02 §3.2 defines minimal as "0x01 <byte> for 1-byte".
        return op == 0x01
    if n <= 75: return op == n
    if n <= 255: return op == OP_PUSHDATA1
    if n <= 65535: return op == OP_PUSHDATA2
    return op == OP_PUSHDATA4

def classify_spk(spk):
    if len(spk) == 22 and spk[0] == 0 and spk[1] == 0x14: return "p2wpkh"
    if len(spk) == 34 and spk[0] == 0 and spk[1] == 0x20: return "p2wsh"
    return "unsupported"

# ----------------------------------------------------------------------------- secp256k1
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _inv(a, m): return pow(a, m - 2, m)
def _jadd(p, q):
    if p is None: return q
    if q is None: return p
    X1, Y1, Z1 = p; X2, Y2, Z2 = q
    Z1s, Z2s = Z1*Z1 % P, Z2*Z2 % P
    U1, U2 = X1*Z2s % P, X2*Z1s % P
    S1, S2 = Y1*Z2s*Z2 % P, Y2*Z1s*Z1 % P
    if U1 == U2:
        if S1 != S2: return None
        return _jdbl(p)
    H = (U2 - U1) % P; R = (S2 - S1) % P
    H2 = H*H % P; H3 = H*H2 % P; U1H2 = U1*H2 % P
    X3 = (R*R - H3 - 2*U1H2) % P; Y3 = (R*(U1H2 - X3) - S1*H3) % P; Z3 = H*Z1*Z2 % P
    return (X3, Y3, Z3)
def _jdbl(p):
    if p is None: return None
    X, Y, Z = p
    if Y == 0: return None
    S = 4*X*Y*Y % P; M = 3*X*X % P
    X3 = (M*M - 2*S) % P; Y3 = (M*(S - X3) - 8*Y**4) % P; Z3 = 2*Y*Z % P
    return (X3, Y3, Z3)
def _jmul(k, pt):
    r = None; q = (pt[0], pt[1], 1)
    while k:
        if k & 1: r = _jadd(r, q)
        q = _jdbl(q); k >>= 1
    return r
def _aff(p):
    if p is None: return None
    X, Y, Z = p; zi = _inv(Z, P)
    return (X*zi*zi % P, Y*zi*zi*zi % P)

def decompress(pk):
    if len(pk) != 33 or pk[0] not in (2, 3): return None
    x = int.from_bytes(pk[1:], "big")
    if x >= P: return None
    y2 = (pow(x, 3, P) + 7) % P; y = pow(y2, (P + 1)//4, P)
    if y*y % P != y2: return None
    if (y & 1) != (pk[0] & 1): y = P - y
    return (x, y)

def is_valid_der(sig):
    """BIP-66 IsValidSignatureEncoding (sig includes trailing sighash byte)."""
    if len(sig) < 9 or len(sig) > 73: return False
    if sig[0] != 0x30: return False
    if sig[1] != len(sig) - 3: return False
    lenR = sig[3]
    if 5 + lenR >= len(sig): return False
    lenS = sig[5 + lenR]
    if lenR + lenS + 7 != len(sig): return False
    if sig[2] != 0x02: return False
    if lenR == 0: return False
    if sig[4] & 0x80: return False
    if lenR > 1 and sig[4] == 0 and not (sig[5] & 0x80): return False
    if sig[lenR + 4] != 0x02: return False
    if lenS == 0: return False
    if sig[lenR + 6] & 0x80: return False
    if lenS > 1 and sig[lenR + 6] == 0 and not (sig[lenR + 7] & 0x80): return False
    return True

def der_rs(sig):
    lenR = sig[3]; r = int.from_bytes(sig[4:4+lenR], "big")
    lenS = sig[5+lenR]; s = int.from_bytes(sig[6+lenR:6+lenR+lenS], "big")
    return r, s

def ecdsa_verify(pk, msg32, sig_with_hashtype):
    """Consensus ECDSA verify (accepts high-S).  sig includes the sighash byte."""
    if not is_valid_der(sig_with_hashtype): return False
    Q = decompress(pk)
    if Q is None: return False
    r, s = der_rs(sig_with_hashtype[:-1] + b"")
    if not (1 <= r < N and 1 <= s < N): return False
    z = int.from_bytes(msg32, "big")
    w = _inv(s, N); u1 = z*w % N; u2 = r*w % N
    R = _aff(_jadd(_jmul(u1, G), _jmul(u2, Q)))
    if R is None: return False
    return R[0] % N == r

# ----------------------------------------------------------------------------- BIP-143
def bip143_sighash(tx, idx, script_code, amount, hashtype):
    base = hashtype & 0x1f; acp = bool(hashtype & 0x80)
    z32 = b"\x00" * 32
    hp = z32 if acp else sha256d(b"".join(bytes.fromhex(x["prev_txid"])[::-1] + struct.pack("<I", x["prev_vout"]) for x in tx["vin"]))
    hs = z32 if (acp or base in (2, 3)) else sha256d(b"".join(struct.pack("<I", x["sequence"]) for x in tx["vin"]))
    if base not in (2, 3):
        ho = sha256d(b"".join(struct.pack("<q", o["value"]) + ser_varint(len(o["spk"])) + o["spk"] for o in tx["vout"]))
    elif base == 3 and idx < len(tx["vout"]):
        o = tx["vout"][idx]; ho = sha256d(struct.pack("<q", o["value"]) + ser_varint(len(o["spk"])) + o["spk"])
    else:
        ho = z32
    x = tx["vin"][idx]
    pre = (struct.pack("<I", tx["version"]) + hp + hs + bytes.fromhex(x["prev_txid"])[::-1] + struct.pack("<I", x["prev_vout"])
           + ser_varint(len(script_code)) + script_code + struct.pack("<q", amount) + struct.pack("<I", x["sequence"])
           + ho + struct.pack("<I", tx["locktime"]) + struct.pack("<I", hashtype))
    return sha256d(pre)

# ----------------------------------------------------------------------------- policies
def ms_script(m, pks):
    return bytes([0x50 + m]) + b"".join(b"\x21" + bytes.fromhex(p) for p in pks) + bytes([0x50 + len(pks), 0xae])

def compile_policy(pol):
    k = pol.get("kind")
    if k == "key":
        return b"\x00\x14" + hash160(bytes.fromhex(pol["pk"]))
    if k == "multisig":
        return b"\x00\x20" + sha256(ms_script(pol["m"], pol["pks"]))
    raise ValueError("unsupported policy kind %r" % k)

def parse_ms_script(ws):
    """Parse a standard m-of-n OP_CHECKMULTISIG witnessScript with 33-byte keys."""
    if len(ws) < 3 or ws[-1] != 0xae: return None
    m = ws[0] - 0x50; n = ws[-2] - 0x50
    if not (1 <= m <= 16 and 1 <= n <= 16): return None
    body = ws[1:-2]
    if len(body) != 34 * n: return None
    pks = []
    for j in range(n):
        if body[34*j] != 0x21: return None
        pks.append(body[34*j+1:34*j+34].hex())
    if not (1 <= m <= n): return None
    return {"kind": "multisig", "m": m, "pks": pks}

# ----------------------------------------------------------------------------- headers / pow
def bits_to_target(bits):
    exp = bits >> 24; mant = bits & 0x007fffff
    if exp <= 3: t = mant >> (8 * (3 - exp))
    else: t = mant << (8 * (exp - 3))
    neg = bool(bits & 0x00800000) and mant != 0
    return -1 if neg else t

def target_to_bits(t):
    nbytes = (t.bit_length() + 7) // 8
    if nbytes <= 3: comp = t << (8 * (3 - nbytes))
    else: comp = t >> (8 * (nbytes - 3))
    if comp & 0x00800000:
        comp >>= 8; nbytes += 1
    return (nbytes << 24) | comp

def parse_header(h80):
    v, = struct.unpack_from("<I", h80, 0)
    return {"version": v, "prev": h80[4:36][::-1].hex(), "merkle_le": h80[36:68], "time": struct.unpack_from("<I", h80, 68)[0],
            "bits": struct.unpack_from("<I", h80, 72)[0], "nonce": struct.unpack_from("<I", h80, 76)[0],
            "hash_le": sha256d(h80), "hash": sha256d(h80)[::-1].hex()}

def merkle_branch_root(leaf_le, index, branch_be, dup_guard=True):
    """PROFILE-artifact-v1 §3.2 item 2.  Returns root_le or None (guard / index failure)."""
    D = len(branch_be)
    if not (0 <= index < (1 << D)): return None
    cur = leaf_le; idx = index
    for h in branch_be:
        sib = bytes.fromhex(h)[::-1]
        if idx & 1:
            if dup_guard and sib == cur: return None
            cur = sha256d(sib + cur)
        else:
            cur = sha256d(cur + sib)
        idx >>= 1
    return cur

def expected_index(nonce, chain_id, merkle_size):
    r = nonce & 0xffffffff
    r = (r * 1103515245 + 12345) & 0xffffffff
    r = (r + chain_id) & 0xffffffff
    r = (r * 1103515245 + 12345) & 0xffffffff
    return r % merkle_size

# ----------------------------------------------------------------------------- JCS (restricted)
def jcs(v):
    """RFC 8785 for the SealLink value domain (objects, arrays, strings, integers, booleans)."""
    if isinstance(v, bool): return "true" if v else "false"
    if isinstance(v, int): return str(v)
    if isinstance(v, str): return _jstr(v)
    if isinstance(v, list): return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        ks = sorted(v.keys(), key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_jstr(k) + ":" + jcs(v[k]) for k in ks) + "}"
    raise TypeError(type(v))

def _jstr(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"': out.append('\\"')
        elif ch == '\\': out.append('\\\\')
        elif ch == '\n': out.append('\\n')
        elif o < 0x20:
            out.append({8: "\\b", 9: "\\t", 12: "\\f", 13: "\\r"}.get(o, "\\u%04x" % o))
        else: out.append(ch)
    out.append('"')
    return "".join(out)
