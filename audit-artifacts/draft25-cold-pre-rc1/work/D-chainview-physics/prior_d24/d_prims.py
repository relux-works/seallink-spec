#!/usr/bin/env python3
"""Clean-room primitives for slice D (ChainView physics), written from the normative text only.

Sources: SPEC-02 §2.1 (HASH160(rand||name), >=12 blocks, 0x7100), §3.1 (ScriptPolicy compile, witness
stacks), §3.2 (CNameScript consensus grammar), §3.4 (opcodes), §5.1 (Witness Profile W, CastToBool),
§5.2 (SLNK framing); PROFILE-artifact-v1 §3 (Tier-2 raw tx / header hashing).
No tools/ imports. Pure Python (hashlib sha256 from stdlib; RIPEMD-160 implemented below and
cross-checked against hashlib when available).
"""
import hashlib, struct

# ---------------------------------------------------------------- hashes
def sha256(b): return hashlib.sha256(b).digest()
def sha256d(b): return sha256(sha256(b))

def _rmd160_pure(msg):
    # RIPEMD-160 (Dobbertin, Bosselaers, Preneel), straightforward reference implementation.
    def rol(x, n): return ((x << n) | (x >> (32 - n))) & 0xffffffff
    f = [lambda x, y, z: x ^ y ^ z,
         lambda x, y, z: (x & y) | (~x & z),
         lambda x, y, z: (x | ~y) ^ z,
         lambda x, y, z: (x & z) | (y & ~z),
         lambda x, y, z: x ^ (y | ~z)]
    K1 = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    K2 = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
    R1 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
          7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
          3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
          1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
          4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
    R2 = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
          6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
          15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
          8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
          12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
    S1 = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
          7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
          11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
          11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
          9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
    S2 = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
          9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
          9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
          15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
          8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    ml = len(msg) * 8
    msg = msg + b"\x80" + b"\x00" * ((55 - len(msg)) % 64) + struct.pack("<Q", ml)
    for off in range(0, len(msg), 64):
        X = struct.unpack("<16I", msg[off:off + 64])
        a1, b1, c1, d1, e1 = h
        a2, b2, c2, d2, e2 = h
        for j in range(80):
            r = j // 16
            t = (rol((a1 + (f[r](b1, c1, d1) & 0xffffffff) + X[R1[j]] + K1[r]) & 0xffffffff, S1[j]) + e1) & 0xffffffff
            a1, e1, d1, c1, b1 = e1, d1, rol(c1, 10), b1, t
            t = (rol((a2 + (f[4 - r](b2, c2, d2) & 0xffffffff) + X[R2[j]] + K2[r]) & 0xffffffff, S2[j]) + e2) & 0xffffffff
            a2, e2, d2, c2, b2 = e2, d2, rol(c2, 10), b2, t
        t = (h[1] + c1 + d2) & 0xffffffff
        h[1] = (h[2] + d1 + e2) & 0xffffffff
        h[2] = (h[3] + e1 + a2) & 0xffffffff
        h[3] = (h[4] + a1 + b2) & 0xffffffff
        h[4] = (h[0] + b1 + c2) & 0xffffffff
        h[0] = t
    return struct.pack("<5I", *h)

def ripemd160(b):
    return _rmd160_pure(b)

def hash160(b): return ripemd160(sha256(b))

def selftest_hashes():
    # RIPEMD-160 test vectors (Bosselaers): "" and "abc"
    assert ripemd160(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    assert ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    assert ripemd160(b"message digest").hex() == "5d0689ef49d2fae572b881b123a85ffa21595f36"
    assert ripemd160(b"a" * 1000).hex() == hashlib.new("ripemd160", b"a" * 1000).hexdigest() if "ripemd160" in hashlib.algorithms_available else True
    for n in (0, 1, 55, 56, 63, 64, 65, 119, 120, 200):
        m = bytes((i * 7 + n) & 0xff for i in range(n))
        if "ripemd160" in hashlib.algorithms_available:
            assert ripemd160(m) == hashlib.new("ripemd160", m).digest(), n
    return True

# ---------------------------------------------------------------- script parsing
OP_0 = 0x00; OP_PUSHDATA1 = 0x4c; OP_PUSHDATA2 = 0x4d; OP_PUSHDATA4 = 0x4e
OP_1NEGATE = 0x4f
OP_IF = 0x63; OP_NOTIF = 0x64; OP_ELSE = 0x67; OP_ENDIF = 0x68
OP_DROP = 0x75; OP_2DROP = 0x6d; OP_NOP = 0x61; OP_RETURN = 0x6a
OP_CHECKSIG = 0xac; OP_CHECKSIGVERIFY = 0xad; OP_CHECKMULTISIG = 0xae; OP_CHECKMULTISIGVERIFY = 0xaf
OP_CSV = 0xb2
OP_NAME_NEW = 0x51; OP_NAME_FIRSTUPDATE = 0x52; OP_NAME_UPDATE = 0x53
NAME_OPS = {OP_NAME_NEW: "NAME_NEW", OP_NAME_FIRSTUPDATE: "NAME_FIRSTUPDATE", OP_NAME_UPDATE: "NAME_UPDATE"}
NAME_NPUSH = {OP_NAME_NEW: 1, OP_NAME_FIRSTUPDATE: 3, OP_NAME_UPDATE: 2}

class ScriptError(Exception):
    pass

def read_push(s, i):
    """Read one data push (opcode 0x00..0x4e) at index i. Return (data, next_i) or raise ScriptError."""
    if i >= len(s):
        raise ScriptError("eof")
    op = s[i]
    if op == 0x00:
        return b"", i + 1
    if 0x01 <= op <= 0x4b:
        n = op; j = i + 1
    elif op == OP_PUSHDATA1:
        if i + 2 > len(s): raise ScriptError("trunc pd1")
        n = s[i + 1]; j = i + 2
    elif op == OP_PUSHDATA2:
        if i + 3 > len(s): raise ScriptError("trunc pd2")
        n = struct.unpack("<H", s[i + 1:i + 3])[0]; j = i + 3
    elif op == OP_PUSHDATA4:
        if i + 5 > len(s): raise ScriptError("trunc pd4")
        n = struct.unpack("<I", s[i + 1:i + 5])[0]; j = i + 5
    else:
        raise ScriptError("not a push opcode %02x" % op)
    if j + n > len(s):
        raise ScriptError("trunc data")
    return s[j:j + n], j + n

def parse_cnamescript(spk):
    """Namecoin Core nc28.0 CNameScript consensus grammar (SPEC-02 §3.2 item 1):
    <OP_NAME_*> <push>{N} (OP_DROP|OP_2DROP|OP_NOP)+ <trailing_script_pubkey>
    Returns dict(op, op_name, pushes, trailing) or None when the script is not a name script."""
    if not spk or spk[0] not in NAME_OPS:
        return None
    op = spk[0]
    i = 1; pushes = []
    try:
        for _ in range(NAME_NPUSH[op]):
            d, i = read_push(spk, i)
            pushes.append(d)
    except ScriptError:
        return None
    k = i
    while k < len(spk) and spk[k] in (OP_DROP, OP_2DROP, OP_NOP):
        k += 1
    if k == i:
        return None  # zero separators -> not a name script (excludes P2A/P2TR/bare multisig)
    return {"op": op, "op_name": NAME_OPS[op], "pushes": pushes, "trailing": spk[k:], "sep": spk[i:k]}

def trailing_spk(spk):
    """Strip a consensus OP_NAME_* prefix (if any) and return the trailing scriptPubKey."""
    p = parse_cnamescript(spk)
    return p["trailing"] if p else spk

def is_p2wpkh(spk): return len(spk) == 22 and spk[0] == 0x00 and spk[1] == 0x14
def is_p2wsh(spk): return len(spk) == 34 and spk[0] == 0x00 and spk[1] == 0x20
def is_segwit_v0(spk): return is_p2wpkh(spk) or is_p2wsh(spk)
def is_opreturn(spk): return len(spk) >= 1 and spk[0] == OP_RETURN
def is_slnk(spk): return len(spk) >= 6 and spk[:6] == bytes.fromhex("6a05534c4e4b")
def is_slsc(spk): return len(spk) >= 6 and spk[:6] == bytes.fromhex("6a05534c5343")

def slnk_decode_outer(spk):
    """Outer SLNK envelope (SPEC-02 §5.2 item 1). Returns (action, payload) or None if outer framing invalid."""
    if not is_slnk(spk) or not (9 <= len(spk) <= 83):
        return None
    action = spk[6]
    n = spk[7]
    if not (0x01 <= n <= 0x4b):
        return None
    if 8 + n != len(spk):
        return None
    return action, spk[8:]

# ---------------------------------------------------------------- ScriptPolicy compile (SPEC-02 §3.1)
def push_bytes(b):
    n = len(b)
    if n == 0: return b"\x00"
    if n <= 0x4b: return bytes([n]) + b
    if n <= 0xff: return bytes([OP_PUSHDATA1, n]) + b
    if n <= 0xffff: return bytes([OP_PUSHDATA2]) + struct.pack("<H", n) + b
    return bytes([OP_PUSHDATA4]) + struct.pack("<I", n) + b

def op_n(n):
    assert 0 <= n <= 16
    return bytes([0x00 if n == 0 else 0x50 + n])

def scriptnum_push(d):
    """Minimal CScriptNum push: 1..16 -> OP_1..OP_16, >=17 minimal LE signed push (SPEC-02 §3.1)."""
    if 1 <= d <= 16:
        return op_n(d)
    out = bytearray()
    v = d
    while v:
        out.append(v & 0xff); v >>= 8
    if out[-1] & 0x80:
        out.append(0)
    return push_bytes(bytes(out))

def _pk(h): return push_bytes(bytes.fromhex(h))

def clause(spec, verify=False):
    if isinstance(spec, str):
        return _pk(spec) + bytes([OP_CHECKSIGVERIFY if verify else OP_CHECKSIG])
    m = spec["m"]; pks = spec["pks"]
    return op_n(m) + b"".join(_pk(p) for p in pks) + op_n(len(pks)) + bytes([OP_CHECKMULTISIGVERIFY if verify else OP_CHECKMULTISIG])

def witness_script(policy):
    k = policy.get("kind")
    if k == "multisig":
        return op_n(policy["m"]) + b"".join(_pk(p) for p in policy["pks"]) + op_n(len(policy["pks"])) + bytes([OP_CHECKMULTISIG])
    if k != "branch":
        raise ValueError("no witness script for kind %r" % k)
    t = policy["template"]; keys = policy["keys"]
    if t in ("either_of_2", "both_of_2"):
        a, b = keys["a"], keys["b"]
        if isinstance(a, str) and isinstance(b, str):
            m = 1 if t == "either_of_2" else 2
            return op_n(m) + _pk(a) + _pk(b) + op_n(2) + bytes([OP_CHECKMULTISIG])
        if t == "either_of_2":
            return bytes([OP_IF]) + clause(a) + bytes([OP_ELSE]) + clause(b) + bytes([OP_ENDIF])
        return clause(a, verify=True) + clause(b)
    if t == "arbiter_or_both":
        return (bytes([OP_IF]) + op_n(2) + _pk(keys["a"]) + _pk(keys["b"]) + op_n(2) + bytes([OP_CHECKMULTISIG])
                + bytes([OP_ELSE]) + clause(keys["arbiter"]) + bytes([OP_ENDIF]))
    if t == "single_use_1_of_2":
        return (bytes([OP_IF]) + _pk(keys["issuer"]) + bytes([OP_CHECKSIG]) + bytes([OP_ELSE])
                + _pk(keys["grantee"]) + bytes([OP_CHECKSIG]) + bytes([OP_ENDIF]))
    if t == "guardian_slot_pending":
        return (bytes([OP_IF]) + clause(keys["disposer"]) + bytes([OP_ELSE, OP_IF]) + clause(keys["challenger"])
                + bytes([OP_ELSE]) + scriptnum_push(policy["delay_blocks"]) + bytes([OP_CSV, OP_DROP])
                + _pk(keys["guardian"]) + bytes([OP_CHECKSIG, OP_ENDIF, OP_ENDIF]))
    raise ValueError("unknown template %r" % t)

def compile_policy(policy):
    """Return trailing scriptPubKey bytes for a ScriptPolicy, or None if not compilable (e.g. unknown_unspent_spk)."""
    if not isinstance(policy, dict):
        return None
    k = policy.get("kind")
    try:
        if k == "key":
            return bytes([0x00, 0x14]) + hash160(bytes.fromhex(policy["pk"]))
        if k in ("multisig", "branch"):
            return bytes([0x00, 0x20]) + sha256(witness_script(policy))
    except Exception:
        return None
    return None

def policy_spk_or_hint(policy):
    """compile(policy), or spk_hex for unknown_unspent_spk / unsupported_script records."""
    if not isinstance(policy, dict):
        return None
    if policy.get("kind") in ("unknown_unspent_spk", "unsupported_script"):
        h = policy.get("spk_hex")
        return bytes.fromhex(h) if isinstance(h, str) else None
    return compile_policy(policy)

# ---------------------------------------------------------------- witness evaluation
def cast_to_bool(b):
    """Consensus CastToBool (SPEC-02 §5.1)."""
    for i, x in enumerate(b):
        if x != 0:
            if i == len(b) - 1 and x == 0x80:
                return False
            return True
    return False

def parse_ops(script):
    """Tokenize a script into [(opcode, data_or_None)]; raises ScriptError on truncation."""
    out = []; i = 0
    while i < len(script):
        op = script[i]
        if op <= OP_PUSHDATA4:
            d, i = read_push(script, i)
            out.append((op, d))
        else:
            out.append((op, None)); i += 1
    return out

def sig_positions(witness_items, ws=None, prevout_spk=None):
    """Return the witness-stack indices consumed as SIGNATURES by the executed branch.
    witness_items: list of bytes (full witness, incl. witnessScript for P2WSH).
    For P2WPKH (prevout_spk 0014..), signature is item 0.
    For P2WSH, a small symbolic interpreter executes witnessScript over witness[:-1] and records
    which stack elements are popped as signatures by OP_CHECKSIG[VERIFY]/OP_CHECKMULTISIG[VERIFY].
    Returns list of indices (in consumption order) or raises ScriptError."""
    if prevout_spk is not None and is_p2wpkh(prevout_spk):
        if len(witness_items) != 2:
            raise ScriptError("p2wpkh witness len %d" % len(witness_items))
        return [0]
    if ws is None:
        if not witness_items:
            raise ScriptError("empty witness")
        ws = witness_items[-1]
        items = witness_items[:-1]
    else:
        items = witness_items
    stack = [("w", i, b) for i, b in enumerate(items)]  # bottom..top
    def pop():
        if not stack: raise ScriptError("stack underflow")
        return stack.pop()
    sigs = []
    exec_stack = []
    for op, data in parse_ops(ws):
        executing = all(exec_stack)
        if op in (OP_IF, OP_NOTIF):
            if executing:
                v = pop()
                c = cast_to_bool(v[2])
                exec_stack.append(c if op == OP_IF else not c)
            else:
                exec_stack.append(False)
            continue
        if op == OP_ELSE:
            if not exec_stack: raise ScriptError("else without if")
            exec_stack[-1] = not exec_stack[-1]
            continue
        if op == OP_ENDIF:
            if not exec_stack: raise ScriptError("endif without if")
            exec_stack.pop(); continue
        if not executing:
            continue
        if data is not None:
            stack.append(("s", None, data)); continue
        if 0x51 <= op <= 0x60:
            stack.append(("s", None, bytes([op - 0x50]))); continue
        if op == OP_1NEGATE:
            stack.append(("s", None, b"\x81")); continue
        if op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
            pop()  # pk
            s = pop()
            if s[0] == "w": sigs.append(s[1])
            if op == OP_CHECKSIG: stack.append(("s", None, b"\x01"))
            continue
        if op in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):
            n = pop(); nk = n[2][0] if n[2] else 0
            for _ in range(nk): pop()
            m = pop(); mk = m[2][0] if m[2] else 0
            got = [pop() for _ in range(mk)]
            for s in reversed(got):
                if s[0] == "w": sigs.append(s[1])
            pop()  # NULLDUMMY
            if op == OP_CHECKMULTISIG: stack.append(("s", None, b"\x01"))
            continue
        if op == OP_CSV:
            continue
        if op == OP_DROP:
            pop(); continue
        if op == OP_2DROP:
            pop(); pop(); continue
        if op == OP_NOP:
            continue
        raise ScriptError("unsupported opcode %02x" % op)
    return sorted(sigs)

def der_strict(sig_with_hashtype):
    """BIP-66 strict DER check on sig||hashtype (structure only)."""
    sig = sig_with_hashtype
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
    if lenR > 1 and sig[4] == 0x00 and not (sig[5] & 0x80): return False
    if sig[lenR + 4] != 0x02: return False
    if lenS == 0: return False
    if sig[lenR + 6] & 0x80: return False
    if lenS > 1 and sig[lenR + 6] == 0x00 and not (sig[lenR + 7] & 0x80): return False
    return True

# ---------------------------------------------------------------- raw transaction parsing (Tier-2)
def read_varint(b, i):
    x = b[i]
    if x < 0xfd: return x, i + 1
    if x == 0xfd: return struct.unpack("<H", b[i + 1:i + 3])[0], i + 3
    if x == 0xfe: return struct.unpack("<I", b[i + 1:i + 5])[0], i + 5
    return struct.unpack("<Q", b[i + 1:i + 9])[0], i + 9

def ser_varint(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff: return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)

def parse_tx(raw):
    """Parse a serialized transaction; returns dict incl. non-witness serialization and txid/wtxid (display hex)."""
    i = 0
    version = struct.unpack("<I", raw[0:4])[0]; i = 4
    segwit = False
    if raw[i] == 0x00 and raw[i + 1] == 0x01:
        segwit = True; i += 2
    nin, i = read_varint(raw, i)
    vin = []
    for _ in range(nin):
        prev = raw[i:i + 32][::-1].hex(); i += 32
        pvout = struct.unpack("<I", raw[i:i + 4])[0]; i += 4
        sl, i = read_varint(raw, i)
        ss = raw[i:i + sl]; i += sl
        seq = struct.unpack("<I", raw[i:i + 4])[0]; i += 4
        vin.append({"prev_txid": prev, "prev_vout": pvout, "script_sig": ss, "sequence": seq, "witness": []})
    nout, i = read_varint(raw, i)
    vout = []
    for _ in range(nout):
        val = struct.unpack("<Q", raw[i:i + 8])[0]; i += 8
        sl, i = read_varint(raw, i)
        vout.append({"value": val, "spk": raw[i:i + sl]}); i += sl
    if segwit:
        for k in range(nin):
            ni, i = read_varint(raw, i)
            items = []
            for _ in range(ni):
                l, i = read_varint(raw, i)
                items.append(raw[i:i + l]); i += l
            vin[k]["witness"] = items
    locktime = struct.unpack("<I", raw[i:i + 4])[0]; i += 4
    if i != len(raw):
        raise ValueError("trailing bytes in tx: %d of %d" % (i, len(raw)))
    # non-witness serialization
    nw = bytearray(struct.pack("<I", version))
    nw += ser_varint(nin)
    for x in vin:
        nw += bytes.fromhex(x["prev_txid"])[::-1] + struct.pack("<I", x["prev_vout"]) + ser_varint(len(x["script_sig"])) + x["script_sig"] + struct.pack("<I", x["sequence"])
    nw += ser_varint(nout)
    for o in vout:
        nw += struct.pack("<Q", o["value"]) + ser_varint(len(o["spk"])) + o["spk"]
    nw += struct.pack("<I", locktime)
    nw = bytes(nw)
    return {"version": version, "segwit": segwit, "vin": vin, "vout": vout, "locktime": locktime,
            "nonwitness": nw, "txid": sha256d(nw)[::-1].hex(), "wtxid": sha256d(raw)[::-1].hex(),
            "raw_len": len(raw), "nw_len": len(nw)}

def header_hash(hdr80):
    return sha256d(hdr80)[::-1].hex()

def merkle_fold(leaf_display_hex, branch_display_hex, index):
    """Fold a txid (display hex) through a Merkle branch (display hex siblings) at position index."""
    cur = bytes.fromhex(leaf_display_hex)[::-1]
    for sib in branch_display_hex:
        s = bytes.fromhex(sib)[::-1]
        if index & 1:
            cur = sha256d(s + cur)
        else:
            cur = sha256d(cur + s)
        index >>= 1
    return cur[::-1].hex()

if __name__ == "__main__":
    selftest_hashes()
    # CNameScript goldens from SPEC-02 §3.2 shapes
    s = bytes.fromhex("5114" + "11" * 20 + "6d" + "0014" + "22" * 20)
    p = parse_cnamescript(s); assert p and p["op_name"] == "NAME_NEW" and p["trailing"].hex() == "0014" + "22" * 20
    assert parse_cnamescript(bytes.fromhex("51024e73")) is None
    assert parse_cnamescript(bytes.fromhex("5120" + "00" * 32)) is None
    assert scriptnum_push(16) == b"\x60" and scriptnum_push(17) == b"\x01\x11" and scriptnum_push(128) == b"\x02\x80\x00"
    assert scriptnum_push(32768) == b"\x03\x00\x80\x00" and scriptnum_push(65535) == b"\x03\xff\xff\x00"
    print("d_prims selftest OK")
