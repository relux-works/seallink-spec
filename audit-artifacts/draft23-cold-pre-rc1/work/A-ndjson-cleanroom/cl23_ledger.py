"""Clean-room ledger primitives (slice A, draft.23) from SPEC-02 §3.1/§3.2/§3.4/§5.2/§5.3/§6.3, PROFILE-artifact §3.1
(retarget) and consensus CastToBool.  No implementation code was read.
"""
import hashlib
import json

import cl23_wire as W

OPRET_REG = json.load(open("registry/opreturn-actions.json", encoding="utf-8"))
ACTIONS = {int(a["code"], 16): a for a in OPRET_REG["actions"]}


class FrameErr(Exception):
    pass


def decode_opreturn(spk):
    """SPEC-02 §5.2 outer envelope (step 1) then action decoding (steps 2-5).  Returns None for SLSC (ignored)."""
    if len(spk) >= 6 and spk[:6] == bytes.fromhex("6a05534c5343"):
        return None  # reserved sibling prefix SLSC: MUST be ignored
    # step 1: outer envelope
    if not (9 <= len(spk) <= 83):
        raise FrameErr("total length %d outside 9..83" % len(spk))
    if spk[:6] != bytes.fromhex("6a05534c4e4b"):
        raise FrameErr("not 6a05 SLNK")
    action = spk[6]
    n = spk[7]
    if not (0x01 <= n <= 0x4b):
        raise FrameErr("length prefix 0x%02x not a direct push 0x01..0x4b" % n)
    payload = spk[8:]
    if len(payload) != n or n == 0:
        raise FrameErr("push length mismatch / not reaching end of script")
    if 0x15 <= action <= 0x1f:                      # step 3: critical forward-only (do not parse internals)
        return {"action": action, "critical_scope": "forward_only"}
    if 0x20 <= action <= 0x2f:                      # step 4: advisory: standard 42B/74B v1 framing then ignore
        if len(spk) not in (42, 74) or payload[0] != 0x01:
            raise FrameErr("advisory frame not standard 42B/74B v1")
        lt = payload[33]
        if (len(spk) == 42 and lt != 0) or (len(spk) == 74 and not (1 <= lt <= 5)):
            raise FrameErr("advisory loc_type/pointer mismatch")
        out = {"action": action, "advisory": True, "version": 1, "commitment": payload[1:33].hex(), "loc_type": lt}
        if len(spk) == 74:
            out["pointer"] = payload[34:66].hex()
        return out
    if action not in ACTIONS or action == 0x06:     # step 5: reserved 0x06 / unknown
        raise FrameErr("reserved/unknown action 0x%02x" % action)
    allowed = [int(x, 16) for x in ACTIONS[action]["allowed_locators"]]
    if payload[0] != 0x01:
        raise FrameErr("version != 0x01")
    out = {"action": action, "version": 1, "commitment": payload[1:33].hex()}
    if action == 0x0b:
        if len(spk) != 50:
            raise FrameErr("0x0b length")
        out["h_c"] = int.from_bytes(payload[33:41], "little")
        lt = payload[41]
    elif action == 0x0c:
        if len(spk) != 78:
            raise FrameErr("0x0c length")
        out["reg_txid"] = payload[33:65].hex()
        out["reg_vout"] = int.from_bytes(payload[65:69], "little")
        lt = payload[69]
    elif action == 0x13:
        if len(spk) != 82:
            raise FrameErr("0x13 length")
        out["b2_reg_txid"] = payload[33:65].hex()
        out["b2_reg_vout"] = int.from_bytes(payload[65:69], "little")
        out["delay_blocks"] = int.from_bytes(payload[69:73], "little")
        lt = payload[73]
    else:
        if len(spk) not in (42, 74):
            raise FrameErr("standard frame length %d" % len(spk))
        lt = payload[33]
        if len(spk) == 74:
            out["pointer"] = payload[34:66].hex()
            if lt == 0:
                raise FrameErr("pointer with loc_type 0x00")
        elif lt != 0:
            raise FrameErr("loc_type without pointer")
    if lt not in allowed:
        raise FrameErr("loc_type 0x%02x not allowed for action 0x%02x" % (lt, action))
    out["loc_type"] = lt
    return out


# ------------------------------------------------------------------ scripts
def push(b):
    if len(b) <= 0x4b:
        return bytes([len(b)]) + b
    if len(b) <= 0xff:
        return b"\x4c" + bytes([len(b)]) + b
    return b"\x4d" + len(b).to_bytes(2, "little") + b


def op_n(n):
    return bytes([0x50 + n]) if 1 <= n <= 16 else (b"\x00" if n == 0 else None)


def scriptnum(n):
    out = bytearray()
    while n:
        out.append(n & 0xFF)
        n >>= 8
    if out and out[-1] & 0x80:
        out.append(0)
    return bytes(out)


def push_csv(D):  # SPEC-02:84 minimal CScriptNum: 1..16 -> OP_1..OP_16; D >= 17 minimal LE signed push
    if not (1 <= D <= 65535):
        raise ValueError("D range")
    if D <= 16:
        return bytes([0x50 + D])
    return push(scriptnum(D))


def clause(spec, verify=False):
    if isinstance(spec, str):
        return push(bytes.fromhex(spec)) + (b"\xad" if verify else b"\xac")
    pks = spec["pks"]
    return op_n(spec["m"]) + b"".join(push(bytes.fromhex(k)) for k in pks) + op_n(len(pks)) + (b"\xaf" if verify else b"\xae")


def hash160(b):
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


def compile_policy(sp):
    """SPEC-02 §3.1 table -> (witnessScript or None, scriptPubKey)."""
    k = sp["kind"]
    if k == "key":
        return None, b"\x00\x14" + hash160(bytes.fromhex(sp["pk"]))
    if k == "multisig":
        ws = op_n(sp["m"]) + b"".join(push(bytes.fromhex(x)) for x in sp["pks"]) + op_n(len(sp["pks"])) + b"\xae"
    else:
        t = sp["template"]
        ks = sp["keys"]
        if t in ("either_of_2", "both_of_2"):
            a, b = ks["a"], ks["b"]
            if isinstance(a, str) and isinstance(b, str):
                ws = op_n(1 if t == "either_of_2" else 2) + push(bytes.fromhex(a)) + push(bytes.fromhex(b)) + op_n(2) + b"\xae"
            elif t == "either_of_2":
                ws = b"\x63" + clause(a) + b"\x67" + clause(b) + b"\x68"
            else:
                ws = clause(a, verify=True) + clause(b)
        elif t == "arbiter_or_both":
            ws = (b"\x63" + op_n(2) + push(bytes.fromhex(ks["a"])) + push(bytes.fromhex(ks["b"])) + op_n(2) + b"\xae" + b"\x67"
                  + clause(ks["arbiter"]) + b"\x68")
        elif t == "single_use_1_of_2":
            ws = (b"\x63" + push(bytes.fromhex(ks["issuer"])) + b"\xac" + b"\x67" + push(bytes.fromhex(ks["grantee"])) + b"\xac" + b"\x68")
        elif t == "guardian_slot_pending":
            ws = (b"\x63" + clause(ks["disposer"]) + b"\x67" + b"\x63" + clause(ks["challenger"]) + b"\x67"
                  + push_csv(sp["delay_blocks"]) + b"\xb2" + b"\x75" + push(bytes.fromhex(ks["guardian"])) + b"\xac" + b"\x68" + b"\x68")
        else:
            raise ValueError("unknown template")
    return ws, b"\x00\x20" + hashlib.sha256(ws).digest()


# ------------------------------------------------------------------ CNameScript (SPEC-02 §3.2 consensus grammar)
def _getop(s, i):
    """Bitcoin GetOp: returns (opcode, data, next_i) or None on truncation."""
    if i >= len(s):
        return None
    op = s[i]
    i += 1
    if op <= 0x4b:
        n = op
    elif op == 0x4c:
        if i + 1 > len(s):
            return None
        n = s[i]
        i += 1
    elif op == 0x4d:
        if i + 2 > len(s):
            return None
        n = int.from_bytes(s[i:i + 2], "little")
        i += 2
    elif op == 0x4e:
        if i + 4 > len(s):
            return None
        n = int.from_bytes(s[i:i + 4], "little")
        i += 4
    else:
        return op, b"", i
    if i + n > len(s):
        return None
    return op, s[i:i + n], i + n


NARGS = {0x51: 1, 0x52: 3, 0x53: 2}
OPNAME = {0x51: "NAME_NEW", 0x52: "NAME_FIRSTUPDATE", 0x53: "NAME_UPDATE"}
DROPS = (0x75, 0x6d, 0x61)


def is_witness_program_or_bare_multisig(spk):
    if 4 <= len(spk) <= 42 and (spk[0] == 0x00 or 0x51 <= spk[0] <= 0x60) and 2 <= spk[1] <= 40 and len(spk) == 2 + spk[1]:
        return True
    if spk and spk[-1] == 0xae and 0x51 <= spk[0] <= 0x53:
        return True
    return False


def cnamescript_parse(s):
    """SPEC-02 §3.2 grammar <OP_NAME_*> <push>{N} (OP_DROP|OP_2DROP|OP_NOP)+ <trailing_script_pubkey>.
    Returns dict(op, args, pushes, drops, trailing) or None when the script is not a name script."""
    if not s or s[0] not in NARGS:
        return None
    if is_witness_program_or_bare_multisig(s):
        return None
    i = 1
    args, pushes = [], []
    while True:
        r = _getop(s, i)
        if r is None:
            return None
        op, data, j = r
        if op in DROPS:
            break
        if not (op <= 0x4e):
            return None
        args.append(data)
        pushes.append(s[i:j])
        i = j
    drops = []
    while i < len(s) and s[i] in DROPS:
        drops.append(s[i])
        i += 1
    if len(args) != NARGS[s[0]]:
        return None
    return {"op": OPNAME[s[0]], "args": args, "pushes": pushes, "drops": bytes(drops), "trailing": s[i:]}


def minimal_push(raw_push, data):
    if len(data) == 0:
        return raw_push == b"\x00"
    if len(data) == 1 and 1 <= data[0] <= 16:
        return raw_push == bytes([len(data)]) + data  # SPEC-02: '0x01 <byte>' for 1-byte arguments
    return raw_push == push(data)


STANDARD_DROPS = {"NAME_NEW": b"\x6d", "NAME_FIRSTUPDATE": b"\x6d\x6d", "NAME_UPDATE": b"\x6d\x75"}


def sealink_authored_check(s):
    """SPEC-02 §3.2 'SealLink-authored name outputs MUST use native SegWit v0 trailing scriptPubKeys, minimal pushes,
    and standard wallet drop forms' (+ <hash20> for NAME_NEW).  Returns a reason string or None."""
    p = cnamescript_parse(s)
    if p is None:
        return "not a CNameScript"
    t = p["trailing"]
    if not ((len(t) == 22 and t[:2] == b"\x00\x14") or (len(t) == 34 and t[:2] == b"\x00\x20")):
        return "trailing scriptPubKey not native SegWit v0 P2WPKH/P2WSH"
    if any(not minimal_push(rp, d) for rp, d in zip(p["pushes"], p["args"])):
        return "non-minimal push"
    if p["drops"] != STANDARD_DROPS[p["op"]]:
        return "non-standard drop form %s" % p["drops"].hex()
    if p["op"] == "NAME_NEW" and len(p["args"][0]) != 20:
        return "NAME_NEW hash not 20 bytes"
    return None


# ------------------------------------------------------------------ misc
def cast_to_bool(b):
    for i, x in enumerate(b):
        if x != 0:
            return not (i == len(b) - 1 and x == 0x80)
    return False


def merkle_batch_root(digests):
    ds = sorted(set(digests))
    lvl = [W.htag("seallink-merkle-leaf/1", x) for x in ds]
    while len(lvl) > 1:
        nxt = [W.htag("seallink-merkle-node/1", lvl[i] + lvl[i + 1]) for i in range(0, len(lvl) - 1, 2)]
        if len(lvl) % 2:
            nxt.append(lvl[-1])
        lvl = nxt
    return ds, lvl[0]


def merkle_proof_ok(pr, commitment):
    if len(pr["steps"]) > 16:
        return False
    cur = W.htag("seallink-merkle-leaf/1", bytes.fromhex(pr["leaf_digest"]))
    for st in pr["steps"]:
        h = bytes.fromhex(st["hash"])
        cur = W.htag("seallink-merkle-node/1", h + cur) if st["side"] == "L" else W.htag("seallink-merkle-node/1", cur + h)
    return cur.hex() == pr["root"] and pr["root"] == commitment


def compact_to_target(c):
    exp = c >> 24
    mant = c & 0x007fffff
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def target_to_compact(t):
    size = (t.bit_length() + 7) // 8
    if size <= 3:
        comp = t << (8 * (3 - size))
    else:
        comp = t >> (8 * (size - 3))
    if comp & 0x00800000:
        comp >>= 8
        size += 1
    return (size << 24) | comp


def retarget(prev_bits_hex, prev_block_time, epoch_start_time, pow_limit=(1 << 224) - 1):
    """PROFILE-artifact §3.1 (main): clamp actual_timespan to [302400, 4838400]; new = min(powLimit, old*actual//1209600)."""
    span = prev_block_time - epoch_start_time
    span = max(302400, min(4838400, span))
    new = min(pow_limit, compact_to_target(int(prev_bits_hex, 16)) * span // 1209600)
    return "%08x" % target_to_compact(new)
