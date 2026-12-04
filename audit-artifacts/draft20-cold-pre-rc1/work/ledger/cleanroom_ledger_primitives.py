#!/usr/bin/env python3
"""Clean-room re-implementation of the SPEC-02 ledger primitives, written from the PROSE ONLY
(spec/SPEC-02 sections 3.1, 3.2, 3.4, 5.1, 5.2, 5.3 + PROFILE-artifact-v1 sections 3.1, 3.2 +
registry/opreturn-actions.json), then replayed against vectors/ledger-scripts-and-opreturn.json.

It deliberately does NOT import tools/seallink_ref.py.  Every divergence between this file and a
vector is either (a) a place where the prose is insufficient, or (b) a vector bug.

Usage: python3 -B cleanroom_ledger_primitives.py [--repo PATH]
Exit 0 and last line "CLEAN: ..." when every vector reproduces; exit 1 and "DIVERGENCE: ..." otherwise.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found")


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hash160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", sha256(b)).digest()


def h_tag(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode("ascii"))
    return sha256(t + t + msg)


# ---------------------------------------------------------------- SPEC-02 §3.1 -----------------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def on_curve(pk_hex: str) -> bool:
    if not isinstance(pk_hex, str) or len(pk_hex) != 66 or pk_hex[:2] not in ("02", "03"):
        return False
    try:
        x = int(pk_hex[2:], 16)
    except ValueError:
        return False
    if pk_hex != pk_hex.lower() or x >= P:
        return False
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    return (y * y) % P == y2


class Unsupported(Exception):
    """CHAIN_SCRIPT_UNSUPPORTED / WIRE_KEY"""


def push(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b"\x00"
    if n <= 0x4B:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    return b"\x4d" + struct.pack("<H", n) + data


def script_num(d: int) -> bytes:
    """§3.1 'Relative locktime <D>': 1..16 -> OP_1..OP_16; >= 17 minimal little-endian signed push."""
    if not (1 <= d <= 65535):
        raise Unsupported("delay out of range")
    if d <= 16:
        return bytes([0x50 + d])
    out = bytearray()
    v = d
    while v:
        out.append(v & 0xFF)
        v >>= 8
    if out[-1] & 0x80:
        out.append(0x00)
    return push(bytes(out))


def jcs(obj) -> bytes:
    # BranchKeySpec objects are {"m": int, "pks": [hex...]}; canonical JCS == sorted keys, no whitespace
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def spec_sort_key(spec) -> bytes:
    # §3.1: "a < b as lowercase hex for single keys, or canonical_JCS(a) < canonical_JCS(b) when either
    # side is a BranchKeySpec object".  The prose does not say what canonical_JCS of a bare key STRING is
    # when the other side is an object; the natural reading is the JSON string token ("\"02..\"").
    return spec.encode() if isinstance(spec, str) else jcs(spec)


def pair_ordered(a, b) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a < b
    ka = jcs(a) if not isinstance(a, str) else jcs(a)
    kb = jcs(b) if not isinstance(b, str) else jcs(b)
    return ka < kb


def spec_keys(spec) -> list[str]:
    return [spec] if isinstance(spec, str) else list(spec["pks"])


def check_spec(spec) -> None:
    if isinstance(spec, str):
        if not on_curve(spec):
            raise Unsupported("WIRE_KEY")
        return
    if not (isinstance(spec, dict) and set(spec) == {"m", "pks"}):
        raise Unsupported("bad BranchKeySpec")
    m, pks = spec["m"], spec["pks"]
    if not (2 <= len(pks) <= 5 and 1 <= m <= len(pks)):
        raise Unsupported("BranchKeySpec range")
    if any(not on_curve(p) for p in pks):
        raise Unsupported("WIRE_KEY")
    if pks != sorted(pks) or len({p[2:] for p in pks}) != len(pks):
        raise Unsupported("BranchKeySpec order / x-coords")


def clause(spec, verify: bool = False) -> bytes:
    if isinstance(spec, str):
        return push(bytes.fromhex(spec)) + (b"\xad" if verify else b"\xac")
    out = bytes([0x50 + spec["m"]])
    for p in spec["pks"]:
        out += push(bytes.fromhex(p))
    out += bytes([0x50 + len(spec["pks"])]) + (b"\xaf" if verify else b"\xae")
    return out


def distinct_x(all_keys: list[str]) -> None:
    xs = [k[2:] for k in all_keys]
    if len(set(xs)) != len(xs):
        raise Unsupported("duplicate x-coordinate")


def p2wsh(ws: bytes) -> bytes:
    return b"\x00\x20" + sha256(ws)


def compile_policy(pol: dict) -> tuple[bytes, bytes]:
    kind = pol.get("kind")
    if kind == "key":
        if not on_curve(pol["pk"]):
            raise Unsupported("WIRE_KEY")
        return b"\x00\x14" + hash160(bytes.fromhex(pol["pk"])), b""
    if kind == "multisig":
        m, pks = pol["m"], pol["pks"]
        if not (1 <= m <= len(pks) <= 15):
            raise Unsupported("multisig range")
        if any(not on_curve(p) for p in pks):
            raise Unsupported("WIRE_KEY")
        if pks != sorted(pks):
            raise Unsupported("multisig order")
        distinct_x(pks)
        ws = bytes([0x50 + m]) + b"".join(push(bytes.fromhex(p)) for p in pks) + bytes([0x50 + len(pks)]) + b"\xae"
        return p2wsh(ws), ws
    if kind != "branch":
        raise Unsupported("kind")
    t, keys = pol.get("template"), pol.get("keys", {})
    if t in ("either_of_2", "both_of_2"):
        a, b = keys["a"], keys["b"]
        check_spec(a), check_spec(b)
        distinct_x(spec_keys(a) + spec_keys(b))
        if not pair_ordered(a, b):
            raise Unsupported("pair order")
        single = isinstance(a, str) and isinstance(b, str)
        if t == "either_of_2":
            if isinstance(a, dict) and a["m"] == 2 and len(a["pks"]) == 2:
                raise Unsupported("either_of_2 a is 2-of-2 (collides with arbiter_or_both)")
            if single:
                ws = b"\x51" + push(bytes.fromhex(a)) + push(bytes.fromhex(b)) + b"\x52\xae"
            else:
                ws = b"\x63" + clause(a) + b"\x67" + clause(b) + b"\x68"
        else:
            if single:
                ws = b"\x52" + push(bytes.fromhex(a)) + push(bytes.fromhex(b)) + b"\x52\xae"
            else:
                ws = clause(a, verify=True) + clause(b)
        return p2wsh(ws), ws
    if t == "arbiter_or_both":
        a, b, arb = keys["a"], keys["b"], keys["arbiter"]
        if not (isinstance(a, str) and isinstance(b, str)):
            raise Unsupported("a,b must be single keys")
        check_spec(a), check_spec(b), check_spec(arb)
        if not a < b:
            raise Unsupported("pair order")
        distinct_x([a, b] + spec_keys(arb))
        ws = b"\x63\x52" + push(bytes.fromhex(a)) + push(bytes.fromhex(b)) + b"\x52\xae\x67" + clause(arb) + b"\x68"
        return p2wsh(ws), ws
    if t == "single_use_1_of_2":
        i, g = keys["issuer"], keys["grantee"]
        if not (isinstance(i, str) and isinstance(g, str) and on_curve(i) and on_curve(g)):
            raise Unsupported("WIRE_KEY")
        distinct_x([i, g])
        ws = b"\x63" + push(bytes.fromhex(i)) + b"\xac\x67" + push(bytes.fromhex(g)) + b"\xac\x68"
        return p2wsh(ws), ws
    if t == "guardian_slot_pending":
        d, c, g = keys["disposer"], keys["challenger"], keys["guardian"]
        check_spec(d), check_spec(c)
        if not (isinstance(g, str) and on_curve(g)):
            raise Unsupported("WIRE_KEY")
        distinct_x(spec_keys(d) + spec_keys(c) + [g])
        ws = (
            b"\x63" + clause(d) + b"\x67\x63" + clause(c) + b"\x67" + script_num(pol["delay_blocks"]) + b"\xb2\x75"
            + push(bytes.fromhex(g)) + b"\xac\x68\x68"
        )
        return p2wsh(ws), ws
    raise Unsupported("template")


# ---------------------------------------------------------------- SPEC-02 §3.2 -----------------
def read_name_push(s: bytes, pos: int) -> tuple[bytes, int]:
    """§3.2 'data-push & CNameScript strictness' (minimal direct / PUSHDATA1 / PUSHDATA2, OP_0 for empty)."""
    if pos >= len(s):
        raise Unsupported("truncated")
    op = s[pos]
    if op == 0x00:
        return b"", pos + 1
    if 0x01 <= op <= 0x4B:
        n, start = op, pos + 1
    elif op == 0x4C:
        if pos + 2 > len(s):
            raise Unsupported("truncated")
        n, start = s[pos + 1], pos + 2
        if n < 76:
            raise Unsupported("non-minimal PUSHDATA1")
    elif op == 0x4D:
        if pos + 3 > len(s):
            raise Unsupported("truncated")
        n, start = struct.unpack("<H", s[pos + 1 : pos + 3])[0], pos + 3
        if n < 256 or n > 1023:
            raise Unsupported("non-minimal PUSHDATA2 or > 1023")
    else:
        raise Unsupported("not a push")
    if start + n > len(s):
        raise Unsupported("truncated")
    return s[start : start + n], start + n


def is_segwit_v0_tail(t: bytes) -> bool:
    return (len(t) == 22 and t[:2] == b"\x00\x14") or (len(t) == 34 and t[:2] == b"\x00\x20")


def parse_name_script(s: bytes) -> dict:
    op = s[0] if s else None
    if op == 0x51:
        h, pos = read_name_push(s, 1)
        if len(h) != 20 or s[pos : pos + 1] != b"\x6d":
            raise Unsupported("NAME_NEW grammar")
        tail = s[pos + 1 :]
        out = {"op": "NAME_NEW", "hash20": h.hex()}
    elif op == 0x52:
        name, pos = read_name_push(s, 1)
        rand, pos = read_name_push(s, pos)
        value, pos = read_name_push(s, pos)
        if s[pos : pos + 2] != b"\x6d\x6d":
            raise Unsupported("FIRSTUPDATE cleanup")
        tail = s[pos + 2 :]
        out = {"op": "NAME_FIRSTUPDATE", "name": name.decode(), "rand": rand.hex(), "value": value.decode()}
    elif op == 0x53:
        name, pos = read_name_push(s, 1)
        value, pos = read_name_push(s, pos)
        if s[pos : pos + 2] != b"\x6d\x75":
            raise Unsupported("UPDATE cleanup")
        tail = s[pos + 2 :]
        out = {"op": "NAME_UPDATE", "name": name.decode(), "value": value.decode()}
    else:
        raise Unsupported("not a name op")
    if not is_segwit_v0_tail(tail):
        raise Unsupported("trailing script is not native SegWit v0")
    out["trailing_script_pubkey"] = tail.hex()
    return out


# ---------------------------------------------------------------- SPEC-02 §5.1 -----------------
def cast_to_bool(item: bytes) -> bool:
    """§5.1: 'false iff empty "" or all-zero bytes with optional final 0x80 sign byte; true otherwise'."""
    if not item:
        return False
    body, last = item[:-1], item[-1]
    return not (all(b == 0 for b in body) and last in (0x00, 0x80))


# ---------------------------------------------------------------- SPEC-02 §5.2 -----------------
class FrameInvalid(Exception):
    """CHAIN_FRAME_INVALID"""


def load_registry(repo: Path) -> dict:
    return json.loads((repo / "registry" / "opreturn-actions.json").read_text())


def encode_frame(action: int, payload: bytes) -> bytes:
    if not (1 <= len(payload) <= 75):
        raise FrameInvalid("payload length")
    return b"\x6a\x05SLNK" + bytes([action, len(payload)]) + payload


def encode_action(action: int, commitment: bytes, loc_type: int = 0, pointer: bytes = b"", **kw) -> bytes:
    if action == 0x0B:
        payload = b"\x01" + commitment + struct.pack("<Q", kw["h_c"]) + b"\x00"
    elif action == 0x0C:
        payload = b"\x01" + commitment + bytes.fromhex(kw["target_reg_txid"]) + struct.pack("<I", kw["target_reg_vout"]) + b"\x00"
    elif action == 0x13:
        payload = (
            b"\x01" + commitment + bytes.fromhex(kw["b2_reg_txid"]) + struct.pack("<I", kw["b2_reg_vout"])
            + struct.pack("<I", kw["delay_blocks"]) + b"\x00"
        )
    else:
        payload = b"\x01" + commitment + bytes([loc_type]) + pointer
    return encode_frame(action, payload)


def decode_frame(script: bytes, reg: dict) -> dict:
    """§5.2 precedence 1..5 as written."""
    # 1. outer envelope
    if not (9 <= len(script) <= 83) or script[:6] != b"\x6a\x05SLNK":
        raise FrameInvalid("outer")
    action, n = script[6], script[7]
    if not (0x01 <= n <= 0x4B) or len(script) != 8 + n:
        raise FrameInvalid("push")
    payload = script[8:]
    acts = {int(a["code"], 16): a for a in reg["actions"]}
    # 3. critical forward-only: MUST NOT parse internals
    if 0x15 <= action <= 0x1F:
        return {"action": f"0x{action:02x}", "critical_scope": "forward_only"}
    known = action in acts and acts[action]["status"] != "reserved"
    advisory = 0x20 <= action <= 0x2F
    if not known and not advisory:
        raise FrameInvalid("reserved/unknown action")
    if payload[0] != 0x01:
        raise FrameInvalid("version")
    out: dict = {"action": f"0x{action:02x}", "version": 1}
    if action == 0x0B:
        if n != 42 or payload[41] != 0x00:
            raise FrameInvalid("0x0b body")
        out.update(commitment=payload[1:33].hex(), h_c=struct.unpack("<Q", payload[33:41])[0], loc_type="0x00")
        return out
    if action == 0x0C:
        if n != 70 or payload[69] != 0x00:
            raise FrameInvalid("0x0c body")
        out.update(commitment=payload[1:33].hex(), reg_txid=payload[33:65].hex(),
                   reg_vout=struct.unpack("<I", payload[65:69])[0], loc_type="0x00")
        return out
    if action == 0x13:
        if n != 74 or payload[73] != 0x00:
            raise FrameInvalid("0x13 body")
        out.update(commitment=payload[1:33].hex(), b2_reg_txid=payload[33:65].hex(),
                   b2_reg_vout=struct.unpack("<I", payload[65:69])[0],
                   delay_blocks=struct.unpack("<I", payload[69:73])[0], loc_type="0x00")
        return out
    if n not in (34, 66):
        raise FrameInvalid("standard length")
    loc = payload[33]
    if (loc == 0x00) != (n == 34) or loc > 0x05:
        raise FrameInvalid("loc_type/length")
    if known:
        if f"0x{loc:02x}" not in acts[action]["allowed_locators"]:
            raise FrameInvalid("locator not allowed")
    out.update(commitment=payload[1:33].hex(), loc_type=f"0x{loc:02x}")
    if n == 66:
        out["pointer"] = payload[34:66].hex()
    if advisory:
        out["advisory"] = True
    return out


# ---------------------------------------------------------------- SPEC-02 §5.3 -----------------
def merkle_root(digests: list[str]) -> str:
    ds = sorted({bytes.fromhex(d) for d in digests})
    level = [h_tag("seallink-merkle-leaf/1", d) for d in ds]
    while len(level) > 1:
        nxt = [h_tag("seallink-merkle-node/1", level[i] + level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


def merkle_verify(proof: dict) -> bool:
    if len(proof["steps"]) > 16:
        return False
    cur = h_tag("seallink-merkle-leaf/1", bytes.fromhex(proof["leaf_digest"]))
    for st in proof["steps"]:
        h = bytes.fromhex(st["hash"])
        cur = h_tag("seallink-merkle-node/1", h + cur) if st["side"] == "L" else h_tag("seallink-merkle-node/1", cur + h)
    return cur.hex() == proof["root"]


# ---------------------------------------------------------------- PROFILE-artifact §3.1 --------
POW_LIMIT_MAIN = 0x00000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF


def bits_to_target(bits: int) -> int:
    e, m = bits >> 24, bits & 0x007FFFFF
    return m >> (8 * (3 - e)) if e <= 3 else m << (8 * (e - 3))


def target_to_bits(t: int) -> int:
    size = (t.bit_length() + 7) // 8
    c = (t << (8 * (3 - size))) if size <= 3 else (t >> (8 * (size - 3)))
    if c & 0x00800000:
        c >>= 8
        size += 1
    return (size << 24) | c


def retarget(prev_bits: int, prev_time: int, first_time: int) -> int:
    span = max(302400, min(4838400, prev_time - first_time))
    return target_to_bits(min(POW_LIMIT_MAIN, (bits_to_target(prev_bits) * span) // 1209600))


def ancestor_height(h: int) -> int:
    back = 2016 if ((h - 1) >= 19200 and h > 2016) else 2015
    return h - 1 - back


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a = ap.parse_args()
    repo = Path(a.repo) if a.repo else find_repo(Path(__file__).resolve().parent)
    v = json.loads((repo / "vectors" / "ledger-scripts-and-opreturn.json").read_text())
    reg = load_registry(repo)
    bad: list[str] = []
    n = 0

    for c in v["script_policies"] + v["bip68_csv_golden"]:
        n += 1
        try:
            spk, ws = compile_policy(c["policy"])
        except Unsupported as e:
            bad.append(f"script_policies#{c['id']}: clean-room refused ({e})")
            continue
        if spk.hex() != c["script_pubkey_hex"] or ws.hex() != c["witness_script_hex"]:
            bad.append(f"script_policies#{c['id']}: spk/ws mismatch")
        if "script_int_hex" in c and script_num(c["delay_blocks"]).hex() != c["script_int_hex"]:
            bad.append(f"bip68#{c['id']}: script int mismatch")
    for c in v["script_policies_negative"]:
        n += 1
        try:
            compile_policy(c["policy"])
            bad.append(f"script_policies_negative#{c['id']}: clean-room compiled")
        except Unsupported:
            pass
    for c in v["namecoin_prefix_scripts"]["positive"]:
        n += 1
        try:
            got = parse_name_script(bytes.fromhex(c["script_hex"]))
        except Unsupported as e:
            bad.append(f"prefix+#{c['id']}: refused ({e})")
            continue
        if got != c["parsed"]:
            bad.append(f"prefix+#{c['id']}: parsed mismatch {got} != {c['parsed']}")
    for c in v["namecoin_prefix_scripts"]["negative"]:
        n += 1
        try:
            parse_name_script(bytes.fromhex(c["script_hex"]))
            bad.append(f"prefix-#{c['id']}: clean-room parsed")
        except Unsupported:
            pass
    for c in v["cast_to_bool_checks"]:
        n += 1
        if cast_to_bool(bytes.fromhex(c["item_hex"])) != c["expected_bool"]:
            bad.append(f"cast_to_bool#{c['id']}")
    for c in v["opreturn_frames"] + v["opreturn_criticality"]:
        n += 1
        try:
            got = decode_frame(bytes.fromhex(c["script_hex"]), reg)
        except FrameInvalid as e:
            bad.append(f"frame#{c['id']}: refused ({e})")
            continue
        if got != c["decoded"]:
            bad.append(f"frame#{c['id']}: decoded mismatch {got} != {c['decoded']}")
        if "script_bytes" in c and len(c["script_hex"]) // 2 != c["script_bytes"]:
            bad.append(f"frame#{c['id']}: script_bytes field wrong")
        # re-encode from the decoded object
        d = c["decoded"]
        if "commitment" in d:
            act = int(d["action"], 16)
            kw = {}
            if act == 0x0B:
                kw = {"h_c": d["h_c"]}
            elif act == 0x0C:
                kw = {"target_reg_txid": d["reg_txid"], "target_reg_vout": d["reg_vout"]}
            elif act == 0x13:
                kw = {"b2_reg_txid": d["b2_reg_txid"], "b2_reg_vout": d["b2_reg_vout"], "delay_blocks": d["delay_blocks"]}
            enc = encode_action(act, bytes.fromhex(d["commitment"]), int(d["loc_type"], 16),
                                bytes.fromhex(d.get("pointer", "")), **kw)
            if enc.hex() != c["script_hex"]:
                bad.append(f"frame#{c['id']}: re-encode mismatch")
    for c in v["opreturn_negative"]:
        n += 1
        try:
            decode_frame(bytes.fromhex(c["script_hex"]), reg)
            bad.append(f"frame-#{c['id']}: clean-room decoded")
        except FrameInvalid:
            pass
    mb = v["merkle_batch_0x02"]
    n += 1
    if merkle_root(mb["unsorted_input_digests"]) != mb["merkle_root"]:
        bad.append("merkle root mismatch")
    for pr in mb["proofs"]:
        n += 1
        if not merkle_verify(pr):
            bad.append("merkle proof failed")
    n += 1
    if merkle_verify(mb["negative_tampered_proof"]):
        bad.append("tampered merkle proof verified")
    for c in v["namecoin_consensus_retargets"]["mainnet_archival"]:
        n += 1
        if ancestor_height(c["height"]) != c["ancestor_height"]:
            bad.append(f"retarget {c['height']}: ancestor height")
        got = retarget(int(c["prev_bits_hex"], 16), c["prev_block_time"], c["epoch_start_time"])
        if f"{got:08x}" != c["expected_next_bits_hex"]:
            bad.append(f"retarget {c['height']}: bits {got:08x} != {c['expected_next_bits_hex']}")

    print(f"clean-room checks executed: {n}")
    for b in bad:
        print("  DIVERGENCE:", b)
    if bad:
        print(f"DIVERGENCE: {len(bad)} of {n} ledger primitive vectors do not reproduce from the prose")
        return 1
    print(f"CLEAN: all {n} ledger primitive vectors reproduce from a prose-only implementation")
    return 0


if __name__ == "__main__":
    sys.exit(main())
