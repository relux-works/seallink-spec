#!/usr/bin/env python3
"""Differential evidence for the "VERIFIED — NO EXPLOIT FOUND" consensus items of the spec4-ledger audit.

Each block re-implements one Bitcoin / Namecoin Core nc28.0 rule INDEPENDENTLY from the cited upstream source text and
compares it with the unmodified reference (`tools/seallink_ref.py`) over deterministic pseudo-random + boundary inputs.
A mismatch would be a consensus divergence. Exit 0 == every comparison agreed.

  1. BIP-66 strict DER          Bitcoin Core src/script/interpreter.cpp IsValidSignatureEncoding  vs  parse_bip66_der_sig
  2. CAuxPow::getExpectedIndex  nc28.0 src/auxpow.cpp (uint64 with `% mod` after each step)      vs  auxpow_expected_index
  3. Compact nBits              arith_uint256::SetCompact / GetCompact                            vs  bits_to_target / target_to_bits
  4. Difficulty retarget        nc28.0 src/pow.cpp CalculateNextWorkRequired + nBlocksBack rule   vs  compute_namecoin_next_bits / namecoin_retarget_ancestor_height
  5. CScriptNum (CSV operand)   CScriptNum::serialize + minimal push                              vs  encode_script_int
  6. Witness program shape      CScript::IsWitnessProgram                                         vs  is_witness_program_script
  7. Raw tx parser robustness   every truncation / byte flip either parses or raises ValueError   (parse_raw_tx)
  8. CVE-2012-2459 / depth      a phantom duplicate leaf position is refused                      (verify_btc_merkle_branch)
"""
from __future__ import annotations

import random
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from spv_kit import ecdsa_sign, key, merkle_branch, merkle_root, raw_tx, sl  # noqa: E402

rnd = random.Random(0x5EA11)
fails: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if not cond:
        fails.append(f"{name}: {detail}")


# ------------------------------------------------------------------ 1. BIP-66
def is_valid_signature_encoding(sig: bytes) -> bool:  # verbatim port of BIP-66 / Bitcoin Core
    if len(sig) < 9 or len(sig) > 73:
        return False
    if sig[0] != 0x30:
        return False
    if sig[1] != len(sig) - 3:
        return False
    len_r = sig[3]
    if 5 + len_r >= len(sig):
        return False
    len_s = sig[5 + len_r]
    if len_r + len_s + 7 != len(sig):
        return False
    if sig[2] != 0x02:
        return False
    if len_r == 0:
        return False
    if sig[4] & 0x80:
        return False
    if len_r > 1 and sig[4] == 0x00 and not (sig[5] & 0x80):
        return False
    if sig[len_r + 4] != 0x02:
        return False
    if len_s == 0:
        return False
    if sig[len_r + 6] & 0x80:
        return False
    if len_s > 1 and sig[len_r + 6] == 0x00 and not (sig[len_r + 7] & 0x80):
        return False
    return True


def der_rs(sig: bytes) -> tuple[int, int]:
    len_r = sig[3]
    r = int.from_bytes(sig[4:4 + len_r], "big")
    len_s = sig[5 + len_r]
    return r, int.from_bytes(sig[6 + len_r:6 + len_r + len_s], "big")


sk, _pk = key("parity-der")
n_der = 0
seeds = [ecdsa_sign(sl.sha256(bytes([i])), sk, ht) for i in range(40) for ht in (0x01, 0x02, 0x03, 0x81, 0x00)]
for base_sig in seeds:
    variants = [base_sig]
    for _ in range(60):
        m = bytearray(base_sig)
        op = rnd.randrange(5)
        if op == 0:
            m[rnd.randrange(len(m))] ^= 1 << rnd.randrange(8)
        elif op == 1:
            del m[rnd.randrange(len(m))]
        elif op == 2:
            m.insert(rnd.randrange(len(m) + 1), rnd.randrange(256))
        elif op == 3:
            m[1] = rnd.randrange(256)
        else:
            m[3] = rnd.randrange(80)
        variants.append(bytes(m))
    for s in variants:
        n_der += 1
        core_ok = is_valid_signature_encoding(s)
        ref = sl.parse_bip66_der_sig(s)
        if ref is not None:
            check("bip66 ref-accepts => core-accepts", core_ok, s.hex())
            check("bip66 hashtype", ref[2] == s[-1], s.hex())
        if core_ok:
            r, sv_ = der_rs(s)
            in_range = 1 <= r < sl._N and 1 <= sv_ < sl._N
            # Core's verifier fails any signature with r or s outside [1, N-1]; the reference refuses them at parse time.
            check("bip66 core-accepts & in-range => ref-accepts", (ref is not None) == in_range, s.hex())
# hand-made edge cases: 73-byte maximum, high-S, r/s == N
big = (sl._N - 1).to_bytes(32, "big")
max_sig = b"\x30\x46\x02\x21\x00" + big + b"\x02\x21\x00" + big + b"\x01"
check("bip66 73-byte high-S accepted", sl.parse_bip66_der_sig(max_sig) is not None and is_valid_signature_encoding(max_sig))
n_sig = b"\x30\x46\x02\x21\x00" + sl._N.to_bytes(32, "big") + b"\x02\x21\x00" + big + b"\x01"
check("bip66 r == N refused", sl.parse_bip66_der_sig(n_sig) is None)

# ------------------------------------------------------------------ 2. getExpectedIndex
def core_expected_index(nonce: int, chain_id: int, h: int) -> int:
    mod = 1 << h
    r = nonce & 0xFFFFFFFF
    r = (r * 1103515245 + 12345) & 0xFFFFFFFFFFFFFFFF
    r %= mod
    r += chain_id
    r = (r * 1103515245 + 12345) & 0xFFFFFFFFFFFFFFFF
    r %= mod
    return r


n_idx = 0
for h in range(0, 31):
    for nonce in [0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF] + [rnd.getrandbits(32) for _ in range(400)]:
        n_idx += 1
        check("getExpectedIndex", sl.auxpow_expected_index(nonce, 1, 1 << h) == core_expected_index(nonce, 1, h), f"h={h} nonce={nonce}")

# ------------------------------------------------------------------ 3. compact bits
M256 = (1 << 256) - 1


def core_set_compact(n: int) -> tuple[int, bool, bool]:
    size = n >> 24
    word = n & 0x007FFFFF
    val = word >> (8 * (3 - size)) if size <= 3 else (word << (8 * (size - 3))) & M256
    neg = word != 0 and (n & 0x00800000) != 0
    over = word != 0 and (size > 34 or (word > 0xFF and size > 33) or (word > 0xFFFF and size > 32))
    return val, neg, over


def core_get_compact(v: int) -> int:
    size = (v.bit_length() + 7) // 8
    comp = (v << (8 * (3 - size))) if size <= 3 else (v >> (8 * (size - 3)))
    comp &= 0xFFFFFFFF
    if comp & 0x00800000:
        comp >>= 8
        size += 1
    return comp | (size << 24)


POW_MAIN = sl.NAMECOIN_POW_LIMIT_MAIN
n_bits = 0
for nb in [0, 0x1C007FFF, 0x1D00FFFF, 0x207FFFFF, 0x01003456, 0x02008000, 0x03800000, 0x04923456, 0x1D800000, 0xFF123456] + [rnd.getrandbits(32) for _ in range(20000)]:
    n_bits += 1
    val, neg, over = core_set_compact(nb)
    core_valid = not neg and val != 0 and not over and val <= POW_MAIN      # CheckProofOfWork range test on main
    ref_t = sl.bits_to_target(nb)
    ref_valid = 1 <= ref_t <= POW_MAIN
    check("compact range verdict", core_valid == ref_valid, hex(nb))
    if core_valid:
        check("compact target value", ref_t == val, hex(nb))
for _ in range(20000):
    t = rnd.getrandbits(rnd.randrange(1, 256))
    n_bits += 1
    check("GetCompact", sl.target_to_bits(t) == core_get_compact(t), hex(t))

# ------------------------------------------------------------------ 4. retarget
def core_next_bits(last_bits: int, first_time: int, last_time: int) -> int:
    span = last_time - first_time
    ts = 14 * 24 * 60 * 60
    span = max(ts // 4, min(ts * 4, span))
    new, _, _ = core_set_compact(last_bits)
    new = (new * span) & M256
    new //= ts
    return core_get_compact(min(new, POW_MAIN))


n_rt = 0
for _ in range(20000):
    lb = core_get_compact(rnd.getrandbits(rnd.randrange(160, 225)) | 1)
    if not (1 <= sl.bits_to_target(lb) <= POW_MAIN):
        continue
    t0 = rnd.randrange(1_300_000_000, 1_900_000_000)
    t1 = t0 + rnd.choice([-5000, 0, 1, 302399, 302400, 302401, 1209600, 4838399, 4838400, 4838401, rnd.randrange(0, 6_000_000)])
    n_rt += 1
    check("retarget", sl.compute_namecoin_next_bits(lb, t0, t1, network="main") == core_next_bits(lb, t0, t1), f"{lb:08x} {t0} {t1}")
for h in list(range(2016, 2016 * 40, 2016)) + [733824]:
    last = h - 1
    back = 2016 if (last >= 19200 and last + 1 > 2016) else 2015      # nc28.0 src/pow.cpp:47-55
    n_rt += 1
    check("retarget ancestor height", sl.namecoin_retarget_ancestor_height(h, network="main") == last - back, str(h))

# ------------------------------------------------------------------ 5. CScriptNum
def core_scriptnum_push(n: int) -> bytes:
    if n == 0:
        return b"\x00"
    if 1 <= n <= 16:
        return bytes([0x50 + n])
    out = bytearray()
    a = abs(n)
    while a:
        out.append(a & 0xFF)
        a >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if n < 0 else 0x00)
    elif n < 0:
        out[-1] |= 0x80
    return bytes([len(out)]) + bytes(out)


for n in range(0, 65536):
    check("CScriptNum", sl.encode_script_int(n) == core_scriptnum_push(n), str(n))

# ------------------------------------------------------------------ 6. witness program shape
def core_is_witness_program(spk: bytes) -> bool:
    if len(spk) < 4 or len(spk) > 42:
        return False
    if spk[0] != 0x00 and not (0x51 <= spk[0] <= 0x60):
        return False
    return spk[1] + 2 == len(spk)


n_wp = 0
for first in (0x00, 0x4F, 0x50, 0x51, 0x52, 0x53, 0x60, 0x61, 0x6A):
    for plen in range(0, 80):
        for total in range(0, 48):
            if total < 2:
                continue
            spk = bytes([first, plen]) + b"\x11" * (total - 2)
            n_wp += 1
            check("IsWitnessProgram", sl.is_witness_program_script(spk) == core_is_witness_program(spk), spk.hex())

# ------------------------------------------------------------------ 7. raw tx parser robustness
wit_tx = raw_tx(0x7100, [(b"\x21" * 32, 1, b"", 0xFFFFFFFD, [b"\x30" * 71, b"\x02" * 33]), (b"\x22" * 32, 0, b"", 0xFFFFFFFF, [])],
                [(1_000_000, b"\x53" + b"\x06id/abc" + b"\x02{}" + b"\x6d\x75" + b"\x00\x14" + b"\x44" * 20), (0, b"\x6a\x05SLNK\x01")], 7)
leg_tx = raw_tx(2, [(b"\x23" * 32, 0, b"\x51", 0xFFFFFFFF, [])], [(5, b"\x51")], 0)
n_tx = 0
for tx in (wit_tx, leg_tx):
    assert sl.parse_raw_tx(tx)["full_bytes"] == tx
    muts = [tx[:i] for i in range(len(tx))] + [tx + b"\x00"]
    for _ in range(4000):
        m = bytearray(tx)
        for _ in range(rnd.randrange(1, 4)):
            m[rnd.randrange(len(m))] = rnd.randrange(256)
        muts.append(bytes(m))
    for m in muts:
        n_tx += 1
        try:
            p = sl.parse_raw_tx(m)
            check("parse_raw_tx consumed everything", p["full_bytes"] == m)
        except ValueError:
            pass
        except Exception as exc:  # noqa: BLE001 - any other exception type is a robustness bug
            check("parse_raw_tx raises only ValueError", False, f"{type(exc).__name__} on {m.hex()[:80]}")

# ------------------------------------------------------------------ 8. Merkle branch guards
leaves = [sl.dsha256(bytes([i])) for i in range(5)]          # 5 leaves -> last one duplicated at every odd level
root = merkle_root(leaves)
for i in range(5):
    check("merkle honest", sl.verify_btc_merkle_branch(leaves[i], i, merkle_branch(leaves, i), root))
phantom = merkle_branch(leaves + [leaves[4]], 5)             # index 5 is the duplicate of leaf 4, not a real tx
check("merkle CVE-2012-2459 phantom position refused", not sl.verify_btc_merkle_branch(leaves[4], 5, phantom, root))
check("merkle index beyond depth refused", not sl.verify_btc_merkle_branch(leaves[0], 8, merkle_branch(leaves, 0), root))
check("merkle wrong-depth branch refused", not sl.verify_btc_merkle_branch(leaves[0], 0, merkle_branch(leaves, 0)[:-1], root))

print(f"1. BIP-66 strict DER ............ {n_der} signatures compared")
print(f"2. getExpectedIndex ............. {n_idx} (nonce, height) pairs compared")
print(f"3. compact nBits ................ {n_bits} values compared")
print(f"4. retarget ..................... {n_rt} cases compared")
print("5. CScriptNum 0..65535 .......... 65536 values compared")
print(f"6. IsWitnessProgram ............. {n_wp} scripts compared")
print(f"7. parse_raw_tx robustness ...... {n_tx} mutations (ValueError or exact round-trip only)")
print("8. Merkle branch guards ......... 8 assertions")
print()
if fails:
    print(f"[MISMATCH] {len(fails)} disagreement(s):")
    for f in fails[:20]:
        print("   ", f)
    sys.exit(1)
print("[AGREED] no divergence between tools/seallink_ref.py and the independently re-implemented upstream rules")
sys.exit(0)
