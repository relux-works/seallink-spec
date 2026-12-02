#!/usr/bin/env python3
"""Verified-clean evidence: independent clean-room re-implementation (from SPEC-05/SPEC-02 prose
only) of the 0x14 log primitives, compared against tools/seallink_ref.py and the verifier:
  * RFC 9162 checkpoints_root (C_i leaves, M nodes, empty root), peaks decomposition / right fold,
    append_rfc9162_leaf, audit-path verification, sizes 0..300 incl. 0/1/powers of two;
  * Fixed-Depth-256 SMT (key hash, MSB-first, D[h], leaf/node tags) roots and canonical proofs,
    non-membership, non-canonical sibling rejection;
  * log_id and checkpoint_state_id formulas; SLNK 0x14 frame bytes (SPEC-02 §5.2) vs encoder/decoder.
Exit 0 iff everything matches."""
from __future__ import annotations

import hashlib
import json
import os
import random
import struct
import sys


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


REPO = _repo_root()
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def H(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def T(tag: str, m: bytes) -> bytes:
    t = H(tag.encode())
    return H(t + t + m)


def leaf(i_plus_1: int, sid: bytes) -> bytes:
    return T("seallink-log-ckpt-leaf/1", struct.pack(">Q", i_plus_1) + sid)


def M(a: bytes, b: bytes) -> bytes:
    return T("seallink-log-ckpt-node/1", a + b)


EMPTY = T("seallink-log-ckpt-empty/1", b"")


def mth(ls: list[bytes]) -> bytes:
    n = len(ls)
    if n == 0:
        return EMPTY
    if n == 1:
        return ls[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return M(mth(ls[:k]), mth(ls[k:]))


def peaks(ls: list[bytes]) -> list[bytes]:
    out, pos, n = [], 0, len(ls)
    while n:
        s = 1 << (n.bit_length() - 1)
        out.append(mth(ls[pos:pos + s]))
        pos += s
        n -= s
    return out


def fold_right(ps: list[bytes]) -> bytes:
    if not ps:
        return EMPTY
    acc = ps[-1]
    for p in reversed(ps[:-1]):
        acc = M(p, acc)
    return acc


def main() -> int:
    rnd = random.Random(1801)
    bad = 0
    # RFC 9162
    for n in list(range(0, 70)) + [127, 128, 129, 255, 256, 257, 300]:
        ls = [leaf(i + 1, rnd.randbytes(32)) for i in range(n)]
        r = mth(ls)
        ps = peaks(ls)
        if len(ps) != bin(n).count("1"):
            bad += 1
        if fold_right(ps) != r or sl.rfc9162_mth(ls) != r or sl.rfc9162_root_from_peaks([p.hex() for p in ps], n) != r.hex():
            bad += 1
        if n >= 1:
            prev = ls[:-1]
            app = sl.rfc9162_append_leaf_to_peaks([p.hex() for p in peaks(prev)], n - 1, ls[-1])
            adv = sv.Tier1Verifier._advance_rfc9162_peaks([p.hex() for p in peaks(prev)], n - 1, ls[-1])
            if app != r.hex() or adv is None or [bytes.fromhex(x) for x in adv] != ps:
                bad += 1
            for idx in {0, n // 2, n - 1}:
                pr = sl.rfc9162_inclusion_proof(ls, idx)
                if not sl.rfc9162_verify_inclusion(ls[idx], idx, n, pr["hashes"], r.hex()):
                    bad += 1
                if n > 1 and sl.rfc9162_verify_inclusion(ls[idx], idx, n, pr["hashes"][:-1], r.hex()):
                    bad += 1
    print(f"RFC 9162 checkpoints_root/peaks/append/audit paths (n=0..69,127..300): mismatches={bad}")
    ok = bad == 0
    # SMT
    D = [T("seallink-smt-empty/1", b"")]
    for _ in range(256):
        D.append(T("seallink-smt-node/1", D[-1] + D[-1]))

    def bit(b: bytes, d: int) -> int:
        return (b[d // 8] >> (7 - d % 8)) & 1

    def sub(items: list[tuple[bytes, bytes]], d: int) -> bytes:
        if not items:
            return D[256 - d]
        if d == 256:
            return items[0][1]
        return T("seallink-smt-node/1", sub([x for x in items if bit(x[0], d) == 0], d + 1) + sub([x for x in items if bit(x[0], d) == 1], d + 1))

    def root(kv: dict[str, str]) -> bytes:
        return sub([(H(k.encode()), T("seallink-smt-leaf/1", H(k.encode()) + bytes.fromhex(v))) for k, v in kv.items()], 0)

    def verify(pf: dict) -> bool:
        k = H(pf["key_str"].encode())
        bm = bytes.fromhex(pf["bitmap_hex"])
        cur = T("seallink-smt-leaf/1", k + bytes.fromhex(pf["value"])) if pf["state"] == "included" else D[0]
        sibs = list(pf["siblings"])
        if len(sibs) != sum(bin(x).count("1") for x in bm):
            return False
        for h in range(1, 257):
            d = 256 - h
            if bit(bm, d):
                s = bytes.fromhex(sibs.pop(0))
                if s == D[h - 1]:
                    return False
            else:
                s = D[h - 1]
            cur = T("seallink-smt-node/1", s + cur) if bit(k, d) else T("seallink-smt-node/1", cur + s)
        return cur.hex() == pf["root"]

    sbad = 0
    if D[256].hex() != sl.SMT_EMPTY_ROOT:
        sbad += 1
    for trial in range(12):
        kv = {f"{rnd.choice(['act', 'rel', 'cred', 'target'])}:{rnd.randbytes(32).hex()}|*": rnd.randbytes(32).hex() for _ in range(trial)}
        if root(kv).hex() != sl.smt_root(kv):
            sbad += 1
        keys = list(kv) + [f"target:{rnd.randbytes(32).hex()}|*"]
        for k in keys:
            pf = sl.smt_prove(kv, k)
            if not verify(pf) or not sl.smt_verify_proof(pf):
                sbad += 1
            forged = dict(pf, state="absent")
            forged.pop("value", None)
            if k in kv and (verify(forged) or sl.smt_verify_proof(forged)):
                sbad += 1  # non-membership forgery for a present key must fail
            nc = dict(pf, bitmap_hex=(bytes([0x01]) + bytes.fromhex(pf["bitmap_hex"])[1:]).hex(), siblings=[D[0].hex()] + pf["siblings"]) if bit(bytes.fromhex(pf["bitmap_hex"]), 7) == 0 else None
            if nc is not None and sl.smt_verify_proof(nc):
                sbad += 1  # non-canonical default sibling must be rejected
    print(f"Fixed-Depth-256 SMT roots/proofs/non-membership/canonicality: mismatches={sbad}")
    ok &= sbad == 0
    # log_id / checkpoint_state_id / 0x14 frame
    def jcs(o) -> bytes:
        return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    gen, reg = "11" * 32, {"txid": "22" * 32, "vout": 3}
    gop = {"txid": "33" * 32, "vout": 0}
    obj = {"genesis": gen, "genesis_seal_outpoint": gop, "issuer_name": "id/n", "issuer_registration": reg, "network": "main", "role": "notary"}
    lid0 = T("seallink-log-id/1", jcs(obj)).hex()
    obj2 = dict(obj, predecessor_log_id="44" * 32, predecessor_terminal_denials_root="55" * 32)
    lid1 = T("seallink-log-id/1", jcs(obj2)).hex()
    m_lid = lid0 == sl.compute_log_id("main", gen, "notary", "id/n", reg, gop) and lid1 == sl.compute_log_id("main", gen, "notary", "id/n", reg, gop, predecessor_log_id="44" * 32, predecessor_terminal_denials_root="55" * 32)
    p = {"type": "seallink-log-checkpoint/1", "seq": 2, "prev_log_outpoint": gop, "batch_root": "66" * 32}
    m_sid = H(jcs({k: v for k, v in p.items() if k != "prev_log_outpoint"})).hex() == sl.checkpoint_state_id(p)
    c = "77" * 32
    frame = bytes([0x6a, 0x05]) + b"SLNK" + bytes([0x14, 0x22, 0x01]) + bytes.fromhex(c) + bytes([0x00])
    m_fr = sl.encode_opreturn(0x14, c) == frame and len(frame) == 42 and sl.decode_opreturn(frame)["commitment"] == c and sl.decode_opreturn(frame)["action"] == "0x14"
    print(f"log_id formula: {m_lid}; checkpoint_state_id formula: {m_sid}; 0x14 SLNK frame 42B bytes/decoder: {m_fr}")
    ok &= m_lid and m_sid and m_fr
    print("ALL CLEAN" if ok else "MISMATCH FOUND")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
