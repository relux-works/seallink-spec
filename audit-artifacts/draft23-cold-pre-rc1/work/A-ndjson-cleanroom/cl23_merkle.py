"""Clean-room Merkle-ish primitives (slice A, draft.23): SPEC-03 §3.1 sparse masked salted set tree, SPEC-05 §6 item 3
SMT256, Linux fs-verity digest (PROFILE-artifact SL-ARTF-002 / SPEC-05 §7), and the PROFILE-artifact §3.1 AuxPoW
parent rule.  Written from SPEC text + Linux fsverity documentation; no implementation code was read.
"""
import hashlib
import struct
from functools import lru_cache

import cl23_wire as W


def sha256(b):
    return hashlib.sha256(b).digest()


htag = W.htag


# ---------------------------------------------------------------- SPEC-03 §3.1 sparse masked salted Merkle
def set_slot(mask_seed, leaf_digest, ctr, depth):
    h = htag("seallink-set-slot/1", mask_seed + leaf_digest + ctr.to_bytes(4, "big"))
    return int.from_bytes(h[:8], "big") & ((1 << depth) - 1)


def set_mask(mask_seed, level, prefix):
    return htag("seallink-set-mask/1", mask_seed + bytes([level]) + prefix.to_bytes(8, "big"))


def set_root(mask_seed, depth, slot_leaf):
    """slot_leaf: {slot_index: L}.  Returns root N(depth, 0) with masked empty subtrees."""
    def node(level, prefix, slots):
        if not slots:
            return set_mask(mask_seed, level, prefix)
        if level == 0:
            return slot_leaf[slots[0]]
        mid = (2 * prefix + 1) << (level - 1)
        left = [s for s in slots if s < mid]
        right = [s for s in slots if s >= mid]
        return htag("seallink-merkle-node/1", node(level - 1, 2 * prefix, left) + node(level - 1, 2 * prefix + 1, right))
    return node(depth, 0, sorted(slot_leaf))


def check_sparse_set(it):
    seed = bytes.fromhex(it["mask_seed_hex"])
    D = it["depth"]
    digs = []
    for e in it["entries"]:
        digs.append(htag(e["type"], W.jcs_bytes(e)))
    # deterministic placement: ascending unsigned leaf_digest, ctr = 0, 1, ... skipping collisions
    placed = {}
    first_slots = {}
    for ld in sorted(digs):
        ctr = 0
        while True:
            s = set_slot(seed, ld, ctr, D)
            if ctr == 0:
                first_slots[ld] = s
            if s not in placed:
                placed[s] = ld
                break
            ctr += 1
    leaves = {s: htag("seallink-merkle-leaf/1", ld) for s, ld in placed.items()}
    root = set_root(seed, D, leaves)
    probs = []
    if root.hex() != it["root"]:
        probs.append("root")
    if not it["entries"] and root != set_mask(seed, D, 0):
        probs.append("empty root != M(D,0)")
    for p in it["proofs"]:
        if len(p["steps"]) != D:
            probs.append("proof depth")
        cur = htag("seallink-merkle-leaf/1", bytes.fromhex(p["leaf_digest"]))
        for st in p["steps"]:
            h = bytes.fromhex(st["hash"])
            cur = htag("seallink-merkle-node/1", h + cur) if st["side"] == "L" else htag("seallink-merkle-node/1", cur + h)
        if cur.hex() != it["root"] or p["root"] != it["root"]:
            probs.append("proof fold")
        if bytes.fromhex(p["leaf_digest"]) not in digs:
            probs.append("proof leaf_digest not an entry digest")
    if "slot_index" in it:
        if [s for s, ld in placed.items()] != [it["slot_index"]]:
            probs.append("slot_index")
        if it["slot_index"] < 2 ** 32:
            probs.append("slot_index not > 2^32")
    collided = len(set(first_slots.values())) < len(first_slots)
    why = ",".join(probs) if probs else ("ctr-0 collision resolved by leaf_digest order" if collided else "")
    return (not probs), why


# ---------------------------------------------------------------- SPEC-05 §6 item 3 SMT256
@lru_cache(maxsize=None)
def smt_default(h):
    if h == 0:
        return htag("seallink-smt-empty/1", b"")
    d = smt_default(h - 1)
    return htag("seallink-smt-node/1", d + d)


def smt_leaf(k32, v32):
    return htag("seallink-smt-leaf/1", k32 + v32)


def _bit(b, i):
    return (b[i // 8] >> (7 - i % 8)) & 1


def smt_root(kv):
    items = sorted((sha256(k.encode()), bytes.fromhex(v)) for k, v in kv.items())

    def node(d, its):  # subtree whose root is at depth d (d = 256 is a leaf)
        if not its:
            return smt_default(256 - d)
        if d == 256:
            return smt_leaf(its[0][0], its[0][1])
        left = [x for x in its if _bit(x[0], d) == 0]
        right = [x for x in its if _bit(x[0], d) == 1]
        return htag("seallink-smt-node/1", node(d + 1, left) + node(d + 1, right))
    return node(0, items)


def smt_verify(proof):
    k = sha256(proof["key_str"].encode())
    bm = bytes.fromhex(proof["bitmap_hex"])
    sibs = [bytes.fromhex(s) for s in proof["siblings"]]
    if len(bm) != 32 or len(sibs) != sum(bin(x).count("1") for x in bm):
        return False, "bitmap/siblings length"
    cur = smt_leaf(k, bytes.fromhex(proof["value"])) if proof["state"] == "included" else smt_default(0)
    j = 0
    for d in range(255, -1, -1):
        h = 256 - d
        if _bit(bm, d):
            s = sibs[j]
            j += 1
            if s == smt_default(h - 1):
                return False, "non-canonical default sibling"
        else:
            s = smt_default(h - 1)
        cur = htag("seallink-smt-node/1", cur + s) if _bit(k, d) == 0 else htag("seallink-smt-node/1", s + cur)
    return cur.hex() == proof["root"], "fold"


def check_smt256(t):
    probs = []
    if "D0" in t and smt_default(0).hex() != t["D0"]:
        probs.append("D0")
    if "D1" in t and smt_default(1).hex() != t["D1"]:
        probs.append("D1")
    if "D256_empty_root" in t and smt_default(256).hex() != t["D256_empty_root"]:
        probs.append("D256")
    if smt_root(t["kv"]).hex() != t["root"]:
        probs.append("root(kv)")
    proofs = [t[k] for k in ("inclusion_proof", "absence_proof") if k in t] + list(t.get("proofs", []))
    for p in proofs:
        ok, why = smt_verify(p)
        if not ok:
            probs.append("proof %s: %s" % (p["key_str"][:12], why))
        if p["state"] == "included" and t["kv"].get(p["key_str"]) != p.get("value"):
            probs.append("included value != kv")
        if p["state"] == "absent" and p["key_str"] in t["kv"]:
            probs.append("absent key present in kv")
    return (not probs), ",".join(probs) or "%d proofs" % len(proofs)


# ---------------------------------------------------------------- fs-verity (Linux FS_IOC_MEASURE_VERITY, sha256, 4096)
def fsverity_data(it):
    if "data_hex" in it:
        return bytes.fromhex(it["data_hex"])
    if "data_segments" in it:
        return b"".join(bytes([s["byte"]]) * s["length"] for s in it["data_segments"])
    if "data_pattern" in it:
        return bytes([it["data_pattern"]["byte"]]) * it["data_pattern"]["length"]
    raise KeyError("no data")


def fsverity_root(data, bs=4096):
    if not data:
        return b"\x00" * 32
    level = [data[i:i + bs].ljust(bs, b"\x00") for i in range(0, len(data), bs)]
    while True:
        hashes = b"".join(sha256(b) for b in level)
        if len(level) == 1:
            return hashes  # single block -> its hash is the root
        level = [hashes[i:i + bs].ljust(bs, b"\x00") for i in range(0, len(hashes), bs)]


def fsverity_digest(data):
    # struct fsverity_descriptor: version, hash_algorithm, log_blocksize, salt_size, __reserved_0x04[4], data_size,
    # root_hash[64], salt[32], __reserved[144] = 256 bytes (SPEC: 32B root_hash + 208 trailing zero bytes)
    desc = struct.pack("<BBBBI", 1, 1, 12, 0, 0) + struct.pack("<Q", len(data)) + fsverity_root(data) + b"\x00" * 208
    assert len(desc) == 256
    return sha256(desc)


# ---------------------------------------------------------------- PROFILE-artifact §3.1 AuxPoW parent rule
def auxpow_parent_check(x):
    hdr = bytes.fromhex(x["header_hex"])
    ver = struct.unpack("<I", hdr[:4])[0]
    aux = x["auxpow"]
    phdr = bytes.fromhex(aux["parent_header_hex"])
    pver = struct.unpack("<I", phdr[:4])[0]
    notes = "nVersion=0x%08x (auxpow bit %s, chain_id %d), parent nVersion=0x%08x (auxpow bit %s)" % (
        ver, bool(ver & 0x100), ver >> 16, pver, bool(pver & 0x100))
    if len(hdr) != 80:
        return ("REFUSE", "TICKET_PROOF_INVALID"), "header length; " + notes
    if not (ver & 0x100):
        return ("PASS", ""), "not an AuxPoW header; " + notes
    if pver & 0x100:
        return ("REFUSE", "TICKET_PROOF_INVALID"), "parent_header.nVersion & 0x100 != 0 (recursive AuxPoW); " + notes
    return ("PASS", ""), notes
