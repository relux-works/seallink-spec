#!/usr/bin/env python3
"""
VERIFICATION HARNESS (no exploit found) — sparse masked salted Merkle sets, D = 16 / 20 / 34
(SPEC-03 §3.1; tools/seallink_ref.py:2304-2406; tools/seallink_verifier.py:2659-2869).

A. Construction vs spec formulas: `seallink-set-slot/1` PRF placement, `seallink-set-mask/1` positional
   masks, empty-set root `M(D, 0)`, exact proof length D, > 2^32 slot indices at D = 34, collision
   handling at tiny depths, capacity bound, fresh `mask_seed` => unlinkable slots / roots.
B. Size / occupancy leakage (structural): proofs have constant shape; every sibling that is a mask
   equals the keyed PRF value (unpredictable without `mask_seed`) and no two sibling hashes collide
   across all proofs of a set, so real and empty siblings cannot be told apart from the proof alone.
C. Second-preimage / leaf-node confusion: an internal node presented as a leaf, shortened / extended
   paths, flipped sides, flipped bits.
D. Verifier (`Tier1Verifier.verify_set_entry`, all four set kinds, published ADMIT cases as baselines):
   wrong depth, tampered step, side flip, forged `leaf_digest`, `root` not equal to the pinned head,
   head re-pinning, cross-set-kind replay (auth <-> devices <-> certs <-> members), cross-owner replay,
   non-canonical hex.

Exit code 0 == every expectation holds (VERIFIED — NO EXPLOIT FOUND).
"""

from __future__ import annotations

import copy
import struct

from _common import Report, load_case, run_case, sl

R = Report("HARNESS  Sparse masked salted Merkle sets (auth/devices D=16, certs D=20, members D=34)")


def entry(i: int, typ: str = "seallink-auth-entry/1") -> dict:
    return {"type": typ, "owner": "id/audit", "salt": sl.sha256(f"salt-{typ}-{i}".encode()).hex(), "n": i}


def slot_of(proof: dict) -> int:
    idx = 0
    for lvl, st in enumerate(proof["steps"]):
        if st["side"] == "L":  # sibling on the left => we are the right child => bit = 1
            idx |= 1 << lvl
    return idx


def fold(leaf_digest_hex: str, steps: list[dict]) -> str:
    cur = sl.tagged_hash("seallink-merkle-leaf/1", bytes.fromhex(leaf_digest_hex))
    for st in steps:
        sib = bytes.fromhex(st["hash"])
        cur = sl.tagged_hash("seallink-merkle-node/1", (sib + cur) if st["side"] == "L" else (cur + sib))
    return cur.hex()


# ------------------------------------------------------------------------------------------------- A
R.section("A. Construction matches the SPEC-03 §3.1 formulas")
seed = sl.sha256(b"audit-mask-seed-1")
for depth in (16, 20, 34):
    ents = [entry(i) for i in range(9)]
    root, proofs = sl.build_salted_set_merkle(ents, depth=depth, mask_seed=seed)
    ok_len = all(len(p["steps"]) == depth for p in proofs.values())
    ok_ver = all(sl.verify_merkle_proof(p, max_steps=depth) and fold(d, p["steps"]) == root for d, p in proofs.items())
    slots = {d: slot_of(p) for d, p in proofs.items()}
    prf_ok = True
    taken: set[int] = set()
    for d in sorted(slots):  # reference places digests in ascending hex order, skipping collisions with ctr
        ctr = 0
        while True:
            s = int.from_bytes(sl.tagged_hash("seallink-set-slot/1", seed + bytes.fromhex(d) + struct.pack(">I", ctr))[:8], "big") & ((1 << depth) - 1)
            if s not in taken:
                break
            ctr += 1
        taken.add(s)
        prf_ok = prf_ok and s == slots[d]
    R.check(f"D={depth}: 9 entries, every proof has exactly {depth} steps and verifies", ok_len and ok_ver)
    R.check(f"D={depth}: slot = uint64_be(H_tag('seallink-set-slot/1', seed||leaf_digest||uint32_be(ctr))[0:8]) & (2^D-1)", prf_ok)
    R.check(f"D={depth}: slots are pairwise distinct", len(set(slots.values())) == 9)
    if depth == 34:
        R.check("D=34: some slot index exceeds 2^32 (64-bit prefix arithmetic exercised)", max(slots.values()) > 2 ** 32, f"max slot = {max(slots.values())}")
    R.check(f"D={depth}: empty set root == M(D, 0)", sl.build_salted_set_merkle([], depth=depth, mask_seed=seed)[0]
            == sl.tagged_hash("seallink-set-mask/1", seed + bytes([depth]) + struct.pack(">Q", 0)).hex())

one = [entry(0)]
root1, proofs1 = sl.build_salted_set_merkle(one, depth=34, mask_seed=seed)
(d1, p1), = proofs1.items()
idx = slot_of(p1)
mask_ok = True
for lvl, st in enumerate(p1["steps"]):
    sib_idx = (idx >> lvl) ^ 1
    mask_ok = mask_ok and st["hash"] == sl.tagged_hash("seallink-set-mask/1", seed + bytes([lvl]) + struct.pack(">Q", sib_idx)).hex()
R.check("single-entry D=34 tree: every sibling == M(level, prefix) = H_tag('seallink-set-mask/1', seed||uint8(level)||uint64_be(prefix))", mask_ok)

full_root, full_proofs = sl.build_salted_set_merkle([entry(i) for i in range(8)], depth=3, mask_seed=seed)
R.check("forced slot collisions (8 entries, D=3): ctr skipping fills all 8 slots and all proofs verify",
        sorted(slot_of(p) for p in full_proofs.values()) == list(range(8)) and all(fold(d, p["steps"]) == full_root for d, p in full_proofs.items()))
try:
    sl.build_salted_set_merkle([entry(i) for i in range(5)], depth=2, mask_seed=seed)
    over = False
except ValueError:
    over = True
R.check("capacity bound: 5 entries at D=2 refused", over)
try:
    sl.build_salted_set_merkle([entry(1), entry(1)], depth=16, mask_seed=seed)
    dup = False
except ValueError:
    dup = True
R.check("duplicate entry digest refused", dup)
for bad_seed in (b"", b"\x00" * 31, b"\x00" * 33):
    try:
        sl.build_salted_set_merkle(one, depth=16, mask_seed=bad_seed)
        R.check(f"mask_seed of {len(bad_seed)} bytes refused", False)
    except ValueError:
        R.check(f"mask_seed of {len(bad_seed)} bytes refused", True)
seed2 = sl.sha256(b"audit-mask-seed-2")
ents = [entry(i) for i in range(9)]
rA, pA = sl.build_salted_set_merkle(ents, depth=16, mask_seed=seed)
rB, pB = sl.build_salted_set_merkle(ents, depth=16, mask_seed=seed2)
R.check("fresh mask_seed => different root and different slot for every entry (no cross-revision correlation)",
        rA != rB and all(slot_of(pA[d]) != slot_of(pB[d]) for d in pA))
R.check("same mask_seed => deterministic root", sl.build_salted_set_merkle(ents, depth=16, mask_seed=seed)[0] == rA)

# ------------------------------------------------------------------------------------------------- B
R.section("B. Size / occupancy leakage (structural)")
sizes = {}
for n in (1, 2, 50, 400):
    r_n, p_n = sl.build_salted_set_merkle([entry(i) for i in range(n)], depth=16, mask_seed=seed)
    shapes = {(len(p["steps"]), tuple(sorted(p.keys())), tuple(tuple(sorted(s.keys())) for s in p["steps"])) for p in p_n.values()}
    hashes = [s["hash"] for p in p_n.values() for s in p["steps"]]
    sizes[n] = (len(shapes), len(set(hashes)) == len({(lvl, slot_of(p) >> lvl ^ 1) for p in p_n.values() for lvl in range(16)}))
R.check("proof shape is identical for N = 1, 2, 50, 400 (constant 16 steps, same member sets)", all(v[0] == 1 for v in sizes.values()))
R.check("distinct tree positions always carry distinct sibling hashes (no repeated 'empty' marker)", all(v[1] for v in sizes.values()))
r2, p2 = sl.build_salted_set_merkle([entry(0), entry(1)], depth=16, mask_seed=seed)
(dA, prA), (dB, prB) = p2.items()
real_sibs = sum(1 for lvl, st in enumerate(prA["steps"])
                if st["hash"] != sl.tagged_hash("seallink-set-mask/1", seed + bytes([lvl]) + struct.pack(">Q", (slot_of(prA) >> lvl) ^ 1)).hex())
R.check("2-entry tree: exactly one sibling on a path is a real subtree, and only the seed holder can tell which", real_sibs == 1)

# ------------------------------------------------------------------------------------------------- C
R.section("C. Second-preimage / leaf-node confusion on the reference proof verifier")
root, proofs = sl.build_salted_set_merkle([entry(i) for i in range(4)], depth=16, mask_seed=seed)
d0, p0 = next(iter(proofs.items()))
R.check("control: genuine proof verifies", sl.verify_merkle_proof(p0, max_steps=16))
node1 = sl.tagged_hash("seallink-merkle-node/1", (bytes.fromhex(p0["steps"][0]["hash"]) + sl.tagged_hash("seallink-merkle-leaf/1", bytes.fromhex(d0)))
                       if p0["steps"][0]["side"] == "L" else
                       (sl.tagged_hash("seallink-merkle-leaf/1", bytes.fromhex(d0)) + bytes.fromhex(p0["steps"][0]["hash"])))
as_leaf = {"leaf_digest": node1.hex(), "root": root, "steps": p0["steps"][1:]}
R.check("internal node presented as a leaf digest (15-step path) does not verify (leaf/node tags differ)", not sl.verify_merkle_proof(as_leaf, max_steps=16))
flip = copy.deepcopy(p0)
flip["steps"][3]["side"] = "L" if flip["steps"][3]["side"] == "R" else "R"
R.check("flipped side bit does not verify", not sl.verify_merkle_proof(flip, max_steps=16))
bit = copy.deepcopy(p0)
bit["steps"][0]["hash"] = f"{int(bit['steps'][0]['hash'], 16) ^ 1:064x}"
R.check("one flipped sibling bit does not verify", not sl.verify_merkle_proof(bit, max_steps=16))
R.check("17-step proof refused by max_steps", not sl.verify_merkle_proof({**p0, "steps": p0["steps"] + [p0["steps"][0]]}, max_steps=16))
other_type = entry(0, "seallink-device-entry/1")
R.check("same members under another entry type => different leaf digest (cross-kind domain separation)",
        sl.signing_digest(other_type) != sl.signing_digest(entry(0)))

# ------------------------------------------------------------------------------------------------- D
R.section("D. Tier1Verifier.verify_set_entry on the published ADMIT cases (all four kinds)")
KINDS = {
    "auth": ("d16-h07-verify-set-entry-auth-admit", 16),
    "devices": ("d16-h07-verify-set-entry-devices-admit", 16),
    "certs": ("d16-h07-verify-set-entry-certs-admit", 20),
    "members": ("d16-h07-verify-set-entry-members-admit", 34),
}
base = {k: load_case(cid) for k, (cid, _) in KINDS.items()}
for kind, (cid, depth) in KINDS.items():
    c = base[kind]
    ep = c["inputs"]["entry_proof"]
    R.check(f"[{kind}] baseline ADMIT with exactly {depth} steps", run_case(copy.deepcopy(c)) == ("ADMIT", None) and len(ep["proof"]["steps"]) == depth)

    def variant(mut) -> tuple[str, str | None]:
        cc = copy.deepcopy(c)
        mut(cc["inputs"]["entry_proof"], cc["inputs"])
        try:
            return run_case(cc)
        except Exception as exc:  # noqa: BLE001
            return ("EXCEPTION", type(exc).__name__)

    def refused(label: str, mut) -> None:
        res = variant(mut)
        R.check(f"[{kind}] {label} -> REFUSE", res[0] == "REFUSE", str(res))

    refused(f"{depth - 1} steps (one step dropped)", lambda e, i: e["proof"]["steps"].pop())
    refused(f"{depth + 1} steps (one step appended)", lambda e, i: e["proof"]["steps"].append(dict(e["proof"]["steps"][0])))
    refused("0 steps with leaf_digest := root", lambda e, i: e["proof"].update(steps=[], leaf_digest=e["proof"]["root"]))
    refused("side of step 0 flipped", lambda e, i: e["proof"]["steps"][0].update(side="L" if e["proof"]["steps"][0]["side"] == "R" else "R"))
    refused("sibling hash bit flipped", lambda e, i: e["proof"]["steps"][5].update(hash=f"{int(e['proof']['steps'][5]['hash'], 16) ^ 1:064x}"))
    refused("leaf_digest replaced", lambda e, i: e["proof"].update(leaf_digest="11" * 32))
    refused("proof.root replaced (head untouched)", lambda e, i: e["proof"].update(root="22" * 32))
    refused("head.merkle_root + proof.root replaced together (head no longer matches the manifest pin)",
            lambda e, i: (e["head"].update(merkle_root="22" * 32), e["proof"].update(root="22" * 32)))
    refused("entry salt changed (leaf no longer committed)", lambda e, i: e["entry"].update(salt="33" * 32))
    refused("entry owner changed", lambda e, i: e["entry"].update(owner="id/mallory"))
    refused("head.seq bumped", lambda e, i: e["head"].update(seq=e["head"]["seq"] + 1))
    refused("upper-case hex in a step", lambda e, i: e["proof"]["steps"][0].update(hash=e["proof"]["steps"][0]["hash"].upper()))
    refused("extra member inside a step", lambda e, i: e["proof"]["steps"][0].update(extra="1"))
    refused("side value 'X'", lambda e, i: e["proof"]["steps"][0].update(side="X"))
    for other in KINDS:
        if other == kind:
            continue
        # replay the complete proof of another set kind against this kind's verification context
        res = variant(lambda e, i, o=other: (e.clear(), e.update(copy.deepcopy(base[o]["inputs"]["entry_proof"]))))
        R.check(f"[{kind}] complete '{other}' proof replayed as '{kind}' -> REFUSE", res[0] == "REFUSE", str(res))
        # same head/proof, but the caller asks for another kind
        res = variant(lambda e, i, o=other: i.update(set_kind=o))
        R.check(f"[{kind}] own proof verified under set_kind='{other}' -> REFUSE", res[0] == "REFUSE", str(res))

R.finish(
    "VERIFIED — NO EXPLOIT FOUND in the salted sparse Merkle construction or its verifier.",
    "UNEXPECTED — at least one Merkle expectation failed (inspect the unchecked lines above).",
)
