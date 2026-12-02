#!/usr/bin/env python3
"""PoC (custody / 0x13): the "purely on-chain" 0x13 inertness filter (SPEC-04 §6.1 2.1) contains
`active_binding_invalid`, which is set ONLY from the presence of a malformed off-chain B_2 JSON
(SPEC-04 §6.1, line 240).  Hence two verifiers with the SAME chain view reach DIFFERENT active
bindings for the next rebind B_2 -> B_3, contradicting the "zero split-brain ... regardless of whether
off-chain JSON B_2 is presented, withheld, or malformed" guarantee (SPEC-04 §6.1, lines 237-238).

Base: passing vector d13-h1b-repeated-0x13-after-b2-pre-offer-rotation-admit (B_1 -> B_2 -> B_3).
Mutation: the B_2 preimage actually committed on chain (cand_id) carries seq=7 instead of 2 - a
field the 80-byte 0x13 frame does not carry, so the on-chain filter cannot see it (the same class
of defect arises from any off-chain-only rule: T_offer provenance of consent_outpoint, B_1
owner-authored chain since its anchor, supersedes_binding_id, network/genesis ...).  B_3's
supersedes_binding_id follows the on-chain active_id.  Frames are re-encoded in both the name
history records and chain.txs; nothing else changes.
"""
import argparse
import copy
import json
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import seallink_ref as sl  # noqa: E402
import build_security_suite as bss  # noqa: E402

cases = {c["id"]: c for c in json.load(open(a.repo + "/vectors/security-conformance.json"))["cases"]}
BASE_ID = "d13-h1b-repeated-0x13-after-b2-pre-offer-rotation-admit"
base = cases[BASE_ID]
B1, B2, B3 = "id/alice-v1", "id/alice-v2", "id/d13-h1b-v3"


def replace_frame(chain, old_hex, new_hex):
    n = 0
    for coll in (chain.get("names", {}).values(), *[lst for lst in chain.get("name_registrations", {}).values()]):
        for rec in coll if isinstance(coll, list) else list(coll):
            for u in rec.get("updates", []) + rec.get("mempool_updates", []):
                if u.get("opreturn_hex") == old_hex:
                    u["opreturn_hex"] = new_hex
                    n += 1
    for tx in chain.get("txs", {}).values():
        for ov in (tx.get("outputs") or {}).values():
            if isinstance(ov, dict) and ov.get("script_pubkey_hex") == old_hex:
                ov["script_pubkey_hex"] = new_hex
                n += 1
        if tx.get("opreturn_hex") == old_hex:
            tx["opreturn_hex"] = new_hex
            n += 1
    return n


def frame_of(chain, name):
    u = [u for u in chain["names"][name]["updates"] if u.get("opreturn_hex")][-1]
    return u["opreturn_hex"], sl.decode_opreturn(bytes.fromhex(u["opreturn_hex"]))


case = copy.deepcopy(base)
inp = case["inputs"]
ch = inp["chain"]
ob = inp["origin_bundle"]
b2, b3 = ob["voluntary_rebind_bindings"]
assert b2["name"] == B2 and b3["name"] == B3

print("base vector:", BASE_ID, "->", bss.execute_security_case(copy.deepcopy(base)), "(expected", base["expected_verdict"], base["expected_refusal"], ")")

# Off-chain-only defect in the committed B_2 preimage
b2_bad = copy.deepcopy(b2)
b2_bad["seq"] = 7
cand2 = sl.object_id(b2_bad)
old13_1, d1 = frame_of(ch, B1)
new13_1 = sl.encode_opreturn(0x13, cand2, b2_reg_txid_hex=d1["b2_reg_txid"], b2_reg_vout=d1["b2_reg_vout"], delay_blocks=d1["delay_blocks"]).hex()
print("re-encoded B_1 -> B_2 frame occurrences:", replace_frame(ch, old13_1, new13_1))

b3_new = copy.deepcopy(b3)
b3_new["supersedes_binding_id"] = cand2  # follows the on-chain active_id after B_2's unconditional promotion
cand3 = sl.object_id(b3_new)
old13_2, d2 = frame_of(ch, B2)
new13_2 = sl.encode_opreturn(0x13, cand3, b2_reg_txid_hex=d2["b2_reg_txid"], b2_reg_vout=d2["b2_reg_vout"], delay_blocks=d2["delay_blocks"]).hex()
print("re-encoded B_2 -> B_3 frame occurrences:", replace_frame(ch, old13_2, new13_2))

for k in ("expect_rebind_outcome", "expect_active_name"):
    inp.pop(k, None)

# Verifier V1: bundle also carries the (malformed) B_2 preimage, e.g. cached from an earlier presentation
v1 = copy.deepcopy(case)
v1["inputs"]["origin_bundle"]["voluntary_rebind_bindings"] = [b2_bad, b3_new]
v1["inputs"]["expect_rebind_outcome"] = "rejected"      # B_2 -> B_3 treated as inert
r1 = bss.execute_security_case(v1)
r1_plain = bss.execute_security_case({**v1, "inputs": {k: v for k, v in v1["inputs"].items() if k != "expect_rebind_outcome"}})

# Verifier V2: identical chain; bundle omits the B_2 JSON
v2 = copy.deepcopy(case)
v2["inputs"]["origin_bundle"]["voluntary_rebind_bindings"] = [b3_new]
v2["inputs"]["expect_rebind_outcome"] = "promoted"
v2["inputs"]["expect_active_name"] = B3
r2 = bss.execute_security_case(v2)

print("V1 (same chain; bundle = [B_2 preimage, B_3]) last rebind outcome == 'rejected' check ->", r1)
print("V1 (same chain; bundle = [B_2 preimage, B_3]) verdict ->", r1_plain)
print("V2 (same chain; bundle = [B_3])               verdict + (promoted, active=B_3) check ->", r2)

# Inside the B_2 -> B_3 quiet window [h_13', h_13' + D): a verifier that sees the 0x13 as live MUST say
# RECOVERY_FORBIDDEN (SPEC-04 §6.1 "During [h_13, h_13 + D), both B_1 and b2_reg ALWAYS refuse RECOVERY_FORBIDDEN").
h13_2 = [u for u in ch["names"][B2]["updates"] if u.get("opreturn_hex")][-1]["confirmed_height"]
h_mid = h13_2 + d2["delay_blocks"] - 1
w1 = copy.deepcopy(v1); w1["inputs"].pop("expect_rebind_outcome", None); w1["inputs"]["at_height"] = h_mid
w2 = copy.deepcopy(v2); w2["inputs"].pop("expect_rebind_outcome", None); w2["inputs"].pop("expect_active_name", None); w2["inputs"]["at_height"] = h_mid
rw1, rw2 = bss.execute_security_case(w1), bss.execute_security_case(w2)
print(f"at_height={h_mid} (inside B_2->B_3 quiet window, 0x13 at {h13_2}, D={d2['delay_blocks']}): V1 -> {rw1}   V2 -> {rw2}")

if (r1 == ("REFUSE", "ORIGIN_BINDING_INVALID") and r1_plain == ("REFUSE", "ORIGIN_BINDING_INVALID") and r2 == ("ADMIT_AUTONOMOUS", None)
        and rw2 == ("REFUSE", "RECOVERY_FORBIDDEN") and rw1 == ("REFUSE", "ORIGIN_BINDING_INVALID")):
    print("RESULT: CONFIRMED identical ChainView: verifier holding the committed B_2 preimage treats the B_2->B_3 0x13 as inert (origin stuck, ORIGIN_BINDING_INVALID) while a verifier without it promotes B_3 and ADMITs - the 'purely on-chain' 0x13 filter depends on off-chain JSON (active_binding_invalid)")
else:
    print("RESULT: NOT CONFIRMED")
