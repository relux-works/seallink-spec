#!/usr/bin/env python3
"""PoC (custody / 0x10 veto): SPEC-02 §3.3(2) says an earlier non-SIGHASH_ALL owner update leaves
writer_verified=false only "across that untrusted interval ... WITHOUT permanently bricking the
registration: a subsequent clean SIGHASH_ALL self-update authored by the same owner_policy restores
writer_verified = true strictly from that clean self-update height forward".  SPEC-04 §6 grants the live
owner a 0x10 veto via an owner-authored SIGHASH_ALL OP_NAME_UPDATE.  The reference `_check_0x10_at_h`
instead requires an UNBROKEN owner-authored chain from the binding anchor to the 0x10, so one historical
non-ALL update (even after a clean self-update) silently voids every later 0x10: a rogue disposer+arbiter
0x0c then promotes and the owner loses the origin binding.

Base: passing vector d10-h6-state4-adult-can-cancel-rogue-0x0c (State-4 adult cancels a rogue 0x0c).
Mutation: insert, before the 0x10, (i) an owner self-update signed SIGHASH_SINGLE|ANYONECANPAY (0x83)
and (ii) a clean SIGHASH_ALL self-update by the same owner_policy.  Control: both inserted updates ALL.
"""
import argparse
import copy
import hashlib
import json
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import seallink_ref as sl  # noqa: E402
import build_security_suite as bss  # noqa: E402

cases = {c["id"]: c for c in json.load(open(a.repo + "/vectors/security-conformance.json"))["cases"]}
BASE_ID = "d10-h6-state4-adult-can-cancel-rogue-0x0c"
base = cases[BASE_ID]
NAME = "id/child-leo-rec"


def build(first_sighash):
    case = copy.deepcopy(base)
    ch = case["inputs"]["chain"]
    ups = ch["names"][NAME]["updates"]
    i10 = next(i for i, u in enumerate(ups) if u.get("opreturn_hex"))
    prev = ups[i10 - 1]
    new = []
    for k, (h, sh) in enumerate(((749650, first_sighash), (749700, [1]))):
        u = copy.deepcopy(prev)
        u["confirmed_height"] = h
        u["txid"] = hashlib.sha256(f"poc-nonall-{k}-{sh}".encode()).hexdigest()
        u["block_hash"] = hashlib.sha256(f"poc-blk-{h}".encode()).hexdigest()
        u["block_time"] = prev["block_time"] + (h - prev["confirmed_height"]) * 600
        u["prev_input"] = {"sighash_bytes": sh, "txid": (new[-1] if new else prev)["txid"], "vout": 0,
                           "witness_policy": copy.deepcopy(prev["owner_policy"])}
        ch["blocks"][u["block_hash"]] = h
        ch.setdefault("block_times", {})[str(h)] = u["block_time"]
        new.append(u)
    ups[i10]["prev_input"]["txid"] = new[-1]["txid"]
    ups[i10]["prev_input"]["vout"] = 0
    ups[i10:i10] = new
    return case, [(u["confirmed_height"], u.get("prev_input", {}).get("sighash_bytes")) for u in ups]


print("base:", BASE_ID, "->", bss.execute_security_case(copy.deepcopy(base)), "| note:", base["note"])
ctrl, hist_c = build([1])
mut, hist_m = build([0x83])
print("control history (height, sighash_bytes):", hist_c)
print("mutated history (height, sighash_bytes):", hist_m)
r_ctrl = bss.execute_security_case(ctrl)                 # includes expect_recovery_outcome=cancelled_restored + assert_binding_id(owner)
r_mut = bss.execute_security_case(mut)                   # same expectations: assert fires only if the owner's binding was superseded
def variant(case, **kw):
    c = copy.deepcopy(case)
    for k in ("assert_binding_id", "expect_recovery_outcome"):
        c["inputs"].pop(k, None)
    c["inputs"].update(kw)
    return bss.execute_security_case(c)
# rogue 0x0c confirmed at 749800 with delay 144 (deadline 749944); owner's 0x10 at 749810
r_ctrl_mid, r_mut_mid = variant(ctrl, at_height=749900), variant(mut, at_height=749900)
r_mut_tip = variant(mut)
print("tip, owner's assert_binding_id:  control ->", r_ctrl, "| mutated ->", r_mut)
print("at_height=749900 (after 0x10, before rogue deadline): control ->", r_ctrl_mid, "| mutated ->", r_mut_mid)
print("tip, no assertion, mutated (origin now bound to id/rogue-takeover in State 3) ->", r_mut_tip)

# Part 2: same root cause on an activated VOLUNTARY binding (mode "none": no 0x0c rescue exists)
VB_ID = "d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit"
vb = cases[VB_ID]
def build_vb(first_sighash):
    case = copy.deepcopy(vb)
    ch = case["inputs"]["chain"]
    ups = ch["names"]["id/alice-v2"]["updates"]
    last = ups[-1]
    for k, (h, sh) in enumerate(((749760, first_sighash), (749770, [1]))):
        u = copy.deepcopy(last)
        u.pop("opreturn_hex", None)
        u["confirmed_height"] = h
        u["txid"] = hashlib.sha256(f"poc-vb-{k}-{sh}".encode()).hexdigest()
        u["block_hash"] = hashlib.sha256(f"poc-vb-blk-{h}".encode()).hexdigest()
        u["block_time"] = last["block_time"] + (h - last["confirmed_height"]) * 600
        u["prev_input"] = {"sighash_bytes": sh, "txid": ups[-1]["txid"], "vout": ups[-1]["vout"],
                           "witness_policy": copy.deepcopy(last["owner_policy"])}
        u["vout"] = 0
        ch["blocks"][u["block_hash"]] = h
        ch.setdefault("block_times", {})[str(h)] = u["block_time"]
        ups.append(u)
    return case
r_vb_ctrl, r_vb_mut = bss.execute_security_case(build_vb([1])), bss.execute_security_case(build_vb([0x83]))
print(f"[voluntary binding, mode none] control (two clean self-updates after Step 3) -> {r_vb_ctrl} | non-ALL then clean self-update -> {r_vb_mut}")

if (r_ctrl == ("ADMIT_AUTONOMOUS", None) and r_mut == ("REFUSE", "ORIGIN_BINDING_INVALID")
        and r_ctrl_mid == ("ADMIT_AUTONOMOUS", None) and r_mut_mid == ("REFUSE", "RECOVERY_FORBIDDEN")
        and r_mut_tip == ("REFUSE", "GUARDIAN_TRANSFER_PENDING")
        and r_vb_ctrl == ("ADMIT_AUTONOMOUS", None) and r_vb_mut == ("REFUSE", "ORIGIN_BINDING_INVALID")):
    print("RESULT: CONFIRMED one historical non-SIGHASH_ALL owner update (later repaired by a clean SIGHASH_ALL self-update, which SPEC-02 §3.3(2) says restores writer_verified) permanently voids the owner's 0x10 veto; the rogue 0x0c promotes and the owner loses the origin binding")
else:
    print("RESULT: NOT CONFIRMED")
