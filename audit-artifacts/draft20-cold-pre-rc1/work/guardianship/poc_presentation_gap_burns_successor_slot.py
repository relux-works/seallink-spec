#!/usr/bin/env python3
"""GUARD-03 PoC: pure off-chain presentation gaps (a withheld/wrong initial-guardian disclosure, or a withheld
0x12 guardian record) turn a slot into terminal `contested_burned` - even when that slot has since passed to a
lawful successor (0x12 -> halt -> 0x0d -> 0x0e) - while the origin itself still ADMITs as ward.

Prose instead says: disclosure mismatch refuses ORIGIN_UNVERIFIED (SPEC-04 §2.1 item 5) and `contested_burned`
is reserved "strictly for confirmed on-chain UTXO/script structural defects" (SPEC-04 §3.4 item 4, D20-DEC-7).

Base case: vectors/security-conformance.json `d20-dec4-cast-to-bool-00-80-guardian-0x0e-csv-admit`
(expected ADMIT_WARD, slot 1 = active held by the 0x0d/0x0e successor). Runs the real runner
(tools/build_security_suite.execute_security_case) on mutated copies of the bundle. Offline, read-only.
"""
import argparse
import copy
import json
import os
import sys

sys.dont_write_bytecode = True


def find_repo(start):
    d = os.path.abspath(start)
    while True:
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("NOT REPRODUCED: could not locate repo root")
        d = nd


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
REPO = os.path.abspath(args.repo) if args.repo else find_repo(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

spec = open(os.path.join(REPO, "spec", "SPEC-04-origin-and-guardianship.md"), encoding="utf-8").read().split("\n")


def cite(s):
    for i, line in enumerate(spec, 1):
        if s in line:
            return i
    return None


c1 = cite("opens `(salt_i, initial_guardian_NamePin)` and verifies exact commitment equality (`ORIGIN_UNVERIFIED` on mismatch)")
c2 = cite("reserving `contested_burned` strictly for confirmed on-chain UTXO/script structural defects")
c3 = cite("Valid confirmed `0x12` tx (`both_of_2`) for disclosed `initial_guardian_commitment`")
print(f"SPEC-04:{c1}  '...verifies exact commitment equality (ORIGIN_UNVERIFIED on mismatch)'")
print(f"SPEC-04:{c2}  '...reserving contested_burned strictly for confirmed on-chain UTXO/script structural defects!'")
print(f"SPEC-04:{c3}  table row: initial_vacant + valid confirmed 0x12 for disclosed commitment -> active / zero_authority")
if None in (c1, c2, c3):
    print("NOT REPRODUCED: prose anchors changed")
    sys.exit(1)

CASE = "d20-dec4-cast-to-bool-00-80-guardian-0x0e-csv-admit"
suite = json.load(open(os.path.join(REPO, "vectors", "security-conformance.json"), encoding="utf-8"))
base = next(c for c in suite["cases"] if c["id"] == CASE)
del suite
ob = base["inputs"]["origin_bundle"]
modes = [g["payload"]["activation_mode"] for g in ob["guardian_records"]]
print(f"base case {CASE}: expected {base['expected_verdict']} slots={base['inputs'].get('expect_slot_states')} records={modes}")


def run(label, mutate, want_state):
    c = copy.deepcopy(base)
    mutate(c["inputs"]["origin_bundle"])
    c["inputs"]["expect_slot_states"] = {"1": want_state}
    got = bss.execute_security_case(c)
    print(f"  {label:<58} -> {got[0]}{'' if got[1] is None else ' ' + got[1]}  (asserting slot1={want_state})")
    return got


ok = True
ok &= run("baseline (full bundle)", lambda o: None, "active") == ("ADMIT_WARD", None)


def drop_disclosure(o):
    o["initial_guardian_disclosures"].pop("1")


def wrong_salt(o):
    o["initial_guardian_disclosures"]["1"]["salt_hex"] = "00" * 32


def drop_initial_record(o):
    o["guardian_records"] = [g for g in o["guardian_records"] if g["payload"]["activation_mode"] != "initial"]


r1 = run("withhold initial_guardian_disclosures['1'] (private opening)", drop_disclosure, "contested_burned")
r2 = run("present a wrong salt for slot 1 disclosure", wrong_salt, "contested_burned")
r3 = run("withhold the (superseded) 0x12 initial guardian record", drop_initial_record, "contested_burned")
ok &= r1 == ("ADMIT_WARD", None) and r2 == ("ADMIT_WARD", None) and r3 == ("ADMIT_WARD", None)
# the successor (current lawful guardian) is no longer reachable: slot is not 'active' in any variant
r4 = run("  (same, withheld disclosure) does slot 1 still read 'active'?", drop_disclosure, "active")
ok &= r4[0] == "REFUSE" and r4[1].startswith("SLOT_STATE_MISMATCH:1:contested_burned")

if ok:
    print("CONFIRMED: withholding or mis-presenting purely off-chain items (the initial guardian's private disclosure or the "
          "superseded 0x12 record) makes the reference derive terminal contested_burned for a slot now held by a lawful "
          "0x0d/0x0e successor while the origin still ADMITs as ward - contradicting SPEC-04 §2.1(5) ORIGIN_UNVERIFIED and "
          "§3.4(4) 'contested_burned strictly for confirmed on-chain defects'.")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
