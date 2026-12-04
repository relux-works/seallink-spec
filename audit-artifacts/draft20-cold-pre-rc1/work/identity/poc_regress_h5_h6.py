#!/usr/bin/env python3
"""
Draft.19 regression check for H-5 and H-6 on draft.20 (ported; the draft.19 PoCs depended on draft.19 line numbers).

H-5 "Device-signed statements are admitted with no trust-root pin (four published ADMIT vectors)":
   checks that (1) the four former ADMIT vectors now carry `trust_root_pin`, (2) every one of them REFUSEs when the pin
   is removed, (3) a pin naming a different actor refuses, (4) the statement/cert_entry_proof runners refuse on all
   device-signed vectors without a pin.
H-6 "The expected_policy path of verify_statement skips the 0x0b break and durable role closure":
   re-runs every published CRED_ISSUER_CLOSED statement vector with `expected_policy` set to the statement's own
   (bip340) grant policy -- the draft.19 defect turned these into ADMIT.
Last line: CONFIRMED (a draft.19 defect still reproduces) / NOT REPRODUCED (both fixed).
"""
import argparse
import copy
import json
import os
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_security_suite as bss  # noqa: E402

cases = json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]
by = {c["id"]: c for c in cases}
run = lambda c: bss.execute_security_case(copy.deepcopy(c))  # noqa: E731

print("== H-5")
h5_open = []
for vid in ("d7-stmt-device-list-p256-admit", "d14-b06-statement-config-section-l2-presence-admit",
            "d14-b06-statement-profile-l1-exact-ceiling-admit", "d15-hw-statement-fido2-up-admit"):
    v = by[vid]
    has_pin = "trust_root_pin" in v["inputs"]
    c = copy.deepcopy(v)
    c["inputs"].pop("trust_root_pin", None)
    nopin = run(c)
    c2 = copy.deepcopy(v)
    if has_pin:
        c2["inputs"]["trust_root_pin"] = dict(c2["inputs"]["trust_root_pin"], name="id/mallory")
    other = run(c2)
    print(f"  {vid:52s} published={run(v)} has trust_root_pin={has_pin}; without pin -> {nopin}; pin of another actor -> {other}")
    if not has_pin or nopin[0] != "REFUSE" or other[0] != "REFUSE":
        h5_open.append(vid)
nopin_dev = [c for c in cases if c["runner"] in ("statement", "cert_entry_proof") and c["inputs"].get("device_proof") is not None
             and "trust_root_pin" not in c["inputs"]]
print(f"  published device-signed statement/cert vectors without a pin: {len(nopin_dev)}, verdicts {sorted(set((c['expected_verdict'], c.get('expected_refusal')) for c in nopin_dev))}")
if any(c["expected_verdict"] == "ADMIT" for c in nopin_dev):
    h5_open.append("admit-without-pin vector")

print("== H-6")
h6_open = []
ci = [c for c in cases if c["runner"] == "statement" and c.get("expected_refusal") == "CRED_ISSUER_CLOSED"]
for v in ci:
    pol = v["inputs"]["statement"]["signatures"]["policy"]
    c = copy.deepcopy(v)
    c["inputs"]["expected_policy"] = copy.deepcopy(pol)
    got = run(c)
    print(f"  {v['id']:58s} published={run(v)}; + expected_policy=own grant policy -> {got}")
    if got != ("REFUSE", "CRED_ISSUER_CLOSED"):
        h6_open.append(v["id"])
if not ci:
    h6_open.append("no CRED_ISSUER_CLOSED statement vector")

print(f"\nH-5: {'STILL OPEN ' + str(h5_open) if h5_open else 'FIXED (pin mandatory with device_proof; vectors carry the pin; reference refuses without it)'}")
print(f"H-6: {'STILL OPEN ' + str(h6_open) if h6_open else 'FIXED for bip340 expected_policy (0x0b + durable closure now checked in that branch)'}")
if h5_open or h6_open:
    print("CONFIRMED: a draft.19 defect (H-5/H-6) still reproduces on draft.20")
    sys.exit(0)
print("NOT REPRODUCED: H-5 and H-6 no longer reproduce on draft.20 (see IDENTITY-03 for the new signer_class defect on the expected_policy path)")
sys.exit(1)
