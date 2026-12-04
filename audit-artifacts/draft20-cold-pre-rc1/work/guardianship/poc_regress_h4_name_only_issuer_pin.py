#!/usr/bin/env python3
"""Regression check for draft.19 H-4 (name-only trusted_origin_issuer_pins follow a name across expiry and
re-registration) - port of draft.19 work/ledger/poc_name_only_origin_issuer_pin_follows_reregistration.py and
work/guardianship/poc_issuer_pin_shorthand_and_ignored_owner_policy.py to the draft.20 closed pin
{name, registration, valid_from_height?}.

Scenario: published ADMIT vector `d7-bnd-majority-mtp-lt-t-admit-ward` (origin signed by issuer name N, registration R1)
plus an older lineage R0 of the same spelling that expired before R1 was registered by somebody else.
Prints CONFIRMED (exit 0) only if some pin shape still lets the R1-signed origin through for an operator who meant
R0 (i.e. the draft.19 defect reproduces); otherwise NOT REPRODUCED (exit 1) = fixed.  Offline, read-only.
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
REPO = os.path.abspath(ap.parse_args().repo or find_repo(os.path.dirname(__file__)))
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

h32 = lambda s: sl.sha256(("h4-port:" + s).encode()).hex()  # noqa: E731
cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
base = copy.deepcopy(cases["d7-bnd-majority-mtp-lt-t-admit-ward"])
del cases
inp = base["inputs"]
pin_r1 = inp["trusted_origin_issuer_pins"][0]
print("published pin shape:", sorted(pin_r1))
name = pin_r1["name"]
chain = inp["chain"]
r1_lin = chain["names"][name]
h_fu_r1 = r1_lin["updates"][0]["confirmed_height"]
d_exp = sv.DEFAULT_BINDING_PROFILES["main"].name_expiry_blocks
old_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("h4-port:genuine-owner"))}
r0 = {"txid": h32("r0"), "vout": 0}
h0 = h_fu_r1 - d_exp - 2000
r0_lin = sv.make_name_history(name, r0, old_pol, {"link": {"cred": sl.xonly_pubkey(sl.deterministic_privkey("h4-port:genuine-cred"))}},
                              first_height=h0, update_height=h0 + 1000)
for u in r0_lin["updates"]:
    u["block_hash"] = h32(f"blk-{u['confirmed_height']}")
    chain["blocks"][u["block_hash"]] = u["confirmed_height"]
chain.setdefault("name_registrations", {})[name] = [r0_lin, copy.deepcopy(r1_lin)]
print(f"name {name!r}: R0 registered h={h0} (expired), R1 re-registered h={h_fu_r1} by another key and signs the origin")


def run(pins):
    c = copy.deepcopy(base)
    c["inputs"]["trusted_origin_issuer_pins"] = pins
    try:
        sv.Tier1Verifier(trusted_origin_issuer_pins=pins)  # constructor gate (init_verifier runner semantics)
    except ValueError:
        return ("REFUSE", "ORIGIN_UNVERIFIED (init_verifier: pin rejected)")
    return bss.execute_security_case(c)


res = {
    "{name, registration: R1}  (published)": run([pin_r1]),
    "{name, registration: R0}  (operator meant R0)": run([{"name": name, "registration": r0}]),
    "\"<name>\" bare NameStr shorthand": run([name]),
    "{name} registration omitted": run([{"name": name}]),
    "{name, registration: R0, owner_policy}": run([{"name": name, "registration": r0, "owner_policy": old_pol}]),
}
for k, r in res.items():
    print(f"  pin {k:<46} -> {r}")
vals = list(res.values())
leak = [k for k, r in list(res.items())[1:] if r[0].startswith("ADMIT")]
if leak:
    print(f"CONFIRMED: pin shape(s) {leak} still admit the origin of a re-registered issuer name")
    sys.exit(0)
assert vals[0][0] == "ADMIT_WARD", vals[0]
print("NOT REPRODUCED: draft.20 rejects bare-name / registration-less / owner_policy pins at construction and an R0 pin refuses "
      "the R1-signed origin (ORIGIN_UNVERIFIED) - H-4 fixed in prose, runner-contract schema and reference")
sys.exit(1)
