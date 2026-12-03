#!/usr/bin/env python3
"""PoC GUARD-08 — `trusted_origin_issuer_pins`: (a) the prose-sanctioned pin forms without `registration` (bare `NameStr`,
or `{name, valid_from_height}`) trust ANY registration of the spelling, so the spec's own "re-registered same-spelling
issuer" attack cases flip from `ORIGIN_UNVERIFIED` to `ADMIT_WARD`; (b) the schema-admitted `owner_policy` member of a
structured pin is silently ignored (a pin naming the WRONG owner policy still trusts the issuer), although a published
vector note says the pin "MUST match full NamePin (name, registration, owner_policy)".

Claim
-----
Origin class, ward status and every guardianship authority derive from the origin issuer pin.  SPEC-04 §2.1(1) keeps
"bare name strings ... a backwards-compatible shorthand" and makes `registration` optional even when
`valid_from_height` is set; `schemas/runner-contract.schema.json#/$defs/TrustedOriginIssuerPin` requires only `name`.
`valid_from_height` is advertised as "closing pre-acquisition seller forgery", but without `registration` it does not
stop a stranger who re-registers the expired spelling after that height.  `owner_policy` has no specified or
implemented semantics.  (Verifier-local configuration: fixable without wire changes — LOW.)

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
- spec/SPEC-04-origin-and-guardianship.md:35   `trusted_origin_issuer_pins: list[TrustedOriginIssuerPin | NameStr]`,
  "structured entries carry `{name, registration?, owner_policy?, valid_from_height?}` and bare name strings remain a
  backwards-compatible shorthand when `valid_from_height` is omitted"
- schemas/runner-contract.schema.json  `$defs/TrustedOriginIssuerPin` (`required: ["name"]`)
- tools/seallink_verifier.py:4913-4930  `_is_trusted_origin_issuer` (compares `name`, optional `registration`,
  optional `valid_from_height`; never `owner_policy`)
- vectors/security-conformance.json  cases `d10-b1-reregistered-origin-issuer-same-spelling-refuse` and
  `d8-r2-05-trusted-origin-issuer-pin-wrong-registration-refuse` (note: "MUST match full NamePin (name, registration,
  owner_policy)")

Scenario
--------
Run the two published attack cases unchanged except for the verifier-local pin list, then run trace-02 with a
structured pin whose `owner_policy` is an unrelated key.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys


def _repo_root(start: str) -> str:
    cur = os.path.abspath(start)
    while True:
        if os.path.exists(os.path.join(cur, "tools", "seallink_verifier.py")):
            return cur
        nxt = os.path.dirname(cur)
        if nxt == cur:
            raise SystemExit("repo root not found")
        cur = nxt


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = args.repo or _repo_root(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

suite = json.load(open(os.path.join(ROOT, "vectors", "security-conformance.json")))
by_id = {c["id"]: c for c in suite["cases"]}
ok = True

print("(a) published re-registration attack cases under prose-sanctioned pin forms")
for cid in ("d10-b1-reregistered-origin-issuer-same-spelling-refuse", "d8-r2-05-trusted-origin-issuer-pin-wrong-registration-refuse"):
    case = by_id[cid]
    iss = case["inputs"]["origin_bundle"]["origin"]["payload"]["issuer"]
    print(f"  {cid}")
    print(f"     pinned registration {case['inputs']['trusted_origin_issuer_pins'][0]['registration']['txid'][:12]}…  vs  origin.issuer registration {iss['registration']['txid'][:12]}…")
    for label, pins, want in (
        ("structured pin as published", case["inputs"]["trusted_origin_issuer_pins"], ("REFUSE", "ORIGIN_UNVERIFIED")),
        ("bare NameStr shorthand", [iss["name"]], ("ADMIT_WARD", None)),
        ("{name, valid_from_height: 0}", [{"name": iss["name"], "valid_from_height": 0}], ("ADMIT_WARD", None)),
    ):
        mutated = copy.deepcopy(case)
        mutated["inputs"]["trusted_origin_issuer_pins"] = pins
        got = bss.execute_security_case(mutated)
        print(f"     {label:30s} -> {got}")
        ok = ok and got == want

print("\n(b) structured pin with the right (name, registration) but an UNRELATED owner_policy (trace-02)")
t2 = json.load(open(os.path.join(ROOT, "vectors", "trace-02-guardian-succession-assent.json")))
bundle = {
    "origin": t2["origin"]["object"], "origin_anchor_txid": t2["origin_anchor_txid"],
    "name_binding": t2["name_binding"]["object"], "name_binding_txid": t2["name_binding_txid"],
    "guardian_records": [t2["stage_0_initial_activation"]["guardian_record"]["object"], t2["stage_1_appointment"]["guardian_record"]["object"]],
    "guardian_assents": [t2["stage_0_initial_activation"]["guardian_assent"]["object"], t2["stage_1_appointment"]["guardian_assent"]["object"]],
    "roster_records": [t2["roster_transition"]["roster_record"]["object"]],
    "initial_guardian_disclosures": {"1": t2["initial_guardian_1_disclosure"]},
    "opened_majority_unix": t2["majority_disclosure"]["majority_obj"]["majority_unix"],
    "majority_salt_hex": t2["majority_disclosure"]["salt_hex"],
}
pin = t2["trusted_origin_issuer_pins"][0]
stranger = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("guard-08:unrelated-owner"))}
for label, p, want in (
    ("pin as published", pin, "ADMIT_WARD"),
    ("pin with unrelated owner_policy", {**pin, "owner_policy": stranger}, "ADMIT_WARD"),
    ("pin with wrong registration (control)", {**pin, "registration": {"txid": "ab" * 32, "vout": 0}}, "ORIGIN_UNVERIFIED"),
):
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=[p])
    st, err = v.verify_origin_and_status(copy.deepcopy(bundle), sv.ChainView(copy.deepcopy(t2["chain_state"])))
    got = err or "ADMIT_" + st["capacity"].upper()
    print(f"     {label:38s} -> {got}")
    ok = ok and got == want

print()
if ok:
    print("CONFIRMED: registration-less issuer pins (bare name, or name+valid_from_height) admit a re-registered same-spelling "
          "origin issuer, and a structured pin's owner_policy is ignored")
    sys.exit(0)
print("NOT REPRODUCED: pin semantics differ from the claim")
sys.exit(1)
