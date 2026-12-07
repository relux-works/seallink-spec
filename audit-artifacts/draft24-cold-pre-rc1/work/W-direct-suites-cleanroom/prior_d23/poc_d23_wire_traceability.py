#!/usr/bin/env python3
"""PoC (slice H, LOW): traceability of the draft.23 wire/SSRF changes.
 a. The 3 new D23-FIX-07e vectors (security-conformance d23-fix07e-ssrf-locator-{trailing-dot,octal-ipv4,integer-ipv4}
    -refuse) cite "SPEC-01 §6.4" in their notes -- SPEC-01 has no §6.4 (the rule is §7 Step 9b.2) -- and carry
    rules=['SL-WIRE-007'] (the uint53 number-form rule); d19-mc1-wire-sigset-offcurve-sig-entry-pk (WIRE_KEY) carries
    rules=['SL-WIRE-005'] (the string code-point rule).  CONFORMANCE §4 relies on these tags for the rule-coverage audit.
 b. CHANGELOG.md:19 (07e) says "Documented `is_valid_rp_id` trailing-dot & non-canonical IPv4 SSRF rejection (SPEC-01 §7,
    registry/locator-schemes.json)"; draft.23 left is_valid_rp_id / RpIdStr (SPEC-01 §4.1 rule 1, common.schema.json)
    byte-identical and added no rp_id vector -- the §7 change is the locator <public-host> rule.
RESULT: CONFIRMED iff a and b are observed.  Uses read-only `git show 20750ef:` for the draft.22 baseline."""
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import rp, read_text, result, REPO

s01 = read_text("spec/SPEC-01-wire-and-crypto.md")
heads = re.findall(r"^#{2,4} (\d+(?:\.\d+)*)\.? ", s01, re.M)
has_64 = "6.4" in heads
with open(rp("vectors/security-conformance.json"), encoding="utf-8") as f:
    cases = {c["id"]: c for c in json.load(f)["cases"]}
ids = ["d23-fix07e-ssrf-locator-trailing-dot-refuse", "d23-fix07e-ssrf-locator-octal-ipv4-refuse",
       "d23-fix07e-ssrf-locator-integer-ipv4-refuse"]
a_notes = all("SPEC-01 §6.4" in cases[i]["note"] for i in ids)
a_rules = {i: cases[i]["rules"] for i in ids + ["d19-mc1-wire-sigset-offcurve-sig-entry-pk"]}
sl007 = re.search(r"\| `SL-WIRE-007` \| `decided` \| \*\*Number form", s01) is not None
sl005 = re.search(r"\| `SL-WIRE-005` \| `decided` \| Every string", s01) is not None
print(f"a. SPEC-01 section numbers: {heads}; has §6.4: {has_64}; notes cite 'SPEC-01 §6.4': {a_notes}; rules tags: {a_rules}; "
      f"SL-WIRE-007 is the number-form rule: {sl007}; SL-WIRE-005 is the string rule: {sl005}")
a = (not has_64) and a_notes and all(a_rules[i] == ["SL-WIRE-007"] for i in ids) and sl007 \
    and a_rules["d19-mc1-wire-sigset-offcurve-sig-entry-pk"] == ["SL-WIRE-005"] and sl005
ch = read_text("CHANGELOG.md").split("\n")[18]
old_common = json.loads(subprocess.run(["git", "show", "20750ef:schemas/common.schema.json"], cwd=REPO, capture_output=True,
                                       check=True).stdout)
new_common = json.load(open(rp("schemas/common.schema.json"), encoding="utf-8"))
rpid_same = old_common["$defs"]["RpIdStr"] == new_common["$defs"]["RpIdStr"]
old01 = subprocess.run(["git", "show", "20750ef:spec/SPEC-01-wire-and-crypto.md"], cwd=REPO, capture_output=True, check=True).stdout.decode()
rule1 = lambda t: t[t.index("1. **`rp_id` strict syntax"):t.index("2. **`authenticatorData` exact layout")]  # noqa: E731
rule1_same = rule1(old01) == rule1(s01)
d23_in_01 = [s01.count("D23-FIX-07"), "is_valid_rp_id" in s01[s01.index("Canonical `<public-host>` syntax"):s01.index("`ipfs://<cidv1>")]]
b = "is_valid_rp_id" in ch and "trailing-dot" in ch and rpid_same and rule1_same and not d23_in_01[1]
print(f"b. CHANGELOG:19 cites is_valid_rp_id: {'is_valid_rp_id' in ch}; RpIdStr unchanged vs draft.22: {rpid_same}; "
      f"SPEC-01 §4.1 rule 1 unchanged vs draft.22: {rule1_same}; 'D23-FIX-07' mentions in SPEC-01: {d23_in_01[0]} "
      f"(the <public-host> sentence mentions is_valid_rp_id: {d23_in_01[1]})")
result(a and b, "D23-FIX-07e vectors cite a non-existent SPEC-01 §6.4 and the uint53 rule SL-WIRE-007; CHANGELOG 07e "
       "describes an is_valid_rp_id change that the normative text does not contain")
