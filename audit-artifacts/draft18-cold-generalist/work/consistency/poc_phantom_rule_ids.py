#!/usr/bin/env python3
"""PoC (consistency, proposed LOW): security vectors cite rule IDs that do not exist.

archive/rule-inventory.md:7 claims a "Complete Per-Rule Conformance Index (123 Declared `SL-*` Rules)" and
SPEC-00 §5.1 (SL-ARCH-010) makes vectors part of the single source of truth. Every case in
vectors/security-conformance.json carries `rules[]` traceability tags, but the runner contract only checks
their *shape* (schemas/runner-contract.schema.json `$defs/RuleId` = pattern ^SL-[A-Z]+-[0-9]{3}$), so
undeclared IDs pass validation and speclint. This PoC lists every cited rule ID that is declared nowhere in
spec/SPEC-0*.md, profiles/PROFILE-*-v1.md or the rule inventory (whole families SL-AUTH-*, SL-CRED-*,
SL-LOG-* do not exist).

Fix: retag the affected cases with the real owning rules (e.g. SL-CRED-004 -> SL-CONT-009 for 0x0b,
SL-LOG-002 -> SL-CONT-012) and make RuleId an enum generated from the inventory (or have speclint check it).
"""
import collections
import glob
import json
import os
import re
import sys

sys.dont_write_bytecode = True  # read-only PoC: never write .pyc into tools/

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
os.chdir(ROOT)


def main() -> int:
    prose = "".join(open(p, encoding="utf-8").read()
                    for p in sorted(glob.glob("spec/SPEC-0*.md")) + sorted(glob.glob("profiles/PROFILE-*-v1.md")))
    declared_in_prose = set(re.findall(r"`(SL-[A-Z]+-\d{3})`", prose))
    inv = set(re.findall(r"^\| `(SL-[A-Z]+-\d{3})`", open("archive/rule-inventory.md", encoding="utf-8").read(), re.M))
    print(f"rule IDs in normative prose: {len(declared_in_prose)}; rows in archive/rule-inventory.md: {len(inv)}")
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))["$defs"]
    print(f"runner-contract RuleId: {rc['RuleId']}")
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))["cases"]
    phantom = collections.defaultdict(list)
    for c in sec:
        for r in c["rules"]:
            if r not in inv and r not in declared_in_prose:
                phantom[r].append(c["id"])
    total = sum(len(v) for v in phantom.values())
    for r in sorted(phantom):
        print(f"  {r}: cited by {len(phantom[r])} cases, e.g. {phantom[r][:2]}")
    fams = sorted({r.rsplit('-', 1)[0] for r in phantom})
    print(f"phantom rule families: {fams} (prefixes declared in prose: "
          f"{sorted({r.rsplit('-', 1)[0] for r in declared_in_prose})})")
    if phantom:
        print(f"CONFIRMED: {len(phantom)} undeclared rule IDs are cited {total} times by "
              f"{len({c for v in phantom.values() for c in v})} security-conformance cases")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
