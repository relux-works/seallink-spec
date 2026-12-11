#!/usr/bin/env python3
"""F-02: superseded historical owner-authored name values — SPEC-03 §1.2 (D26-FIX-11 / H-S2-14) and SPEC-02 require
duplicate-key / case-fold reserved-alias rejection on ALL owner-authored updates "across resolve_name, role-policy walks,
and Tier-2 SPV"; PROFILE-artifact-v1 (the Tier-2 SPV profile) says superseded values require "strictly <= 520 B + valid
Restricted JCS (strict no-LF)" and only the terminal value must pass name-value.schema.json (where the alias ban lives).
ADR-017's Decision repeats the PROFILE wording.

Usage: python3 -I f02_superseded_casefold_scope.py [REPO_ROOT]   -> RESULT: CONFIRMED if the contradiction is present.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d27-cold-ced2a8-f")


def find(rel, needle):
    for i, l in enumerate((ROOT / rel).read_text("utf-8").splitlines(), 1):
        if needle in l:
            return i, l
    return None, None


chk = {
    "SPEC-03 §1.2 (incl. case-fold, incl. Tier-2 SPV)": ("spec/SPEC-03-identity-and-custody.md",
        "across `resolve_name`, role-policy walks, and Tier-2 SPV, superseded historical owner-authored values enforce **`<= 520` B + valid UTF-8/Restricted JCS + duplicate-key / case-fold reserved-alias rejection**"),
    "SPEC-02 (case-fold across ALL owner-authored updates)": ("spec/SPEC-02-ledger-and-names.md",
        "enforced across **ALL** owner-authored updates including superseded historical updates"),
    "PROFILE-artifact-v1 Tier-2 (strictly 520 B + JCS only)": ("profiles/PROFILE-artifact-v1.md",
        "superseded historical owner-authored values require strictly `<= 520` B + valid Restricted JCS (strict no-LF), and the terminal evaluated owner-authored value MUST additionally pass `schemas/name-value.schema.json`"),
    "ADR-017 Decision (strictly 520 B + JCS only)": ("decisions/ADR-017-520-byte-name-value-budget-and-owner-policy-stability.md",
        "superseded historical owner-authored values enforce strictly `<= 520 B` + valid Restricted JCS while full `name-value.schema.json`"),
}
res = {}
for k, (rel, needle) in chk.items():
    n, l = find(rel, needle)
    res[k] = n
    print(f"[{k}] {rel}:{n if n else 'NOT FOUND'}")
# where the alias ban lives
sch = (ROOT / "schemas/name-value.schema.json").read_text("utf-8")
print(f"[schema] name-value.schema.json carries the case-fold alias enum (contains '\"Link\"'): {'\"Link\"' in sch}")
confirmed = bool(res["SPEC-03 §1.2 (incl. case-fold, incl. Tier-2 SPV)"] and res["PROFILE-artifact-v1 Tier-2 (strictly 520 B + JCS only)"])
print("RESULT: CONFIRMED" if confirmed else "RESULT: REFUTED")
