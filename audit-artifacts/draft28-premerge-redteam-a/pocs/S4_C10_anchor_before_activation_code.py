"""S4-C10 -- SPEC-05:124's "anchor height MUST be at least the first active height of the signing policy" names no
refusal code; the reference and the vectors use CRED_ANCHOR_MISSING.

ID(s):     S4-C10 (S4 section contradiction list C10)
Class:     II  (normative prose under-specifies the deterministic first refusal; vectors/reference pin it)
Severity:  LOW (refusal-code determinism only; the anchor is refused under every reading)

Claim.  SPEC-05:124: "For revocable 0x04 and 0x09 records, the anchor height MUST be at least the first
active height of the signing policy under the pinned registration."  No refusal code is given, contrary to
the deterministic first-refusal contract (CONFORMANCE §2.1, SPEC-01 §7), and the §4.2 numbered order
(SPEC-05:126-133) has no step for it.  The reference returns `rerr or "CRED_ANCHOR_MISSING"`
(tools/seallink_verifier.py:5470-5490) and the vectors `d28-credential-anchor-before-registration` /
`d28-notary-act-anchor-before-registration` pin CRED_ANCHOR_MISSING.  A clean-room implementation could
equally return WIRE_SIGNATURE / NAME_ROLE_CHANGED / CHAIN_FRAME_INVALID and fail the conformance rows.

Spec anchors:  spec/SPEC-05-contracts-and-credentials.md:124, :126-133, :148-153.
Code anchors:  tools/seallink_verifier.py:5470-5490 (first-activation check in verify_issuer_role_at_height).
Minimal fix:   Append "(CRED_ANCHOR_MISSING)" to SPEC-05:124 and place the check explicitly in §4.2 step 6
               (after signature authentication, before the 0x0b cutoff).
"""
import copy
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402

ID = "S4-C10"


def main() -> int:
    l124 = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()[123]
    rule = l124.split(". ")[0]  # the anchor-height requirement sentence only
    assert "the anchor height MUST be at least the first active height of the signing policy" in rule
    rule_codes = sorted(set(re.findall(r"`([A-Z][A-Z0-9_]+)`", rule)))
    other_codes = sorted(set(re.findall(r"`([A-Z][A-Z0-9_]+)`", l124)) - set(rule_codes))
    print(f"SPEC-05:124 anchor-height sentence names refusal codes: {rule_codes or 'none'} "
          f"(the rest of the paragraph names {other_codes} for the 0x0b cutoff only)")
    ok = not rule_codes

    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    by = {c["id"]: c for c in doc["cases"]}
    for cid, ctl in (("d28-credential-anchor-before-registration", "d18-pos-revocable-credential-admit"),
                     ("d28-notary-act-anchor-before-registration", "d18-pos-revocable-notary-act-admit")):
        got = bss.execute_security_case(copy.deepcopy(by[cid]))
        exp = (by[cid]["expected_verdict"], by[cid].get("expected_refusal"))
        got_c = bss.execute_security_case(copy.deepcopy(by[ctl]))
        print(f"{cid}: reference {got}, vector pins {exp}; control {ctl}: {got_c}")
        ok &= got == exp == ("REFUSE", "CRED_ANCHOR_MISSING") and got_c == ("ADMIT", None)

    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
