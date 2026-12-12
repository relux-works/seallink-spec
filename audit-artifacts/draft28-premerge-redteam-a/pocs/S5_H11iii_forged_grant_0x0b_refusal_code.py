#!/usr/bin/env python3
"""S5-H11 (iii): a forged root grant citing a 0x0b-compromised `link.grant` policy gets `WIRE_SIGNATURE` from
the reference, but the literal SPEC-06 Step 7c order yields `CRED_ISSUER_CLOSED`.

ID:        S5-H11 (sub-item iii)
Class:     II (refusal-code determinism: literal prose order vs reference; no vector pins the forged variant)
Severity:  LOW (both outcomes are non-closing refusals with zero journal writes; no authorization impact)

Claim
-----
SPEC-06:160 (Step 7c): "For autonomous issuers: verify live `0x0b` compromise status (`CRED_ISSUER_CLOSED`)
BEFORE checking canonical `link.grant` policy hash continuity (`NAME_ROLE_CHANGED`; an unauthenticated grant
citing a retired role refuses `WIRE_SIGNATURE` with ZERO closures written), and verify `issuer.role_policy`
matches `link.grant` and equals `root_grant.signatures.policy` (`WIRE_SIGNATURE`)."  The WIRE_SIGNATURE carve-out
for unauthenticated grants is stated only for a *retired* role; the 0x0b status check is ordered first.  The
reference evaluates the 0x0b status ONLY if the root grant is actually signed under the cited policy
(tools/seallink_verifier.py:21310-21311, comment "M-8 + D21-FIX-24"), so an attacker-signed copy of a genuine
grant payload whose `issuer.role_policy` is the 0x0b-compromised live policy returns `WIRE_SIGNATURE`
(tools/seallink_verifier.py:21348-21354), whereas a literal clean-room 7c returns `CRED_ISSUER_CLOSED` (with zero
writes, per SPEC-06:210).  Writes are correct in both (zero for the forgery, +1 role closure for the honest grant),
so this is S5-H11's write question answered "Class III" plus a refusal-code divergence.

Anchors:  spec/SPEC-06-grants-and-delegation.md:160, :210; tools/seallink_verifier.py:21252-21290 (signature
          matching), :21310-21326 (0x0b gated on `sig_matched_presented`), :21348-21354 (WIRE_SIGNATURE);
          vector security-conformance-03 `d13-m8-role-a-to-b-to-a-plus-0x0b-refuses-cred-issuer-closed` (honest variant).
Fix:      Either state in SPEC-06:160 that the 0x0b check applies only to a grant authenticated under the cited
          policy (unauthenticated -> WIRE_SIGNATURE, zero writes) or return CRED_ISSUER_CLOSED without a write for
          the forged variant; add a vector pinning the chosen code.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402,F401

ID = "S5-H11"
CASE_ID = "d13-m8-role-a-to-b-to-a-plus-0x0b-refuses-cred-issuer-closed"


def check(cond: bool, msg: str) -> None:
    if not cond:
        print(f"FAIL: {msg}")
        print(f"RESULT: NOT-REPRODUCED {ID}")
        sys.exit(1)
    print(f"ok: {msg}")


spec = (ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8").splitlines()[159]
i_0b = spec.find("verify live `0x0b` compromise status (`CRED_ISSUER_CLOSED`) BEFORE")
i_sig = spec.find("equals `root_grant.signatures.policy` (`WIRE_SIGNATURE`)")
check(spec.lstrip().startswith("- 7c.") and 0 <= i_0b < i_sig,
      "SPEC-06:160 orders the 0x0b check (CRED_ISSUER_CLOSED) before policy/signature matching (WIRE_SIGNATURE)")
check("an unauthenticated grant citing a retired role refuses `WIRE_SIGNATURE`" in spec
      and "citing a compromised" not in spec,
      "the unauthenticated -> WIRE_SIGNATURE carve-out is stated only for a retired role")

vec = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text(encoding="utf-8"))
honest = copy.deepcopy(next(c for c in vec["cases"] if c["id"] == CASE_ID))
root_env = honest["inputs"]["bundle"]["grants"][0]
cited = root_env["payload"]["issuer"].get("role_policy")
check(isinstance(cited, dict) and cited == root_env["signatures"]["policy"],
      "honest root grant cites issuer.role_policy == its signing policy (the policy later broken by 0x0b)")

# Control: the honest grant reaches 7c, is refused CRED_ISSUER_CLOSED and durably records the role closure.
check(bss.execute_security_case(copy.deepcopy(honest)) == ("REFUSE", "CRED_ISSUER_CLOSED"),
      "[control] honest grant -> CRED_ISSUER_CLOSED")
h_flags = copy.deepcopy(honest)
h_flags["inputs"]["expect_zero_closures"] = True
check(bss.execute_security_case(h_flags) == ("REFUSE", "UNEXPECTED_CLOSURES:1"),
      "[control] honest grant writes exactly one (authenticated) closure")

# Forgery: identical payload (same cited compromised role_policy), signed by an attacker key.
forged = copy.deepcopy(honest)
forged["inputs"]["bundle"]["grants"][0] = sl.sign_envelope(copy.deepcopy(root_env["payload"]),
                                                           [sl.deterministic_privkey("s5-h11-iii-attacker")])
forged["inputs"]["expect_zero_closures"] = True
forged["inputs"]["expect_zero_writes"] = True
got = bss.execute_security_case(forged)
print(f"   forged grant (same payload, attacker signature) -> {got}")
check(got == ("REFUSE", "WIRE_SIGNATURE"),
      "[divergence] reference: WIRE_SIGNATURE with zero writes (literal Step 7c order: CRED_ISSUER_CLOSED, zero writes)")

print(f"RESULT: CONFIRMED {ID}")
sys.exit(0)
