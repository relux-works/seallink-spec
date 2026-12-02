#!/usr/bin/env python3
"""PoC: registry/key-roles.json does not model SPEC-04's institutional seal roles and mis-assigns their operations.

SPEC-03 §2: "All 25 key roles ... are authoritatively fixed in registry/key-roles.json (SL-IDEN-005)"; SL-ARCH-006: "Every key role has a
closed set of permitted signing domains (registry/key-roles.json ...)".  SPEC-04 defines distinct on-chain signers disposer_pk, arbiter_pk,
challenger_pk (§3.1), the guardian's own seal key (guardian_seal_pk inside active/pending policies), plus status_seal / binding_seal holders.
SPEC-04 §3.4: 0x12 and 0x0d are co-signed by disposer_pk AND arbiter_pk; 0x0e is signed by the guardian via the CSV branch; the guardian's
seal key otherwise only resigns its own active seal.  §3.5: 0x0f by disposer+arbiter.  §6: 0x0c recovery by disposer+arbiter.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_key_roles_guardianship.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

kr = json.loads(Path("registry/key-roles.json").read_text(encoding="utf-8"))
roles = {r["role"]: r for r in kr["roles"]}
spec03 = Path("spec/SPEC-03-identity-and-custody.md").read_text(encoding="utf-8")
spec04 = Path("spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
assert "All 25 key roles" in spec03
print(f"[registry] {len(roles)} roles: {sorted(roles)}")
missing = [r for r in ("disposer", "challenger") if r not in roles]
print("[registry] SPEC-04 signer roles absent from key-roles.json:", missing)
for needle in ("`disposer_pk`", "`challenger_pk`"):
    print(f"[spec] SPEC-04 mentions {needle}: {spec04.count(needle)} times")
gs_ops = roles["guardian_seal"]["allowed_operations"]
arb_ops = roles["arbiter"]["allowed_operations"]
print("[registry] guardian_seal.allowed_operations:", gs_ops)
print("[registry] arbiter.allowed_operations:", arb_ops)
assert "Both `disposer_pk` and `arbiter_pk` co-sign one PSBT spending `vacant_utxo` (`both_of_2`), creating `active_policy` at `active_vout`, and anchoring `content_addr(seallink-guardian/1)` in `OP_RETURN 0x12`" in spec04
print("[spec] SPEC-04 §3.4(1): 0x12 is co-signed by disposer_pk AND arbiter_pk")
gs_claims_inst = [op for op in gs_ops if any(t in op for t in ("0x12", "0x0d", "0x0f", "0x0c"))]
arb_has_0x12 = any("0x12" in op for op in arb_ops)
print("[check] guardian_seal is granted disposer/arbiter-only operations:", gs_claims_inst)
print("[check] arbiter role lists 0x12 (which it must co-sign):", arb_has_0x12)
if missing == ["disposer", "challenger"] and gs_claims_inst and not arb_has_0x12 and len(roles) == 25:
    print("CONFIRMED: key-roles.json has no disposer/challenger roles, attributes 0x12/0x0d/0x0f/0x0c to the guardian's own seal key, "
          "and omits 0x12 from the arbiter role it must co-sign")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
