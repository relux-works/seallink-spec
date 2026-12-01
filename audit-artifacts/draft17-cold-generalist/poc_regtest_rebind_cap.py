#!/usr/bin/env python3
"""PoC (LOW): SPEC-02 §1.2 caps `voluntary_rebind_max_delay_blocks <= D - 1000` for every registered
LedgerBindingProfile with no regtest exemption, yet §2.1 registers regtest with D = 30 and a cap of
35000; the reference silently exempts regtest (tools/seallink_verifier.py:1496 `if not self.is_regtest`).
On regtest a 0x13 with the minimum 144-block window therefore always outlives B_1's 30-block
expiry, contradicting the stated invariant "B_1 cannot expire before its cancellation window closes".
Run: python3 audit-artifacts/draft17-cold-generalist/poc_regtest_rebind_cap.py
"""
import re, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import seallink_verifier as sv  # noqa: E402
s02 = (ROOT / "spec/SPEC-02-ledger-and-names.md").read_text()
cap_rule = re.search(r"`voluntary_rebind_max_delay_blocks` \(capped at `<= D - 1000`[^)]*\)", s02).group(0)
print("SPEC-02 §1.2:", cap_rule)
rt = sv.DEFAULT_BINDING_PROFILES["regtest"]
print(f"regtest profile: D={rt.name_expiry_blocks}, voluntary_rebind_max_delay_blocks={rt.voluntary_rebind_max_delay_blocks}, "
      f"cap D-1000={rt.name_expiry_blocks - 1000}")
try:
    sv.LedgerBindingProfile(**{**rt.__dict__, "is_regtest": False})
    enforced = False
except ValueError as e:
    enforced = True
    print("same parameters with is_regtest=False ->", e)
if rt.voluntary_rebind_max_delay_blocks > rt.name_expiry_blocks - 1000 and enforced and "regtest" not in cap_rule:
    print("\nCONFIRMED: normative cap is violated by the normative regtest profile; code exempts regtest silently.")
    sys.exit(1)
print("not reproduced")
