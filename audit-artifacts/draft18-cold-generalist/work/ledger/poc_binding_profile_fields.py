#!/usr/bin/env python3
"""PoC L-05: LedgerBindingProfile parameter set differs across prose, runner-contract schema, vectors and reference;
two profile-owned chain parameters (K = recency_window_blocks, max_name_history_entries) are not read from the
registered profile by the reference verifier.

SPEC-02 §1.2 lists the profile fields: name_expiry_blocks, voluntary_rebind_max_delay_blocks, recency_window_blocks (K),
block_time_lag_slack_seconds, max_name_history_entries (default 4096), supports_namecoin_tier2_spv, is_regtest.
"""
from __future__ import annotations

import dataclasses
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # never write __pycache__ into the repo
sys.path.insert(0, str(ROOT / "tools"))
import seallink_verifier as sv  # noqa: E402

spec = (ROOT / "spec" / "SPEC-02-ledger-and-names.md").read_text(encoding="utf-8")
line38 = next(ln for ln in spec.splitlines() if ln.startswith("2. **Registered `LedgerBindingProfile` requirement"))
prose_fields = {f for f in re.findall(r"`([a-z0-9_]+)`", line38) if f in {
    "name_expiry_blocks", "voluntary_rebind_max_delay_blocks", "recency_window_blocks", "block_time_lag_slack_seconds",
    "max_name_history_entries", "supports_namecoin_tier2_spv", "supports_namecoin_spv", "is_regtest"}}
ref_fields = {f.name for f in dataclasses.fields(sv.LedgerBindingProfile)} - {"network"}
rc = json.loads((ROOT / "schemas" / "runner-contract.schema.json").read_text())["$defs"]["LedgerBindingProfileCfg"]
rc_fields = set(rc["properties"]) - {"network"}
vec = json.loads((ROOT / "vectors" / "security-conformance.json").read_text())
vec_fields = set()
for c in vec["cases"]:
    bp = c.get("inputs", {}).get("binding_profile") if isinstance(c.get("inputs"), dict) else None
    if isinstance(bp, dict):
        vec_fields |= set(bp) - {"network"}

print("prose  (SPEC-02:38)        :", sorted(prose_fields))
print("reference dataclass        :", sorted(ref_fields))
print("runner-contract schema     :", sorted(rc_fields), "required:", rc["required"])
print("security vectors use       :", sorted(vec_fields))
print("prose-only (absent in ref) :", sorted(prose_fields - ref_fields))
print("ref-only   (absent in prose):", sorted(ref_fields - prose_fields))

# A profile written with the prose field names is rejected by the reference
try:
    sv.LedgerBindingProfile(network="x:main", is_regtest=False, name_expiry_blocks=36000,
                            voluntary_rebind_max_delay_blocks=35000, supports_namecoin_tier2_spv=True,
                            recency_window_blocks=144, block_time_lag_slack_seconds=7200, max_name_history_entries=8192)
    prose_ok = True
except TypeError as exc:
    prose_ok = False
    print("LedgerBindingProfile(**prose field names) ->", type(exc).__name__, str(exc)[:110])

# K and the history bound registered on the profile are ignored by the verifier
bp = sv.LedgerBindingProfile(network="slchain:main", is_regtest=False, name_expiry_blocks=36000,
                             voluntary_rebind_max_delay_blocks=35000, supports_namecoin_spv=False,
                             recency_window_blocks=144, block_time_lag_slack_seconds=7200)
v = sv.Tier1Verifier(pinned_network="slchain:main", pinned_genesis="00" * 32, extra_binding_profiles={"slchain:main": bp})
print(f"registered profile K={bp.recency_window_blocks}; verifier enforces recency_k={v.recency_k} "
      f"(seallink_verifier.py `r_h < a_h <= r_h + self.recency_k`) and history bound max_history_steps={v.max_history_steps}")
src = (ROOT / "tools" / "seallink_verifier.py").read_text()
uses_profile_k = "binding_profile.recency_window_blocks" in src
print("verifier source reads binding_profile.recency_window_blocks:", uses_profile_k)

if (not prose_ok and "max_name_history_entries" in prose_fields - ref_fields
        and v.recency_k != bp.recency_window_blocks and not uses_profile_k):
    print("CONFIRMED: LedgerBindingProfile field set/naming differs between prose, runner-contract, vectors and reference; "
          "K and max_name_history_entries are verifier-local constructor knobs, not profile-owned")
    raise SystemExit(0)
print("NOT REPRODUCED")
raise SystemExit(1)
