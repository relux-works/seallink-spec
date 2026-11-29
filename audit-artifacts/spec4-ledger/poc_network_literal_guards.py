#!/usr/bin/env python3
"""PoC (LOW): security / consensus guards keyed on the literal string "main" instead of `not profile.is_regtest`.

SPEC-02 §1.2(2): "security checks (clock_mode="operational", mandatory trusted_checkpoint, difficulty retargets) MUST
key strictly on `not profile.is_regtest` (NEVER on `network == "main"`)".
SPEC-02 §4(3):   "on all non-regtest profiles (not profile.is_regtest), operational wall-clock mode is MANDATORY and
deterministic test-clock overrides are FORBIDDEN".

(a) tools/nc_rpc_adapter.py:358  `if network == "main" and clock_mode != "operational": raise` — any other
    non-regtest network identifier (a registered `<slug>:<net>` such as "nmc:main", or "testnet") may run the observer
    on the deterministic test clock. (The reference verifier still refuses the resulting view via
    `clock_source == "regtest_deterministic"`, seallink_verifier.py:1798, so this is defence-in-depth only.)
(b) tools/seallink_ref.py:3733-3737, 3752-3763, 3771-3773 — `_check_namecoin_version_rules` /
    `_height_allows_auxpow` select Namecoin mainnet rules only for the literal "main". The Tier-2 verifier passes
    `network=pp["network"]` (seallink_verifier.py:8042, 8045), so on a REGISTERED non-regtest profile with another
    identifier the BIP-34/65/66 base-version thresholds are skipped and nAuxpowStartHeight / nLegacyBlocksBefore fall
    back to the regtest values (0) — while the retarget code right next to it (8058-8066) is keyed on `is_regtest`.
Exit 0 == reproduced.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import nc_rpc_adapter as nca  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ok = True
print("(a) ColdNamecoinObserver(clock_mode='regtest_deterministic') per network identifier")
rpc = lambda method, *args: None  # noqa: E731 - the constructor performs no RPC
res: dict[str, str] = {}
for net in ("main", "nmc:main", "testnet", "regtest"):
    try:
        nca.ColdNamecoinObserver(rpc, [("peer", rpc)], network=net, clock_mode="regtest_deterministic")
        res[net] = "constructed"
    except ValueError as exc:
        res[net] = f"ValueError({exc})"
    print(f"    network={net!r:11s} -> {res[net]}")
ok &= res["main"].startswith("ValueError") and res["nmc:main"] == "constructed" and res["testnet"] == "constructed"

print()
print("(b) header version / AuxPoW-start rules for a registered non-regtest profile named 'nmc:main'")
prof = sv.LedgerBindingProfile(network="nmc:main", is_regtest=False, name_expiry_blocks=36000,
                               voluntary_rebind_max_delay_blocks=35000, supports_namecoin_spv=True)
v = sv.Tier1Verifier(pinned_network="nmc:main", extra_binding_profiles={"nmc:main": prof},
                     enabled_modules={"core", "artifact-notarization"})
print(f"    verifier.binding_profile.is_regtest = {v.binding_profile.is_regtest} (mainnet-grade checks expected)")
rows = [
    ("base version 2 at height 400000 (BIP65 => >= 4 on main)", dict(n_ver=0x00010002, height=400000, is_auxpow=False)),
    ("base version 3 at height 400000 (BIP65 => >= 4 on main)", dict(n_ver=0x00010003, height=400000, is_auxpow=False)),
    ("legacy nVersion=1 at height 100 (allowed < 19200 on main)", dict(n_ver=1, height=100, is_auxpow=False)),
]
for label, kw in rows:
    m = sl._check_namecoin_version_rules(network="main", **kw)
    c = sl._check_namecoin_version_rules(network="nmc:main", **kw)
    print(f"    {label:58s} main -> {m!s:5s}  'nmc:main' -> {c}")
    ok &= m != c
a_main, a_c = sl._height_allows_auxpow(100, "main"), sl._height_allows_auxpow(100, "nmc:main")
print(f"    {'AuxPoW header allowed at height 100 (start = 19200 on main)':58s} main -> {a_main!s:5s}  'nmc:main' -> {a_c}")
ok &= a_main is False and a_c is True

print()
if ok:
    print("[CONFIRMED] guards keyed on the literal 'main': the observer clock guard and the Tier-2 header version / AuxPoW-start "
          "rules do not apply to other registered non-regtest network identifiers")
    sys.exit(0)
print("[NOT-REPRODUCED]")
sys.exit(1)
