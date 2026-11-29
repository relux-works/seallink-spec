#!/usr/bin/env python3
"""
PoC 08 [MEDIUM]: Step 9a `_uses_webauthn_fido2()` (seallink_verifier.py:333-365)
  False-Triggers `ACTION_UNSUPPORTED` on 100% Valid Core Objects When
  `webauthn-fido2` Is Disabled!

Bug:
  _is_opaque_user_map() (L333-345) omits two schema-defined open user-keyed maps:
    1. `seallink-grant/1`: `capabilities[].where` (common.schema.json:824-828)
    2. `seallink-card/1`:  `avatars` (card.schema.json:17-23)
  _uses_webauthn_fido2() checks `if "authenticator_data_hex" in obj or "client_data_hex" in obj: return True`
  on every non-skipped dict.

Result:
  Both a valid Core BIP-340 `seallink-grant/1` (custom action constraining an argument
  named `authenticator_data_hex` or `client_data_hex`) AND a valid Core `seallink-card/1`
  (contextual avatar named `authenticator_data_hex` or `client_data_hex`) pass Step 8
  Draft 2020-12 JSON Schema, yet FALSE-TRIGGER Step 9a `ACTION_UNSUPPORTED` on a
  core-only verifier (`enabled_modules={"core"}`)!
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"poc08:{label}".encode()).hex()


def main() -> None:
    fx = rm._base_invocation_fixture()
    v_core = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, enabled_modules={"core"})
    v_fido = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, enabled_modules={"core", "webauthn-fido2"})

    # 1. Valid Core BIP-340 seallink-grant/1 with custom action & where key "authenticator_data_hex"
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = [{
        "action": "com.example/verify-log",
        "target": "audit:id/alice:main",
        "where": {
            "authenticator_data_hex": {"prefix": "00"},
        },
    }]
    grant_core = sl.sign_envelope(gp, [fx["_keys"]["alice_gr"]["sk"]])
    raw_grant = sl.jcs_encode(grant_core)

    # Confirm schema-valid AND passes when webauthn-fido2 is enabled (pure BIP-340 object!)
    assert sv.validate_against_schema("schemas/grant.schema.json", grant_core) is None
    ok_fido_g, _ = v_fido.verify_wire_bytes(raw_grant)
    assert ok_fido_g is True

    # Core-only verifier FALSE-TRIGGERS ACTION_UNSUPPORTED!
    ok_core_g, res_core_g = v_core.verify_wire_bytes(raw_grant)
    print(f"[1] Core BIP-340 seallink-grant/1 (where.authenticator_data_hex): core_only=({ok_core_g}, {res_core_g}), with_fido2={ok_fido_g}")
    assert (ok_core_g, res_core_g) == (False, "ACTION_UNSUPPORTED")

    # 2. Valid Core seallink-card/1 with avatars map key "client_data_hex"
    card_core = {
        "avatars": {
            "client_data_hex": {
                "bytes": 1024,
                "locators": ["https://cdn.example.org/avatar.png"],
                "mime": "image/png",
                "sha256": _h32("avatar-bytes"),
            }
        },
        "contact": "alice@example.org",
        "display": "Alice",
        "kind": "person",
        "name": "id/alice",
        "network": "main",
        "relays": ["wss://relay.example.org"],
        "replaces": 0,
        "role": "Researcher",
        "seq": 1,
        "transports": [],
        "type": "seallink-card/1",
    }
    raw_card = sl.jcs_encode(card_core)
    assert sv.validate_against_schema("schemas/card.schema.json", card_core) is None
    ok_fido_c, _ = v_fido.verify_wire_bytes(raw_card)
    assert ok_fido_c is True

    ok_core_c, res_core_c = v_core.verify_wire_bytes(raw_card)
    print(f"[2] Core seallink-card/1 (avatars.client_data_hex): core_only=({ok_core_c}, {res_core_c}), with_fido2={ok_fido_c}")
    assert (ok_core_c, res_core_c) == (False, "ACTION_UNSUPPORTED")

    print("\nCONFIRMED MEDIUM: Valid Core BIP-340 grant and Core card false-trigger Step 9a ACTION_UNSUPPORTED!")


if __name__ == "__main__":
    main()
