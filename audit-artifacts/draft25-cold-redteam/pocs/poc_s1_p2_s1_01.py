#!/usr/bin/env python3
"""
PoC for P2-S1-01 (New Phase-2 Finding — Class I Spec + Implementation Bug, LOW):
Unconstrained `NameValue.nostr.relays` Map Keys Accept Arbitrary Non-Pubkey, Empty,
Off-Curve 64-Hex, and Cold `owner_policy` Keys in Both `schemas/name-value.schema.json`
and `Tier1Verifier._check_name_value_disjointness()`.

Demonstrates against unmodified tools/seallink_verifier.py with strict Draft 2020-12
JSON Schema validation ENABLED:
  1. `schemas/name-value.schema.json:64-71` defines `nostr.relays` with `additionalProperties`
     and NO `propertyNames` constraint, and `Tier1Verifier._check_name_value_disjointness()`
     (seallink_verifier.py:3382-3388) validates ONLY `n_relays.values()` (the RelayUri lists)
     while NEVER validating `n_relays.keys()`!
  2. Consequently, a Namecoin name value whose `nostr.relays` map keys are:
     - an arbitrary non-hex string (`"not-a-pubkey"`),
     - an empty string (`""`),
     - an off-curve 64-hex string (`"ff"*32`), and
     - the cold `owner_policy` x-only pubkey itself,
     PASSES BOTH strict Draft 2020-12 `name-value.schema.json` validation AND
     `Tier1Verifier._parse_update_value()`!
  3. Negative controls:
     - Off-curve `"ff"*32` in `nostr.names.alice` IS rejected with `NAME_VALUE_INVALID`
       (seallink_verifier.py:3393-3395);
     - Private SSRF relay URL `"wss://127.0.0.1/"` inside `nostr.relays` values IS rejected
       with `NAME_VALUE_INVALID` (seallink_verifier.py:3387-3388).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def _mk_upd(owner_pol: dict, val_obj: dict) -> dict:
    spk, _ = sl.compile_script_policy(owner_pol)
    return {
        "owner_policy": owner_pol,
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk, name=b"id/alice", value=sl.jcs_encode(val_obj)).hex(),
    }


def main() -> None:
    assert sv.jsonschema_available(), "strict Draft 2020-12 jsonschema must be available"
    v_core = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True, enabled_modules={"core"})

    owner_sk = sl.deterministic_privkey("p2-s1-01-owner")
    owner_pol = {"kind": "key", "pk": sl.compressed_pubkey(owner_sk)}
    owner_xonly = sl.xonly_pubkey(owner_sk)
    nostr_root = sl.xonly_pubkey(sl.deterministic_privkey("p2-s1-01-nostr"))
    off_curve = "ff" * 32
    assert not sl.is_valid_xonly_pubkey(off_curve)

    # 1. Exploit: non-pubkey, empty, off-curve 64-hex, and owner_xonly keys in nostr.relays ALL PASS!
    val_bad_keys = {
        "nostr": {
            "names": {"_": nostr_root},
            "relays": {
                "": ["wss://relay.example.com"],
                "not-a-pubkey": ["wss://relay.example.com"],
                off_curve: ["wss://relay.example.com"],
                owner_xonly: ["wss://relay.example.com"],
            },
        }
    }
    assert len(sl.jcs_encode(val_bad_keys)) <= 520
    assert sv.validate_against_schema("schemas/name-value.schema.json", val_bad_keys) is None
    parsed, err = v_core._parse_update_value(_mk_upd(owner_pol, val_bad_keys), "id/alice")
    assert err is None and parsed == val_bad_keys, f"expected unconstrained nostr.relays keys to pass, got {err}"

    # === NEGATIVE CONTROLS ===
    # NC1: Off-curve 64-hex in nostr.names.alice IS rejected with NAME_VALUE_INVALID
    val_bad_name_pk = {"nostr": {"names": {"_": nostr_root, "alice": off_curve}}}
    _, err_nc1 = v_core._parse_update_value(_mk_upd(owner_pol, val_bad_name_pk), "id/alice")
    assert err_nc1 == "NAME_VALUE_INVALID"

    # NC2: Private SSRF RelayUri in nostr.relays values IS rejected with NAME_VALUE_INVALID
    val_bad_relay = {"nostr": {"names": {"_": nostr_root}, "relays": {nostr_root: ["wss://127.0.0.1/"]}}}
    _, err_nc2 = v_core._parse_update_value(_mk_upd(owner_pol, val_bad_relay), "id/alice")
    assert err_nc2 == "NAME_VALUE_INVALID"

    print("PASS P2-S1-01: Unconstrained NameValue.nostr.relays map keys (empty, non-pubkey, off-curve, owner_xonly) and negative controls verified.")


if __name__ == "__main__":
    main()
