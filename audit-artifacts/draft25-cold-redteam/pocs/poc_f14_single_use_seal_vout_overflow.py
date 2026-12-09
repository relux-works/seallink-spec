#!/usr/bin/env python3
"""PoC for F-14 [HIGH, Class I — H5-01 (Schema + Impl)]:
single_use Grant Revocation Seal Uses Vout (max 0xFFFFFFFF) Instead of SealVout (max 0xFFFFFFFE):
  - schemas/grant.schema.json:196 types single_use revocation.seal.vout as common.schema.json#/$defs/Vout
    (maximum 4294967295) instead of SealVout (maximum 4294967294), whereas revocable grants
    (line 179 -> RevocableSeal) enforce SealVout (maximum 4294967294).
  - As a result, a single_use grant with revocation.seal.vout == 4294967295 (0xFFFFFFFF) PASSES
    strict Draft 2020-12 JSON Schema & _verify_object_wire() validation!
  - Downstream in _verify_issuance_anchor_live (seallink_verifier.py:19512), computing the
    issuance linkage output index `seal_obj["vout"] + 1` produces 4294967296 (overflowing uint32
    to 0 in clean-room Go/Rust uint32 implementations, aliasing vout 0 of the funding transaction,
    and diverging refusal codes CHAIN_TX_CONSTRUCTION vs WIRE_MEMBER).

Runs strictly offline with strict Draft 2020-12 JSON Schema validation enabled.
"""
from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def make_grant(*, kind: str, seal_vout: int) -> dict:
    sk_iss = sl.deterministic_privkey("f14-iss")
    sk_gra = sl.deterministic_privkey("f14-gra")
    sk_exec = sl.deterministic_privkey("f14-exec")
    pk_iss_33 = sl.compressed_pubkey(sk_iss)
    pk_gra_33 = sl.compressed_pubkey(sk_gra)
    pk_iss_x = sl.xonly_pubkey(sk_iss)
    pk_gra_x = sl.xonly_pubkey(sk_gra)
    pk_exec_x = sl.xonly_pubkey(sk_exec)

    if kind == "single_use":
        seal_pol = {
            "kind": "branch",
            "template": "single_use_1_of_2",
            "keys": {"issuer": pk_iss_33, "grantee": pk_gra_33},
        }
    else:
        seal_pol = {"kind": "key", "pk": pk_iss_33}

    gp = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": sv.Tier1Verifier().pinned_genesis,
        "issuer": {
            "name": "id/f14-iss",
            "registration": {"txid": h32("f14-reg"), "vout": 0},
            "owner_policy": {"kind": "key", "pk": pk_iss_33},
            "role_policy": {"m": 1, "pks": [pk_iss_x]},
        },
        "executor": {"name": "id/f14-exec", "key": pk_exec_x},
        "recipient": {"mode": "key", "key": pk_gra_x},
        "capabilities": [{"action": "mail/send", "target": "account:f14"}],
        "not_before_height": 100,
        "not_after_height": 200,
        "recent_block": h32("f14-blk"),
        "revocation": {
            "mode": "seal",
            "construction": "W",
            "kind": kind,
            "seal": {"txid": h32("f14-seal"), "vout": seal_vout, "script_policy": seal_pol},
        },
    }
    return sl.sign_envelope(gp, [sk_iss])


def main() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    assert v.enforce_schemas is True and v.require_jsonschema is True

    MAX_UINT32 = 0xFFFFFFFF  # 4294967295

    # --- EXPLOIT: single_use grant with seal.vout == 0xFFFFFFFF PASSES strict Draft 2020-12 schema & wire validation! ---
    g_su = make_grant(kind="single_use", seal_vout=MAX_UINT32)
    assert sv.validate_against_schema("schemas/grant.schema.json", g_su, require_jsonschema=True) is None
    ok_su, res_su = v._verify_object_wire(sl.jcs_encode(g_su), expected_type="seallink-grant/1")
    assert ok_su, f"Expected F-14 exploit wire PASS, got {res_su}"
    # Downstream linkage vout = seal.vout + 1 overflows uint32 (4294967296 -> 0 in uint32 clean-room verifiers)!
    linkage_vout = res_su["payload"]["revocation"]["seal"]["vout"] + 1
    assert linkage_vout == 0x100000000 and (linkage_vout & 0xFFFFFFFF) == 0

    # --- NEGATIVE CONTROL: revocable grant with the SAME seal.vout == 0xFFFFFFFF FAILS schema & wire validation (WIRE_MEMBER)! ---
    g_rev = make_grant(kind="revocable", seal_vout=MAX_UINT32)
    assert sv.validate_against_schema("schemas/grant.schema.json", g_rev, require_jsonschema=True) == "WIRE_MEMBER"
    ok_rev, err_rev = v._verify_object_wire(sl.jcs_encode(g_rev), expected_type="seallink-grant/1")
    assert not ok_rev and err_rev == "WIRE_MEMBER", (ok_rev, err_rev)

    # Confirm revocable grant with 0xFFFFFFFE succeeds (boundary check)
    g_rev_ok = make_grant(kind="revocable", seal_vout=MAX_UINT32 - 1)
    assert v._verify_object_wire(sl.jcs_encode(g_rev_ok), expected_type="seallink-grant/1")[0] is True

    print(
        "PASS F-14: Confirmed single_use revocation.seal.vout=4294967295 passes strict Draft 2020-12 "
        "schema & _verify_object_wire() (linkage_vout=4294967296 overflows uint32 -> 0) + revocable WIRE_MEMBER negative control."
    )


if __name__ == "__main__":
    main()
