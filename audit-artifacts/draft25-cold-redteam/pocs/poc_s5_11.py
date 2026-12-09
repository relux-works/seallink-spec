#!/usr/bin/env python3
"""
PoC for H-S5-11 (Class II — Confirmed Spec-Only / Clean-Room Divergence, MEDIUM):
`delegate.groups[].ranges[].stop_first + count <= 2^32` is enforced in reference code
(`tools/seallink_ref.py:3540`), BUT:
  1. `schemas/grant.schema.json:286,289` allows `stop_first = 4294967295` (`0xFFFFFFFF`) with
     `count = 2` (so `stop_first + count == 4294967297 > 2^32`), and unmodified
     `Tier1Verifier.verify_wire_bytes` (Steps 1..9b, strict Draft 2020-12 ON) ACCEPTS it!
  2. `spec/SPEC-06-grants-and-delegation.md §3` L100–101 explicitly caps `first + count <= 2^32`
     and `0 <= seal.vout < 0xFFFFFFFF`, while COMPLETELY OMITTING `stop_first + count <= 2^32`!
  3. A clean-room Go/Rust verifier storing `vout` as `uint32` wraps `0xFFFFFFFF + 1 -> 0`
     (colliding with `vout 0` or panicking in Rust debug), whereas `tools/seallink_ref.py:3540`
     rejects it via the undocumented code guard!
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    Tier1Verifier,
    jsonschema_available,
    validate_against_schema,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-s5-11:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {"sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk), "owner_pol": {"kind": "key", "pk": pk33}}


def _h32(lbl: str) -> str:
    return sl.sha256(f"poc-s5-11:{lbl}".encode("utf-8")).hex()


def main() -> int:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"
    ver = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enforce_schemas=True, require_jsonschema=True)

    # 1. Confirm SPEC-06 §3 caps `first + count` while omitting `stop_first + count`
    spec06 = (ROOT / "spec/SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8")
    assert "first + count <= 2^32" in spec06
    assert "stop_first + count" not in spec06, "SPEC-06 unexpectedly mentions stop_first + count"

    k_iss_own = _kp("iss-own")
    k_iss_gr = _kp("iss-gr")
    k_exec = _kp("exec")
    k_del = _kp("del")
    k_cseal = _kp("cseal")
    k_pseal = _kp("pseal")
    k_row = _kp("row")
    k_stop = _kp("stop")
    k_not_own = _kp("not-own")
    k_rcpt = _kp("rcpt")
    target = "mailbox:id/alice:primary"

    gp: dict[str, Any] = {
        "capabilities": [
            {
                "action": "mail/read",
                "quotas": [{"kind": "seallink/count", "max": "10", "resource": target, "unit": "messages", "window": "term"}],
                "target": target,
                "where": {},
            }
        ],
        "delegate": {
            "child_seal_key": k_cseal["pk33"],
            "groups": [
                {
                    "ranges": [
                        {
                            "count": 2,
                            "first": 0,
                            "script_policy": k_row["owner_pol"],
                            "stop_first": 0xFFFFFFFF,  # 4294967295 + 2 = 4294967297 > 2^32 (wraps to 0 in uint32!)
                            "stop_script_policy": k_stop["owner_pol"],
                            "stop_txid": _h32("stop-tx"),
                            "txid": _h32("row-tx"),
                        }
                    ],
                    "template": {
                        "capabilities": [
                            {
                                "action": "mail/read",
                                "quotas": [{"kind": "seallink/count", "max": "5", "resource": target, "unit": "messages", "window": "term"}],
                                "target": target,
                                "where": {},
                            }
                        ],
                        "executor": {"key": k_exec["xonly"], "name": "id/mail-svc"},
                        "notary_mode": "optional_stop",
                        "notary_name": "id/notary",
                        "recipient_rule": {"key": k_rcpt["xonly"], "mode": "exact_key"},
                    },
                }
            ],
            "key": k_del["xonly"],
            "notaries": [{"name": "id/notary", "owner_policy": k_not_own["owner_pol"], "registration": {"txid": _h32("not-reg"), "vout": 0}}],
            "pools": [{"kind": "seallink/count", "max": "10", "resource": target, "unit": "messages", "window": "term"}],
        },
        "executor": {"key": k_exec["xonly"], "name": "id/mail-svc"},
        "genesis": GENESIS,
        "issuer": {
            "name": "id/alice",
            "owner_policy": k_iss_own["owner_pol"],
            "registration": {"txid": _h32("alice-reg"), "vout": 0},
            "role_policy": {"m": 1, "pks": [k_iss_gr["xonly"]]},
        },
        "network": "main",
        "not_after_height": 751000,
        "not_before_height": 749995,
        "recent_block": _h32("blk-749990"),
        "recipient": {"key": k_rcpt["xonly"], "mode": "key"},
        "revocation": {
            "construction": "W",
            "kind": "revocable",
            "mode": "seal",
            "seal": {"script_policy": k_pseal["owner_pol"], "txid": _h32("pseal-tx"), "vout": 0},
        },
        "type": "seallink-grant/1",
    }
    g_env = sl.sign_envelope(gp, [k_iss_gr["sk"]])

    # 2. Attack input passes strict Draft 2020-12 grant.schema.json AND verify_wire_bytes!
    assert validate_against_schema("schemas/grant.schema.json", g_env, require_jsonschema=True) is None
    assert ver.verify_wire_bytes(sl.jcs_encode(g_env))[0] is True

    # 3. Clean-room uint32 wrap-around vs undocumented reference guard (seallink_ref.py:3540):
    wrapped_stop_vouts = [(0xFFFFFFFF + off) & 0xFFFFFFFF for off in range(2)]
    assert wrapped_stop_vouts == [0xFFFFFFFF, 0]  # wraps to vout 0!
    assert sl.check_disjoint_ranges_r86(gp) is False, "Reference seallink_ref.py:3540 rejects via undocumented guard"

    # Negative control: stop_first = 0xFFFFFFFE, count = 2 -> stop_first + count == 2^32 passes R8.6!
    gp_ok = copy.deepcopy(gp)
    gp_ok["delegate"]["groups"][0]["ranges"][0]["stop_first"] = 0xFFFFFFFE
    assert sl.check_disjoint_ranges_r86(gp_ok) is True

    print("PASS H-S5-11 (Class II, MEDIUM): stop_first=0xFFFFFFFF, count=2 passes grant.schema.json + verify_wire_bytes and is omitted from SPEC-06 §3, while seallink_ref.py:3540 rejects via undocumented code guard.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
