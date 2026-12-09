#!/usr/bin/env python3
"""
PoC for H-S5-09 (Class II — Confirmed Spec-Only & Schema Divergence, HIGH):
1. `spec/SPEC-06-grants-and-delegation.md §6` L216 omits `member_entry_seal` from the normative
   restart-replay field list for `session-state` entries — a clean-room Go/Rust implementation
   following `SPEC-06 §6` L216 drops `member_entry_seal` on restart, allowing revoked `member_class`
   bearer sessions to keep executing after restart!
2. `schemas/runner-contract.schema.json#/$defs/SessionSeed` (`additionalProperties: false`) OMITS
   `member_entry_seal`, making it impossible for any conformance vector using `SessionSeed` to seed
   or test `member_entry_seal` enforcement!
3. `schemas/invocation.schema.json:796` types `session-state.opener_auth_seal` as `Seal` (allowing
   `single_use_1_of_2`!) instead of `RevocableSeal` (unlike `member_entry_seal` right next to it).
4. Empirical contrast: Reference `tools/seallink_verifier.py:1751-1752, 19940` DOES replay and
   enforce `member_entry_seal` on `FencedJournal.replay_persisted_entries` + `verify_bearer_session`.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    FencedJournal,
    jsonschema_available,
    validate_against_schema,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-s5-09:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {"sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk), "owner_pol": {"kind": "key", "pk": pk33}}


def _h32(lbl: str) -> str:
    return sl.sha256(f"poc-s5-09:{lbl}".encode("utf-8")).hex()


def main() -> int:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"

    # 1. Confirm SPEC-06 §6 L216 omits member_entry_seal while mentioning opener_auth_seal
    spec06 = (ROOT / "spec/SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8")
    sec6 = spec06[spec06.index("## 6. Anti-Rollback Fenced Journals"):]
    assert "opener_auth_seal" in sec6
    assert "member_entry_seal" not in sec6, "SPEC-06 §6 unexpectedly documents member_entry_seal replay"

    k_m = _kp("member-seal")
    k_o = _kp("opener-seal")
    k_g = _kp("grantee-seal")
    m_seal = {"script_policy": k_m["owner_pol"], "txid": _h32("m-seal-tx"), "vout": 0}
    o_seal = {"script_policy": k_o["owner_pol"], "txid": _h32("o-seal-tx"), "vout": 0}

    # 2. Confirm schemas/runner-contract.schema.json#/$defs/SessionSeed REJECTS member_entry_seal!
    seed_with_member_seal = {
        "closed": False,
        "exp": 1770003600,
        "grant_id": _h32("gid"),
        "member_entry_seal": m_seal,
        "opener_auth_seal": o_seal,
        "quotas": [],
        "session_id": _h32("sid"),
        "slot_binding": _h32("sb"),
    }
    err_seed = validate_against_schema("schemas/runner-contract.schema.json#/$defs/SessionSeed", seed_with_member_seal, require_jsonschema=True)
    assert err_seed == "WIRE_MEMBER", f"Expected SessionSeed to reject member_entry_seal, got {err_seed}"
    # Negative control: identical SessionSeed WITHOUT member_entry_seal passes!
    seed_without = {k: v for k, v in seed_with_member_seal.items() if k != "member_entry_seal"}
    assert validate_against_schema("schemas/runner-contract.schema.json#/$defs/SessionSeed", seed_without, require_jsonschema=True) is None

    # 3. Confirm invocation.schema.json:796 allows non-revocable single_use_1_of_2 in opener_auth_seal (Seal vs RevocableSeal)
    su_seal = {
        "script_policy": {"keys": {"grantee": k_g["pk33"], "issuer": k_o["pk33"]}, "kind": "branch", "template": "single_use_1_of_2"},
        "txid": _h32("su-tx"),
        "vout": 0,
    }
    j_su = FencedJournal(_h32("j-su"), chain_scope=("main", GENESIS))
    # Appending session-state with single_use_1_of_2 opener_auth_seal SUCCEEDS under strict Draft 2020-12 schema!
    j_su.append(
        "session-state",
        {
            "expires_at": 1770003600,
            "grant_id": _h32("gid"),
            "member_entry_seal": m_seal,
            "nonce": "1" * 64,
            "op": "open",
            "opener_auth_seal": su_seal,  # non-revocable single_use_1_of_2 accepted by Seal!
            "recorded_at": 1770000000,
            "request_id": _h32("req1"),
            "session_id": _h32("sid1"),
            "slot_binding": _h32("sb1"),
            "token_sha256": _h32("tok1"),
        },
    )
    assert j_su.pos == 1
    # Whereas putting the exact same single_use_1_of_2 into member_entry_seal (RevocableSeal) is REJECTED!
    try:
        j_su.append(
            "session-state",
            {
                "expires_at": 1770003600,
                "grant_id": _h32("gid"),
                "member_entry_seal": su_seal,  # RevocableSeal rejects single_use_1_of_2!
                "nonce": "2" * 64,
                "op": "open",
                "recorded_at": 1770000000,
                "request_id": _h32("req2"),
                "session_id": _h32("sid2"),
                "slot_binding": _h32("sb2"),
                "token_sha256": _h32("tok2"),
            },
        )
        raise AssertionError("member_entry_seal must reject single_use_1_of_2")
    except ValueError as exc:
        assert str(exc) == "WIRE_MEMBER"

    # 4. Contrast: Reference FencedJournal.replay_persisted_entries DOES preserve member_entry_seal (undocumented in SPEC-06 §6 L216)!
    j_rep = FencedJournal.replay_persisted_entries(
        j_su.journal_id,
        j_su.entries,
        chain_scope=("main", GENESIS),
        witness_pos=j_su.pos,
        witness_commitment=j_su.commitment,
    )
    assert j_rep.check_continuity() is None
    assert j_rep.sessions_by_id[_h32("sid1")].get("member_entry_seal") == m_seal

    print("PASS H-S5-09 (Class II, HIGH): SPEC-06 §6 L216 & SessionSeed schema omit member_entry_seal (clean-room post-restart revocation bypass) while reference replay preserves it; opener_auth_seal accepts single_use_1_of_2.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
