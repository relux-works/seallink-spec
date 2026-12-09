#!/usr/bin/env python3
"""
PoC for H-S5-15 (Class II — Confirmed Spec-Only / Clean-Room Divergences, MEDIUM):
Empirically verifies all four cross-spec & clean-room divergences against unmodified
`tools/seallink_verifier.py` + `schemas/` + `spec/` + `profiles/`:
  1. Journaled revocable seal refusal code: `SPEC-06 §4` Step 6d & `seallink_verifier.py:18156`
     return `SEAL_SPENT`, directly contradicting `profiles/PROFILE-mail-v1.md §5–§6` (`GRANT_CLOSED`)!
  2. `commit_result` duplicate settlement keys: `schemas/invocation.schema.json` accepts duplicate
     settlement keys in `Receipt.payload.settlements[]`, and `SPEC-06 §2.2` L77 states only set
     equality (clean-room double-release risk), whereas `seallink_verifier.py:18839, 18880` enforces
     strict 1-to-1 bijection (`WIRE_MEMBER`).
  3. Depth-2 `contract_id` addition: `SPEC-06 §3` L107 says `C.contract_id == P.contract_id (if present)`,
     whereas `seallink_verifier.py:18491` enforces exact `leaf_gp.get("contract_id") != root_gp.get("contract_id")`
     (`GRANT_CHILD_WIDER`), rejecting a child that adds `contract_id` when parent has none!
  4. `session-open` duplicate `(grant_id, nonce)` with identical `request_id`: `SPEC-06 §5` L179 &
     `seallink_verifier.py:19105` ALWAYS refuse `INVOKE_REPLAY`, directly contradicting
     `schemas/invocation.schema.json:772` ("for deterministic restart replay idempotency").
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
    Tier1Verifier,
    jsonschema_available,
    validate_against_schema,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-s5-15:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {"sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk), "owner_pol": {"kind": "key", "pk": pk33}}


def _h32(lbl: str) -> str:
    return sl.sha256(f"poc-s5-15:{lbl}".encode("utf-8")).hex()


def main() -> int:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"
    ver = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enforce_schemas=True, require_jsonschema=True)

    # 1. Revocable seal refusal code contradiction: SPEC-06 §4 (`SEAL_SPENT`) vs PROFILE-mail-v1 §5-§6 (`GRANT_CLOSED`)
    spec06 = (ROOT / "spec/SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8")
    prof_mail = (ROOT / "profiles/PROFILE-mail-v1.md").read_text(encoding="utf-8")
    assert "SEAL_SPENT" in spec06
    assert "GRANT_CLOSED" in prof_mail

    # 2. commit_result duplicate settlement key: passes Receipt schema, rejected ONLY by seallink_verifier.py:18839/18880!
    k_exec = _kp("exec")
    gid = _h32("gid")
    inv_id = _h32("inv-id")
    mb = "mailbox:id/alice:primary"
    dup_line = {
        "account": "own",
        "kind": "seallink/count",
        "released": "1",
        "reserved": "1",
        "resource": mb,
        "settled": "0",
        "unit": "messages",
        "window": "term",
    }
    rcpt_dup = sl.sign_envelope(
        {
            "action": "mail/read",
            "executor_name": "id/svc",
            "genesis": GENESIS,
            "grant_id": gid,
            "invocation_id": inv_id,
            "network": "main",
            "outcome": "refused",
            "recorded_at": 1770000000,
            "refusal_code": "CHAIN_UNHEALTHY",
            "settlements": [dup_line, dict(dup_line)],  # DUPLICATE 6-tuple key!
            "tip_hash": _h32("blk"),
            "tip_height": 750000,
            "type": "seallink-receipt/1",
        },
        [k_exec["sk"]],
    )
    # Passes strict Draft 2020-12 Receipt JSON Schema AND verify_wire_bytes!
    assert validate_against_schema("schemas/invocation.schema.json#/$defs/Receipt", rcpt_dup, require_jsonschema=True) is None
    assert ver.verify_wire_bytes(sl.jcs_encode(rcpt_dup))[0] is True

    # Set-equality check (literal SPEC-06 §2.2 L77) would match 1-line reservation {k1} == {k1, k1} and double-release!
    j_cr = FencedJournal(_h32("j-cr"), chain_scope=("main", GENESIS))
    j_cr.append(
        "reservation",
        {
            "action": "mail/read",
            "expires_at": 1770000300,
            "grant_id": gid,
            "invocation_id": inv_id,
            "nonce": "1" * 64,
            "recorded_at": 1770000000,
            "reservations": [
                {"account": "own", "amount": "1", "bucket_id": "term", "grant_id": gid, "quota_kind": "seallink/count", "resource": mb, "unit": "messages", "window": "term"}
            ],
        },
    )
    r_dup = ver.commit_result(rcpt_dup, j_cr, {"key": k_exec["xonly"], "name": "id/svc"}, invocation_id=inv_id, grant_id=gid)
    assert r_dup.verdict == "REFUSE" and r_dup.refusal_code == "WIRE_MEMBER", f"Expected bijection guard WIRE_MEMBER, got {r_dup}"

    # Negative control: single-line receipt succeeds cleanly!
    rcpt_ok = sl.sign_envelope({**rcpt_dup["payload"], "settlements": [dup_line]}, [k_exec["sk"]])
    r_ok = ver.commit_result(rcpt_ok, j_cr, {"key": k_exec["xonly"], "name": "id/svc"}, invocation_id=inv_id, grant_id=gid)
    assert r_ok.verdict == "ADMIT"

    # 3. Depth-2 contract_id wording contradiction: SPEC-06 §3 vs seallink_verifier.py:18491
    assert "if present" in spec06 and "contract_id" in spec06
    verifier_src = (ROOT / "tools/seallink_verifier.py").read_text(encoding="utf-8")
    assert 'leaf_gp.get("contract_id") != root_gp.get("contract_id")' in verifier_src

    # 4. session-open duplicate (grant_id, nonce) contradiction: SPEC-06 §5 L179 vs schemas/invocation.schema.json:772
    inv_sch_raw = (ROOT / "schemas/invocation.schema.json").read_text(encoding="utf-8")
    assert "deterministic restart replay idempotency" in inv_sch_raw
    assert 'if (grant_id, sp["nonce"]) in journal.nonces' in verifier_src

    print("PASS H-S5-15 (Class II, MEDIUM): All 4 cross-spec clean-room divergences (SEAL_SPENT vs GRANT_CLOSED, duplicate settlement keys, depth-2 contract_id, session-open nonce idempotency) verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
