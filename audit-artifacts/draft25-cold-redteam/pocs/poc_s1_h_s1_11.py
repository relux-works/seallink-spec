#!/usr/bin/env python3
"""
PoC for H-S1-11 (Class I — Confirmed Spec + Implementation Exploit, MEDIUM; incl. merged H-XM-11):
SPEC-01 §7 Step 7b Optional-Module Gate Omits:
  1. `seallink-journal-entry/1` (`kind = "statement-head"`, `body.statement_kind ∈ {"migration-accept", "migration-fence"}`)
     plus open `body.statement_kind` schema string (admitting arbitrary unregistered strings);
  2. `seallink-journal-entry/1` (`kind = "reservation"` and `kind = "settlement"`) carrying `account = "session"`;
  3. `seallink-receipt/1` carrying `settlements[].account = "session"`;
  4. Class II sub-vector: Bare-vs-envelope Step 7b lookup ambiguity on malformed bare
     `{"command":"approve-pii-disclosure","type":"seallink-owner-command/1"}` (tools/ emits
     WIRE_MEMBER via Step 8, whereas SPEC-01 §7 Step 7b does not specify envelope-only lookup).

Demonstrates against unmodified tools/seallink_verifier.py on a default CORE-ONLY verifier
(`enabled_modules = {"core"}`, strict Draft 2020-12 JSON Schema validation ENABLED):
  - All 6 disabled-module / open-enum artifacts PASS verify_wire_bytes() instead of refusing
    `ACTION_UNSUPPORTED` (or `WIRE_MEMBER` for unregistered statement_kind)!
  - Negative controls: `seallink-cert-entry/1` (`statement_kind="migration-accept"`),
    `seallink-journal-entry/1` (`kind="migration-applied"` and `kind="session-state"`),
    and enveloped `seallink-owner-command/1` (`command="approve-pii-disclosure"`) ALL
    refuse `ACTION_UNSUPPORTED` at Step 7b.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def main() -> None:
    assert sv.jsonschema_available(), "strict Draft 2020-12 jsonschema must be available"
    # Default Core-only verifier: service-migration, bearer-sessions, federated-screening ALL DISABLED!
    v_core = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True, enabled_modules={"core"})

    # 1. seallink-journal-entry/1 (kind="statement-head") with disabled service-migration kinds & arbitrary string
    je_sh_base = {
        "body": {
            "issuer_name": "id/svc",
            "issuer_registration": {"txid": "11" * 32, "vout": 0},
            "scope_key": "44" * 32,
            "seq": 1,
            "signer_class": "role",
            "statement_id": "33" * 32,
            "statement_kind": "migration-accept",
        },
        "journal_id": "55" * 32,
        "kind": "statement-head",
        "pos": 1,
        "prev_commitment": "66" * 32,
        "type": "seallink-journal-entry/1",
    }
    for sk in ("migration-accept", "migration-fence", "totally-fake-unregistered-kind"):
        je_sh = copy.deepcopy(je_sh_base)
        je_sh["body"]["statement_kind"] = sk
        ok, res = v_core.verify_wire_bytes(sl.jcs_encode(je_sh))
        assert ok, f"expected core-only verifier to admit statement-head statement_kind={sk!r}, got {res}"

    # 2a. seallink-journal-entry/1 (kind="reservation") with disabled bearer-sessions account=="session"
    je_res_sess = {
        "body": {
            "action": "mail/send",
            "expires_at": 1770000300,
            "grant_id": "11" * 32,
            "invocation_id": "22" * 32,
            "nonce": "77" * 32,
            "recorded_at": 1770000000,
            "reservations": [
                {
                    "account": "session",
                    "amount": "1",
                    "bucket_id": "term",
                    "grant_id": "11" * 32,
                    "quota_kind": "seallink/count",
                    "resource": "mail/send",
                    "unit": "count",
                    "window": "term",
                }
            ],
        },
        "journal_id": "55" * 32,
        "kind": "reservation",
        "pos": 1,
        "prev_commitment": "66" * 32,
        "type": "seallink-journal-entry/1",
    }
    assert v_core.verify_wire_bytes(sl.jcs_encode(je_res_sess))[0]

    # 2b. seallink-journal-entry/1 (kind="settlement") with disabled bearer-sessions account=="session"
    je_settle_sess = {
        "body": {
            "grant_id": "11" * 32,
            "invocation_id": "22" * 32,
            "outcome": "executed",
            "receipt_sha256": "33" * 32,
            "recorded_at": 1770000010,
            "settlements": [
                {
                    "account": "session",
                    "bucket_id": "term",
                    "grant_id": "11" * 32,
                    "quota_kind": "seallink/count",
                    "released": "0",
                    "resource": "mail/send",
                    "settled": "1",
                    "unit": "count",
                    "window": "term",
                }
            ],
        },
        "journal_id": "55" * 32,
        "kind": "settlement",
        "pos": 2,
        "prev_commitment": "66" * 32,
        "type": "seallink-journal-entry/1",
    }
    assert v_core.verify_wire_bytes(sl.jcs_encode(je_settle_sess))[0]

    # 3. seallink-receipt/1 carrying disabled bearer-sessions settlements[].account=="session"
    rcpt_sk = sl.deterministic_privkey("h-s1-11-rcpt")
    rcpt_payload = {
        "action": "mail/send",
        "executor_name": "id/mail-svc",
        "genesis": v_core.pinned_genesis,
        "grant_id": "11" * 32,
        "invocation_id": "22" * 32,
        "network": "main",
        "outcome": "executed",
        "recorded_at": 1770000000,
        "result_sha256": "99" * 32,
        "settlements": [
            {
                "account": "session",
                "kind": "seallink/count",
                "released": "0",
                "reserved": "1",
                "resource": "mail/send",
                "settled": "1",
                "unit": "count",
                "window": "term",
            }
        ],
        "tip_hash": "88" * 32,
        "tip_height": 750000,
        "type": "seallink-receipt/1",
    }
    rcpt_env = sl.sign_envelope(rcpt_payload, [rcpt_sk])
    assert v_core.verify_wire_bytes(sl.jcs_encode(rcpt_env))[0]

    # 4. Bare-vs-envelope Step 7b sub-kind lookup contrast
    bare_oc = b'{"command":"approve-pii-disclosure","type":"seallink-owner-command/1"}'
    assert v_core.verify_wire_bytes(bare_oc) == (False, "WIRE_MEMBER")

    # === NEGATIVE CONTROLS ===
    # NC1: seallink-cert-entry/1 with migration-accept IS gated -> ACTION_UNSUPPORTED
    ce_mig = {
        "seq": 1,
        "statement_content_addr": "11" * 32,
        "statement_id": "22" * 32,
        "statement_kind": "migration-accept",
        "type": "seallink-cert-entry/1",
    }
    assert v_core.verify_wire_bytes(sl.jcs_encode(ce_mig)) == (False, "ACTION_UNSUPPORTED")

    # NC2: seallink-journal-entry/1 with kind="migration-applied" and kind="session-state" ARE gated -> ACTION_UNSUPPORTED
    je_ma = {"body": {}, "journal_id": "55" * 32, "kind": "migration-applied", "pos": 1, "prev_commitment": "66" * 32, "type": "seallink-journal-entry/1"}
    je_ss = {"body": {}, "journal_id": "55" * 32, "kind": "session-state", "pos": 1, "prev_commitment": "66" * 32, "type": "seallink-journal-entry/1"}
    assert v_core.verify_wire_bytes(sl.jcs_encode(je_ma)) == (False, "ACTION_UNSUPPORTED")
    assert v_core.verify_wire_bytes(sl.jcs_encode(je_ss)) == (False, "ACTION_UNSUPPORTED")

    # NC3: Enveloped seallink-owner-command/1 with command="approve-pii-disclosure" IS gated -> ACTION_UNSUPPORTED
    env_oc = b'{"payload":{"command":"approve-pii-disclosure","type":"seallink-owner-command/1"}}'
    assert v_core.verify_wire_bytes(env_oc) == (False, "ACTION_UNSUPPORTED")

    print("PASS H-S1-11: Core-only Step 7b bypasses (statement-head migration/open-enum, reservation/settlement/receipt session account), bare-vs-envelope contrast, and negative controls verified.")


if __name__ == "__main__":
    main()
