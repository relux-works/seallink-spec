#!/usr/bin/env python3
"""PoC for H-XM-10 (Class I + Class II, MEDIUM):
Quota R8.5 Orphan/Unmatched-Window Pool Over-Allocation, Custom Reverse-DNS
Quota `reserve = 1` Bypass, and Spec-vs-Code Prose Omission.

1. Class I (seallink_ref.py L3458-3489 `check_whole_parent_budget_r85`):
   `_pool_ok_against` only bounds `pools[qk]` when `qk` matches a parent quota
   with the SAME `(kind, resource, unit)` AND a compatible window:
   - Case 1A: Parent declares `term: 100`, `delegate.pools` adds
     `seconds:3600: 18446744073709551615` (2^64-1!) -> ACCEPTED!
   - Case 1B: Parent declares `seconds:3600: 10`, `delegate.pools` adds
     `term: 18446744073709551615` (2^64-1!) -> ACCEPTED!
   - Case 1C: `delegate.pools` declares an orphan `(kind, resource, unit)`
     completely absent from parent `capabilities` with `max: 18446744073709551615`
     -> hits `L3479 return True` -> ACCEPTED!
   - Negative control: Same-window `term: 101 > 100` is rejected (`False`).

2. Class I (seallink_verifier.py L924-925 `compute_quota_debit`):
   Any custom reverse-DNS quota kind (`com.example/gpu-units`, explicitly
   allowed by SPEC-07 §4 and `common.schema.json#/$defs/QuotaKind`) hits
   the default fallback `return 1` — ignoring numeric `arguments` (e.g.,
   `amount: "5000"` or `gpu_units: "5000"`) so a 5000-unit action only debits 1!

3. Class II (SPEC-06 §2.2 L69 vs `compute_quota_debit` L918-923):
   `compute_quota_debit` fails closed (`None` -> `QUOTA_EXCEEDED`) when
   `max_tokens`/`max_cost`/`amount` is absent, while `SPEC-06 §2.2` L69 only
   explicitly specifies `"failing closed QUOTA_EXCEEDED if absent"` for
   `seallink/bytes` and `seallink/duration` (and `AgentToolArgs` makes
   `max_tokens`/`max_cost` optional).

Runs strictly against unmodified `tools/seallink_ref.py` and
`tools/seallink_verifier.py` with Draft 2020-12 JSON Schema validation enabled.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
U64_MAX = str((1 << 64) - 1)


def _make_delegating_grant(parent_quotas: list[dict], pool_quotas: list[dict], tpl_quotas: list[dict]) -> dict:
    sk = sl.deterministic_privkey("poc-xm-10:root")
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    owner_pol = {"kind": "key", "pk": pk33}
    reg = {"txid": "11" * 32, "vout": 0}
    pin = {"name": "id/root", "owner_policy": owner_pol, "registration": reg, "role_policy": {"m": 1, "pks": [xonly]}}
    payload = {
        "capabilities": [{"action": "mail/read", "quotas": parent_quotas, "target": "mailbox:id/root:work"}],
        "delegate": {
            "child_seal_key": pk33,
            "groups": [
                {
                    "ranges": [{"count": 1, "first": 0, "script_policy": owner_pol, "txid": "44" * 32}],
                    "template": {
                        "capabilities": [{"action": "mail/read", "quotas": tpl_quotas, "target": "mailbox:id/root:work"}],
                        "executor": {"key": xonly, "name": "id/mail-host"},
                        "notary_mode": "none",
                        "recipient_rule": {"key": xonly, "mode": "exact_key"},
                    },
                }
            ],
            "key": xonly,
            "pools": pool_quotas,
        },
        "executor": {"key": xonly, "name": "id/mail-host"},
        "genesis": GENESIS,
        "issuer": pin,
        "min_depth": 1,
        "network": "main",
        "not_after_height": 755000,
        "not_before_height": 749900,
        "recent_block": "22" * 32,
        "recipient": {"key": xonly, "mode": "key"},
        "revocation": {
            "construction": "W",
            "kind": "revocable",
            "mode": "seal",
            "seal": {"script_policy": owner_pol, "txid": "33" * 32, "vout": 0},
        },
        "type": "seallink-grant/1",
    }
    return sl.sign_envelope(payload, [sk])


def main() -> None:
    assert sv.jsonschema_available() is True, "Draft 2020-12 jsonschema MUST be enabled"

    # =========================================================================
    # PART 1: check_whole_parent_budget_r85 accepts 2^64-1 unmatched/orphan pools
    # =========================================================================
    q_parent_term = [{"kind": "seallink/count", "max": "100", "resource": "mailbox:id/root:work", "unit": "calls", "window": "term"}]
    q_parent_sec = [{"kind": "seallink/count", "max": "10", "resource": "mailbox:id/root:work", "unit": "calls", "window": "seconds:3600"}]

    # Case 1A: Parent has `term: 100`, pools declares `seconds:3600: 2^64-1`!
    g_1a = _make_delegating_grant(
        q_parent_term,
        [
            {"kind": "seallink/count", "max": "50", "resource": "mailbox:id/root:work", "unit": "calls", "window": "term"},
            {"kind": "seallink/count", "max": U64_MAX, "resource": "mailbox:id/root:work", "unit": "calls", "window": "seconds:3600"},
        ],
        [{"kind": "seallink/count", "max": "50", "resource": "mailbox:id/root:work", "unit": "calls", "window": "term"}],
    )
    assert sv.validate_against_schema("schemas/grant.schema.json", g_1a, require_jsonschema=True) is None
    assert sl.check_whole_parent_budget_r85(g_1a["payload"]["delegate"], parent_capabilities=g_1a["payload"]["capabilities"])[0] is True, "Case 1A did not reproduce"

    # Case 1B: Parent has `seconds:3600: 10`, pools declares `term: 2^64-1`!
    g_1b = _make_delegating_grant(
        q_parent_sec,
        [
            {"kind": "seallink/count", "max": "5", "resource": "mailbox:id/root:work", "unit": "calls", "window": "seconds:3600"},
            {"kind": "seallink/count", "max": U64_MAX, "resource": "mailbox:id/root:work", "unit": "calls", "window": "term"},
        ],
        [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/root:work", "unit": "calls", "window": "seconds:3600"}],
    )
    assert sv.validate_against_schema("schemas/grant.schema.json", g_1b, require_jsonschema=True) is None
    assert sl.check_whole_parent_budget_r85(g_1b["payload"]["delegate"], parent_capabilities=g_1b["payload"]["capabilities"])[0] is True, "Case 1B did not reproduce"

    # Case 1C: Orphan `(kind, resource, unit)` in pools absent from parent capabilities with `max: 2^64-1`!
    g_1c = _make_delegating_grant(
        q_parent_term,
        [
            {"kind": "seallink/count", "max": "50", "resource": "mailbox:id/root:work", "unit": "calls", "window": "term"},
            {"kind": "seallink/bytes", "max": U64_MAX, "resource": "orphan:resource", "unit": "bytes", "window": "term"},
        ],
        [{"kind": "seallink/count", "max": "50", "resource": "mailbox:id/root:work", "unit": "calls", "window": "term"}],
    )
    assert sv.validate_against_schema("schemas/grant.schema.json", g_1c, require_jsonschema=True) is None
    assert sl.check_whole_parent_budget_r85(g_1c["payload"]["delegate"], parent_capabilities=g_1c["payload"]["capabilities"])[0] is True, "Case 1C did not reproduce"

    # NEGATIVE CONTROL 1: Same-window `term: 101 > 100` is rejected (`False`)
    g_ctrl = _make_delegating_grant(
        q_parent_term,
        [{"kind": "seallink/count", "max": "101", "resource": "mailbox:id/root:work", "unit": "calls", "window": "term"}],
        [{"kind": "seallink/count", "max": "50", "resource": "mailbox:id/root:work", "unit": "calls", "window": "term"}],
    )
    assert sv.validate_against_schema("schemas/grant.schema.json", g_ctrl, require_jsonschema=True) is None
    assert sl.check_whole_parent_budget_r85(g_ctrl["payload"]["delegate"], parent_capabilities=g_ctrl["payload"]["capabilities"])[0] is False, "Negative control 1 failed"

    # =========================================================================
    # PART 2: Custom reverse-DNS quota kind silently hardcodes `reserve = 1`
    # =========================================================================
    custom_q = {"kind": "com.example/gpu-units", "max": "100", "resource": "gpu:cluster-a", "unit": "units", "window": "term"}
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/Quota", custom_q, require_jsonschema=True) is None
    debit_custom = sv.compute_quota_debit("agent/tool", {"amount": "5000", "gpu_units": "5000", "max_cost": "5000"}, custom_q)
    assert debit_custom == (1, 1), f"Expected hardcoded (1, 1) for custom reverse-DNS quota, got {debit_custom}"

    # NEGATIVE CONTROL 2: Built-in `seallink/coins` reads `arguments.amount == 5000`
    coins_q = {"kind": "seallink/coins", "max": "10000", "resource": "btc", "unit": "sats", "window": "term"}
    assert sv.compute_quota_debit("wallet/pay", {"amount": "5000"}, coins_q) == (5000, 5000)

    # =========================================================================
    # PART 3 (Class II contrast): Built-in tokens/cost/coins absent-argument behavior
    # =========================================================================
    tool_args_no_limits = {"input_sha256": "aa" * 32, "max_output_bytes": "1024", "tool_name": "search"}
    assert sv.validate_against_schema("schemas/profile-agent.schema.json#/$defs/AgentToolArgs", tool_args_no_limits, require_jsonschema=True) is None
    assert sv.compute_quota_debit("agent/tool", tool_args_no_limits, {"kind": "seallink/tokens", "max": "1000", "resource": "llm", "unit": "tokens", "window": "term"}) is None
    assert sv.compute_quota_debit("agent/tool", tool_args_no_limits, {"kind": "seallink/cost", "max": "1000", "resource": "usd", "unit": "microusd", "window": "term"}) is None
    assert sv.compute_quota_debit("wallet/pay", {}, coins_q) is None

    print("[PASS] H-XM-10 (Class I + Class II, MEDIUM) verified with Draft 2020-12 schemas ON:")
    print("  R8.5 unmatched/orphan pools (2^64-1): Case 1A=True, Case 1B=True, Case 1C=True (control 101>100 -> False)")
    print(f"  Custom reverse-DNS quota `com.example/gpu-units` with amount=5000 -> compute_quota_debit={debit_custom} (control coins=5000)")
    print("  Class II: AgentToolArgs omits max_tokens/max_cost -> verifier fails closed (None), SPEC-06 §2.2 L69 omits fail-closed prose")


if __name__ == "__main__":
    main()
