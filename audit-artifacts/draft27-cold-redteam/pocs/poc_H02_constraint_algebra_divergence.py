#!/usr/bin/env python3
"""
PoC for H-02 [Class I — HIGH]: registry/constraints.json Contradicts SPEC-01 §6.2
(D27-FORK-2) on Schema-Type-Aware prefix/suffix Narrowing, seallink_ref Defaults
Unsafe arg_type='string', & validate_predicate Omits maxLength/LF Checks.

Citations:
  - spec/SPEC-01-wire-and-crypto.md §6.2 (L173, L180-185)
  - registry/constraints.json (L36, L44)
  - schemas/runner-contract.schema.json ActionProfileOverride.arg_types (L9234-9243)
  - tools/seallink_ref.py validate_predicate (L3338-3361), narrows_predicate (L3404), capability_narrows (L3461-3482)
  - tools/seallink_verifier.py _capability_narrows (L18996-19004)
"""

from __future__ import annotations

import json
from pathlib import Path

import seallink_ref as sl
import seallink_verifier as sv


def main() -> None:
    assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"

    # --- Positive Exploit 1: Normative SSOT registry/constraints.json L36/L44 contradicts SPEC-01 §6.2 ---
    reg_c = json.loads(Path("registry/constraints.json").read_text(encoding="utf-8"))
    by_op = {p["op"]: p for p in reg_c["predicates"]}
    assert "arg_type" not in by_op["prefix"]["narrowing_rule"], "Expected unguarded prefix narrowing_rule in registry/constraints.json"
    assert "arg_type" not in by_op["suffix"]["narrowing_rule"], "Expected unguarded suffix narrowing_rule in registry/constraints.json"

    # A clean-room implementation executing registry/constraints.json narrowing_rule accepts eq("10") <= prefix("1") on uint53 `page`:
    parent_pred = {"prefix": "1"}
    child_pred = {"eq": "10"}
    assert sl.match_predicate(parent_pred, 10) is False, "Parent prefix('1') rejects integer 10"
    assert sl.match_predicate(child_pred, 10) is True, "Child eq('10') accepts integer 10 -> privilege escalation!"

    # And seallink_ref.narrows_predicate / capability_narrows default to arg_type="string" / arg_types=None!
    assert sl.narrows_predicate(child_pred, parent_pred) is True
    parent_cap = {"action": "mail/list", "target": "mailbox:id/alice:inbox", "where": {"page": parent_pred}}
    child_cap = {"action": "mail/list", "target": "mailbox:id/alice:inbox", "where": {"page": child_pred}}
    assert sl.capability_narrows(child_cap, parent_cap) is True
    print("PASS [positive-1]: registry/constraints.json L36/L44 omits arg_type=='string' guard AND seallink_ref.capability_narrows() defaults unsafe 'string' (admits eq('10') <= prefix('1') on mail/list.page, widening integer 10)")

    # --- Positive Exploit 2: standalone validate_predicate / narrows_predicate omit maxLength<=512 and '\n' ban ---
    for bad_pred in (
        {"eq": "a" * 513},
        {"eq": "line1\nline2"},
        {"in": ["a" * 513]},
        {"in": ["line1\nline2"]},
        {"not_in": ["a" * 513]},
        {"not_in": ["line1\nline2"]},
        {"prefix": "line1\nline2"},
        {"suffix": "line1\nline2"},
    ):
        assert sl.validate_predicate(bad_pred) is True, f"Expected validate_predicate bypass on {bad_pred!r}"
        assert sl.narrows_predicate(bad_pred, bad_pred) is True, f"Expected narrows_predicate bypass on {bad_pred!r}"
    print("PASS [positive-2]: seallink_ref.validate_predicate() & narrows_predicate() admit >512-char and LF-bearing operands on eq/in/not_in/prefix/suffix")

    # --- Positive Exploit 3: ActionProfileOverride.arg_types schema forbids 'boolean' ---
    rc = json.loads(Path("schemas/runner-contract.schema.json").read_text(encoding="utf-8"))
    at_enum = rc["$defs"]["ActionProfileOverride"]["properties"]["arg_types"]["additionalProperties"]["enum"]
    assert at_enum == ["string", "uint53"] and "boolean" not in at_enum
    print("PASS [positive-3]: schemas/runner-contract.schema.json ActionProfileOverride.arg_types omits 'boolean' (enum=['string','uint53'])")

    # --- Negative Control: Tier1Verifier._capability_narrows & explicit arg_type='uint53' refuse the widening ---
    assert sl.narrows_predicate(child_pred, parent_pred, arg_type="uint53") is False
    assert sl.narrows_predicate(child_pred, parent_pred, arg_type=None) is False
    assert sv.Tier1Verifier._capability_narrows(child_cap, parent_cap) is False
    # And malformed non-string/unsorted/empty operands are refused by validate_predicate:
    for rejected in ({"eq": 100}, {"in": []}, {"in": "abc"}, {"prefix": ""}, {"range": ["01", "10"]}, {"range": ["10", "5"]}, {"hash_eq": "zz"}):
        assert sl.validate_predicate(rejected) is False
    print("PASS [negative-control]: Tier1Verifier._capability_narrows(mail/list.page) and explicit arg_type='uint53'/None refuse eq('10') <= prefix('1'), and malformed operands are rejected")


if __name__ == "__main__":
    main()
