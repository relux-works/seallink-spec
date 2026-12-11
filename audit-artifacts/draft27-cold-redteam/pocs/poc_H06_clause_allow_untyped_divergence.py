#!/usr/bin/env python3
"""
PoC for H-06 [Class II — MEDIUM]: ClauseObject & allow_untyped: true Underspecified
in SPEC-01 (Clean-Room Divergence Demonstration).

tools/seallink_verifier.py defends ClauseObject cleanly by unconditionally enforcing
ClauseObject schema + <= 65536 B + Step 9b.1/9b.5 whenever allow_untyped=True and
obj_type is None. However, SPEC-01 never defines `allow_untyped` or standalone
ClauseObject Step 9b.1, while SPEC-05 §2.1 L30 couples ClauseObject LF validation
to `keys ⊆ {"text", "title", "machine_terms"}` — causing a clean-room implementation
using that key-subset predicate for ClauseObject dispatch to accept extra keys,
bypass 65536 B / Step 9b.1 / Step 9b.5, and diverge from tools/.

Citations:
  - spec/SPEC-01-wire-and-crypto.md §1 (SL-WIRE-005 L21), §7 Steps 4d/6/9b.1 (L211, L213, L226-232)
  - spec/SPEC-05-contracts-and-credentials.md §2.1 (L30, L36)
  - tools/seallink_verifier.py verify_wire_bytes (L2702-2756), _check_wire_semantics_pre_key (L3017-3025), _check_wire_semantics_post_key (L3130-3154)
"""

from __future__ import annotations

from pathlib import Path

import seallink_ref as sl
import seallink_verifier as sv

CLAUSE_KEYS = frozenset({"text", "title", "machine_terms"})


def _cleanroom_spec05_subset_dispatch_verify(raw: bytes, *, allow_untyped: bool) -> tuple[bool, object]:
    """Model a literal clean-room verifier following SPEC-05 §2.1's key-subset predicate for ClauseObject."""
    ok, parsed = sl.jcs_validate(raw, allow_lf_paths=None, allow_typed_lf=True)
    if not ok:
        # Retry with CLAUSE_LF_PATHS only if keys ⊆ CLAUSE_KEYS
        ok2, parsed2 = sl.jcs_validate(raw, allow_lf_paths=sl.CLAUSE_LF_PATHS, allow_typed_lf=False)
        if not ok2 or not (isinstance(parsed2, dict) and set(parsed2.keys()) <= CLAUSE_KEYS):
            return False, parsed
        parsed = parsed2
    if "type" in parsed or ("payload" in parsed and isinstance(parsed["payload"], dict) and "type" in parsed["payload"]):
        return True, parsed
    if not allow_untyped:
        return False, "WIRE_TYPE"
    # Clean-room divergence: applies ClauseObject schema ONLY when keys ⊆ {"text","title","machine_terms"}!
    if set(parsed.keys()) <= CLAUSE_KEYS:
        if len(raw) > 65536:
            return False, "WIRE_SIZE"
        err = sv.validate_against_schema("schemas/contract.schema.json#/$defs/ClauseObject", parsed)
        if err:
            return False, err
        return True, parsed
    # Otherwise treats as generic untyped JCS object!
    return True, parsed


def main() -> None:
    assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"
    v = sv.Tier1Verifier(require_jsonschema=True)

    # Verify SPEC-01 indeed omits `allow_untyped` completely
    spec01_txt = Path("spec/SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8")
    assert "allow_untyped" not in spec01_txt

    # --- Positive Clean-Room Divergence: {"extra":1,"text":"ok"} and {"a":1} ---
    extra_clause = b'{"extra":1,"text":"ok"}'
    bad_extra_mt = b'{"extra":1,"machine_terms":{"capabilities":[{"action":"mail/list","target":"mailbox:id/a:w","where":{"folder":{"in":["b","a"]}}}],"not_after_height":5,"not_before_height":10}}'
    generic_untyped = b'{"a":1}'

    for label, raw in (
        ("extra+text", extra_clause),
        ("extra+bad_machine_terms", bad_extra_mt),
        ("generic_untyped", generic_untyped),
    ):
        ok_ref, code_ref = v.verify_wire_bytes(raw, allow_untyped=True)
        ok_cr, _ = _cleanroom_spec05_subset_dispatch_verify(raw, allow_untyped=True)
        assert ok_ref is False and code_ref == "WIRE_MEMBER", f"Expected tools/ WIRE_MEMBER on {label}, got {(ok_ref, code_ref)}"
        assert ok_cr is True, f"Expected clean-room subset-dispatch ADMIT on {label}"
    print("PASS [positive-divergence]: SPEC-01 omits allow_untyped; clean-room subset-dispatch ADMITS {'extra':1,'text':'ok'}, {'extra':1,'machine_terms':<invalid>}, and {'a':1} where tools/ refuses WIRE_MEMBER")

    # --- Negative Control: Valid ClauseObject and valid typed object behave identically; tools/ enforces full ClauseObject rules ---
    valid_clause = b'{"text":"line1\\nline2","title":"t"}'
    ok_vc_ref, _ = v.verify_wire_bytes(valid_clause, allow_untyped=True)
    ok_vc_cr, _ = _cleanroom_spec05_subset_dispatch_verify(valid_clause, allow_untyped=True)
    assert ok_vc_ref is True and ok_vc_cr is True

    assert v.verify_wire_bytes(b"{}", allow_untyped=True) == (False, "WIRE_MEMBER")
    assert v.verify_wire_bytes(b'{"text":["a\\nb"]}', allow_untyped=True) == (False, "WIRE_STRING")
    assert v.verify_wire_bytes(
        b'{"machine_terms":{"capabilities":[{"action":"mail/list","target":"mailbox:id/a:w"}],"not_after_height":5,"not_before_height":10}}',
        allow_untyped=True,
    ) == (False, "WIRE_INTEGER")
    over_clause = ('{"text":"' + "a" * (65537 - len('{"text":""}')) + '"}').encode("utf-8")
    assert v.verify_wire_bytes(over_clause, allow_untyped=True) == (False, "WIRE_SIZE")
    print("PASS [negative-control]: Valid ClauseObject passes both; tools/ cleanly rejects {}, non-string allow-lf array, bad machine_terms window (WIRE_INTEGER), and >65536B ClauseObject (WIRE_SIZE)")


if __name__ == "__main__":
    main()
