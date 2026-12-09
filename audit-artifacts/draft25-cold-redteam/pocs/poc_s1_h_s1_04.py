#!/usr/bin/env python3
"""
PoC for H-S1-04 (Class I — Confirmed Spec + Implementation Exploit, HIGH):
SL-WIRE-005 Syntactic Ambiguity Between Untyped ClauseObject and name-value (`{"text":"a\\nb"}`),
Unvalidated Untyped ClauseObject Bypass in verify_wire_bytes(allow_untyped=True), and
Missing max_bytes / Raw-Wire Enforcement in _verify_contract_disclosed_clauses.

Demonstrates against unmodified tools/seallink_ref.py and tools/seallink_verifier.py
with strict Draft 2020-12 JSON Schema validation ENABLED:
  1. Syntactic overlap: exact bytes `b'{"text":"a\\nb"}'` are schema-valid under BOTH
     `schemas/name-value.schema.json` (open top-level unknown member) AND
     `schemas/contract.schema.json#/$defs/ClauseObject`. Yet
     `verify_wire_bytes(..., allow_untyped=True)` ACCEPTS it (treating it as ClauseObject),
     while `jcs_validate(..., allow_typed_lf=False)` / `_parse_update_value` REJECTS it
     with `WIRE_STRING` / `NAME_VALUE_INVALID`!
  2. Schema & Step 9b bypass on untyped ClauseObject ingress: `verify_wire_bytes(..., allow_untyped=True)`
     ACCEPTS schema-invalid `b'{"text":"a\\nb","title":123}'` AND inverted-window
     `machine_terms` (`not_before_height: 200, not_after_height: 100`) because untyped
     objects bypass Step 8, Step 9b.1, and Step 9b.5!
  3. Unbounded disclosed ClauseObject in `_verify_contract_disclosed_clauses`: a disclosed
     clause exceeding the 1 MiB global wire cap (1,060,000 bytes, valid ClauseObject schema
     only if text <= 65536 — Wait: ClauseObject.text maxLength is 65536, while machine_terms
     with many capabilities/where/quotas can exceed 1 MiB!) — empirically verified > 1 MiB
     disclosed ClauseObject passes `_verify_contract_disclosed_clauses` with ZERO max_bytes
     check!
  4. Negative controls: `b'{"text":"a\\nb","z":1}'` (extra non-ClauseObject key) and LF in
     `title` (`b'{"text":"ok","title":"a\\nb"}'`) refuse `WIRE_STRING`; honest bounded
     disclosed clause passes, and mismatched salt refuses `CONTRACT_TERMS_MISMATCH`.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def main() -> None:
    assert sv.jsonschema_available(), "strict Draft 2020-12 jsonschema must be available"
    v_core = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True, enabled_modules={"core"})

    # 1. Exact syntactic overlap between untyped ClauseObject and name-value: {"text":"a\nb"}
    raw_ambig = b'{"text":"a\\nb"}'
    obj_ambig = {"text": "a\nb"}
    assert sv.validate_against_schema("schemas/name-value.schema.json", obj_ambig) is None
    assert sv.validate_against_schema("schemas/contract.schema.json#/$defs/ClauseObject", obj_ambig) is None

    # Generic untyped wire ingress ACCEPTS {"text":"a\nb"} (as ClauseObject)
    ok_untyped, res_untyped = v_core.verify_wire_bytes(raw_ambig, allow_untyped=True)
    assert ok_untyped and res_untyped == obj_ambig

    # Name-value JCS ingress REJECTS the exact same bytes as WIRE_STRING -> NAME_VALUE_INVALID!
    ok_nv_jcs, code_nv_jcs = sl.jcs_validate(raw_ambig, max_bytes=520, allow_typed_lf=False)
    assert not ok_nv_jcs and code_nv_jcs == "WIRE_STRING"

    op_sk = sl.deterministic_privkey("h-s1-04-op")
    op_pol = {"kind": "key", "pk": sl.compressed_pubkey(op_sk)}
    op_spk, _ = sl.compile_script_policy(op_pol)
    upd = {
        "owner_policy": op_pol,
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", op_spk, name=b"id/alice", value=raw_ambig).hex(),
    }
    _, nv_err = v_core._parse_update_value(upd, "id/alice")
    assert nv_err == "NAME_VALUE_INVALID"

    # 2. verify_wire_bytes(allow_untyped=True) accepts schema-INVALID & Step-9b.1-INVALID ClauseObjects!
    raw_bad_title = b'{"text":"a\\nb","title":123}'
    assert sv.validate_against_schema("schemas/contract.schema.json#/$defs/ClauseObject", {"text": "a\nb", "title": 123}) == "WIRE_MEMBER"
    ok_bt, _ = v_core.verify_wire_bytes(raw_bad_title, allow_untyped=True)
    assert ok_bt, "expected verify_wire_bytes(allow_untyped=True) to bypass ClauseObject schema"

    raw_bad_win = b'{"machine_terms":{"capabilities":[],"not_after_height":100,"not_before_height":200},"text":"a\\nb"}'
    ok_bw, _ = v_core.verify_wire_bytes(raw_bad_win, allow_untyped=True)
    assert ok_bw, "expected verify_wire_bytes(allow_untyped=True) to bypass ClauseObject Step 9b.1 window check"

    # 3. _verify_contract_disclosed_clauses enforces ZERO max_bytes wire cap (> 1 MiB ClauseObject accepted!)
    # Construct a schema-valid ClauseObject whose canonical JCS encoding exceeds 1,048,576 bytes (1 MiB)
    # using 64 capabilities, each with 32 `where` predicates of 508-byte prefix strings (~1.08 MiB total).
    big_caps = []
    for i in range(64):
        where_map = {f"arg_{j:02d}": {"prefix": ("x" * 504) + f"{i:02d}{j:02d}"} for j in range(32)}
        big_caps.append({"action": f"custom/act-{i}", "target": "t", "where": where_map})
    huge_clause = {
        "machine_terms": {"capabilities": big_caps, "not_after_height": 900000, "not_before_height": 700000},
        "text": "line1\nline2",
        "title": "oversized-clause",
    }
    huge_jcs = sl.jcs_encode(huge_clause, allow_lf_paths=sl.CLAUSE_LF_PATHS)
    assert len(huge_jcs) > 1048576, f"expected >1 MiB clause, got {len(huge_jcs)}"
    assert sv.validate_against_schema("schemas/contract.schema.json#/$defs/ClauseObject", huge_clause) is None
    # Standalone wire ingress would reject >1 MiB with WIRE_SIZE:
    assert v_core.verify_wire_bytes(huge_jcs, allow_untyped=True) == (False, "WIRE_SIZE")

    salt = "ab" * 32
    commit_hex = sl.clause_commit(salt, huge_clause)
    c_obj = {"clause_commitments": [commit_hex], "machine_clause_indices": [0]}
    err_huge, _ = v_core._verify_contract_disclosed_clauses(c_obj, {"0": {"clause": huge_clause, "salt_hex": salt}})
    assert err_huge is None, f"expected _verify_contract_disclosed_clauses to accept >1 MiB clause, got {err_huge}"

    # === NEGATIVE CONTROLS ===
    # NC1: Extra key outside {"text","title","machine_terms"} forbids LF in "text" -> WIRE_STRING
    assert v_core.verify_wire_bytes(b'{"text":"a\\nb","z":1}', allow_untyped=True) == (False, "WIRE_STRING")
    # NC2: LF in "title" is forbidden even for ClauseObject -> WIRE_STRING
    assert v_core.verify_wire_bytes(b'{"text":"ok","title":"a\\nb"}', allow_untyped=True) == (False, "WIRE_STRING")
    # NC3: Non-canonical key order with LF in "text" emits WIRE_NOT_CANONICAL
    assert v_core.verify_wire_bytes(b'{"title":"t","text":"a\\nb"}', allow_untyped=True) == (False, "WIRE_NOT_CANONICAL")
    # NC4: _verify_contract_disclosed_clauses refuses mismatched salt with CONTRACT_TERMS_MISMATCH
    err_bad_salt, _ = v_core._verify_contract_disclosed_clauses(c_obj, {"0": {"clause": huge_clause, "salt_hex": "cd" * 32}})
    assert err_bad_salt == "CONTRACT_TERMS_MISMATCH"

    print(
        f"PASS H-S1-04: ClauseObject/name-value overlap, schema-invalid untyped ClauseObject bypass, {len(huge_jcs)}-byte (>1 MiB) disclosed clause admission, and negative controls verified."
    )


if __name__ == "__main__":
    main()
