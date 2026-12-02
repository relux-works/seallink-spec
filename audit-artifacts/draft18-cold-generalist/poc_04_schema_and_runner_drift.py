#!/usr/bin/env python3
"""PoC 04 (MEDIUM): Schema, Registry, and Conformance Runner Contract Drift (SL-ARCH-010).

Reproduces empirically against unmodified draft.18 files (commit 4522c4ba):
  1. LedgerBindingProfile schema/prose/code drift:
     Passing SPEC-02 §1.2's documented field names (`supports_namecoin_tier2_spv`,
     `max_name_history_entries`) passes schemas/runner-contract.schema.json validation
     yet CRASHES tools/build_security_suite.py:48 (`sv.LedgerBindingProfile(**bp_cfg)`) with TypeError!
  2. `journal_cas_fence` clean-room interop divergence:
     `build_security_suite.py:1269-1294` ignores all 8 schema-declared optional inputs
     (e.g., passing a non-fenced single-replica input still returns ("REFUSE", "JOURNAL_FENCED")
     via a hardcoded two-replica script).
  3. `ConstraintPredicate.eq` (`schemas/common.schema.json:765`) accepts LF (`\\n`) and
     unbounded strings (10 KB), contradicting SL-WIRE-005 and sibling predicates.
  4. `NormalizedResourcePath` (`schemas/profile-agent.schema.json:10`) accepts `"//"`.
  5. `Receipt` (`schemas/invocation.schema.json:97-107`) accepts `outcome == "uncertain"`
     with `settlements[].released == "1"`, asymmetric with `JournalEntry`.
  6. `registry/locator-schemes.json:56` sets `ipfs.authority_forbids_userinfo = false`
     while `:8` and `:58` declare userinfo forbidden.
"""

from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_verifier as sv
import build_security_suite as bss


def run_poc() -> None:
    print("=== 1. LedgerBindingProfile SPEC-02 vs runner-contract.schema.json vs verifier TypeError ===")
    case_spec02 = {
        "id": "audit-poc-bp-drift",
        "module": "core",
        "runner": "init_verifier",
        "note": "Valid against runner-contract.schema.json using SPEC-02 §1.2 field names",
        "rules": ["SL-LDGR-001"],
        "expected_verdict": "ADMIT",
        "expected_refusal": None,
        "inputs": {
            "pinned_network": "altchain",
            "pinned_genesis": "11" * 32,
            "binding_profile": {
                "network": "altchain",
                "is_regtest": False,
                "name_expiry_blocks": 36000,
                "voluntary_rebind_max_delay_blocks": 35000,
                "recency_window_blocks": 432,
                "supports_namecoin_tier2_spv": False,
                "max_name_history_entries": 256,
            },
        },
    }
    sch_err = sv.validate_against_schema(
        "schemas/runner-contract.schema.json#/$defs/SecurityCase", case_spec02, require_jsonschema=True
    )
    print(f"runner-contract.schema.json validation of SPEC-02 field names: {sch_err!r} (PASSES schema!)")
    assert sch_err is None
    try:
        bss.execute_security_case(case_spec02, require_jsonschema=True)
        raise AssertionError("Expected TypeError from sv.LedgerBindingProfile(**bp_cfg)")
    except TypeError as exc:
        print(f"build_security_suite.execute_security_case raised TypeError: {exc}")

    print("\n=== 2. journal_cas_fence ignores all 8 schema-declared optional inputs ===")
    case_jcf = {
        "id": "audit-poc-jcf",
        "module": "core",
        "runner": "journal_cas_fence",
        "note": "Single-replica benign append with no replica_b_advance",
        "rules": ["SL-GRNT-010"],
        "expected_verdict": "ADMIT",
        "expected_refusal": None,
        "inputs": {
            "journal_id": "22" * 32,
            "write_token": 1,
            "append_kind": "recovery",
            "append_body": {"fenced_at": 1795220000, "new_write_token": 1, "prev_write_token": 0},
        },
    }
    sch_err_jcf = sv.validate_against_schema(
        "schemas/runner-contract.schema.json#/$defs/SecurityCase", case_jcf, require_jsonschema=True
    )
    assert sch_err_jcf is None
    got_jcf = bss.execute_security_case(case_jcf, require_jsonschema=True)
    print(f"Single-replica non-fenced journal_cas_fence input -> dispatcher returned: {got_jcf} (hardcoded 2-replica fence!)")
    assert got_jcf == ("REFUSE", "JOURNAL_FENCED")

    print("\n=== 3. ConstraintPredicate.eq omits LF ban & maxLength ===")
    eq_lf = sv.validate_against_schema("schemas/common.schema.json#/$defs/ConstraintPredicate", {"eq": "a\nb"}, require_jsonschema=True)
    eq_10k = sv.validate_against_schema("schemas/common.schema.json#/$defs/ConstraintPredicate", {"eq": "x" * 10000}, require_jsonschema=True)
    in_lf = sv.validate_against_schema("schemas/common.schema.json#/$defs/ConstraintPredicate", {"in": ["a\nb"]}, require_jsonschema=True)
    print(f"ConstraintPredicate.eq LF={eq_lf!r}, 10KB={eq_10k!r} vs ConstraintPredicate.in LF={'REJECTED' if in_lf else None}")
    assert eq_lf is None and eq_10k is None and in_lf is not None

    print("\n=== 4. NormalizedResourcePath accepts '//' ===")
    nrp_err = sv.validate_against_schema("schemas/profile-agent.schema.json#/$defs/NormalizedResourcePath", "//", require_jsonschema=True)
    print(f"NormalizedResourcePath '//' schema error: {nrp_err!r} (ACCEPTED!)")
    assert nrp_err is None

    print("\n=== 5. Receipt schema allows outcome='uncertain' with released='1' ===")
    bad_rcpt = {
        "payload": {
            "type": "seallink-receipt/1",
            "network": "main",
            "genesis": "00" * 32,
            "executor_name": "id/exec",
            "invocation_id": "11" * 32,
            "grant_id": "22" * 32,
            "action": "mail/read",
            "outcome": "uncertain",
            "tip_height": 750000,
            "tip_hash": "44" * 32,
            "recorded_at": 1770000000,
            "settlements": [{
                "account": "own",
                "kind": "seallink/count",
                "resource": "mailbox:id/alice:work",
                "unit": "messages",
                "window": "term",
                "reserved": "1",
                "settled": "0",
                "released": "1",
            }],
        },
        "signatures": {
            "policy": {"m": 1, "pks": ["33" * 32]},
            "sigs": [{"pk": "33" * 32, "sig": "55" * 64}],
        },
    }
    rcpt_err = sv.validate_against_schema("schemas/invocation.schema.json#/$defs/Receipt", bad_rcpt, require_jsonschema=True)
    print(f"Receipt(outcome='uncertain', released='1') schema error: {rcpt_err!r} (ACCEPTED at Step 8!)")
    assert rcpt_err is None

    print("\n=== 6. registry/locator-schemes.json ipfs internal contradiction ===")
    loc_reg = json.loads((ROOT / "registry" / "locator-schemes.json").read_text(encoding="utf-8"))
    ipfs_entry = next(s for s in loc_reg["allowed_schemes"] if s["scheme"] == "ipfs")
    print(f"syntax_invariants.forbid_userinfo_at_authority={loc_reg['syntax_invariants']['forbid_userinfo_at_authority']!r}")
    print(f"ipfs.authority_forbids_userinfo={ipfs_entry['authority_forbids_userinfo']!r}")
    print(f"ipfs.description={ipfs_entry['description']!r}")
    assert loc_reg["syntax_invariants"]["forbid_userinfo_at_authority"] is True
    assert ipfs_entry["authority_forbids_userinfo"] is False
    assert "forbids" in ipfs_entry["description"] and "userinfo" in ipfs_entry["description"]

    print("\nPOC 04 CONFIRMED: All 6 schema/registry/runner-contract discrepancies reproduced!")


if __name__ == "__main__":
    run_poc()
