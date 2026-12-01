#!/usr/bin/env python3
"""PoC for HIGH-03, MEDIUM-01..04, MEDIUM-06, and LOW-01..04:
Prose <-> Schema <-> Registry <-> Reference Verifier <-> Harness Contradictions.

Verifies every single confirmed cross-layer discrepancy programmatically against
the exact base commit without modifying any repository file.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def main() -> None:
    net = "main"
    gen = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    verifier = sv.Tier1Verifier(pinned_network=net, pinned_genesis=gen, require_jsonschema=True)

    # ------------------------------------------------------------------
    # HIGH-03: Duplicate delegate.pools[] refusal code contradiction
    #   SPEC-06:105,157 + seallink_ref.py:2883 -> GRANT_CHILD_WIDER
    #   SPEC-01:233 -> does NOT list delegate.pools[] for WIRE_CONSTRAINT
    #   seallink_verifier.py:1945-1953 + security-conformance.json -> WIRE_CONSTRAINT
    # ------------------------------------------------------------------
    spec06_lines = (ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8").splitlines()
    spec01_lines = (ROOT / "spec" / "SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8").splitlines()
    assert "`GRANT_CHILD_WIDER` on duplicate pool key" in spec06_lines[104]  # L105
    assert "duplicate `delegate.pools[]`" in spec06_lines[156] and "`GRANT_CHILD_WIDER`" in spec06_lines[156]  # L157
    assert "delegate.pools" not in spec01_lines[232]  # L233

    sec_cases = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]
    dup_pool_case = next(c for c in sec_cases if c["id"] == "d17-mut-wire-duplicate-delegate-pool-key-refuse")
    dup_pool_obj = dup_pool_case["inputs"]["object"]
    ok_wire, wire_code = verifier._verify_object_wire(dup_pool_obj)
    ok_r85, r85_detail = sl.check_whole_parent_budget_r85(dup_pool_obj["payload"]["delegate"], dup_pool_obj["payload"].get("capabilities"))
    print(f"[HIGH-03] Duplicate delegate.pools[]:")
    print(f"          SPEC-06:105,157 + sl.check_whole_parent_budget_r85 -> ok={ok_r85} (maps to GRANT_CHILD_WIDER in Step 9)")
    print(f"          seallink_verifier._verify_object_wire (Step 9b.5)  -> ({ok_wire}, {wire_code})")
    print(f"          security-conformance.json expected_refusal         -> {dup_pool_case['expected_refusal']}")
    assert ok_r85 is False
    assert (ok_wire, wire_code) == (False, "WIRE_CONSTRAINT")
    assert dup_pool_case["expected_refusal"] == "WIRE_CONSTRAINT"

    # ------------------------------------------------------------------
    # MEDIUM-01: _parse_service_host unconditionally rejects valid bare host:port
    # ------------------------------------------------------------------
    spec03_lines = (ROOT / "spec" / "SPEC-03-identity-and-custody.md").read_text(encoding="utf-8").splitlines()
    assert "host[:<1..65535>]" in spec03_lines[177]  # L178
    bare_hp = sv._parse_service_host("auth.example.com:8443")
    https_hp = sv._parse_service_host("https://auth.example.com:8443")
    bare_local_hp = sv._parse_service_host("localhost:8443", allow_http_localhost=True)
    print(f"\n[MEDIUM-01] _parse_service_host('auth.example.com:8443')         = {bare_hp!r}  (BUG: rejected due to ':' in L400!)")
    print(f"            _parse_service_host('https://auth.example.com:8443') = {https_hp!r}")
    print(f"            _parse_service_host('localhost:8443')                = {bare_local_hp!r}")
    assert bare_hp is None and https_hp == "auth.example.com" and bare_local_hp is None

    # ------------------------------------------------------------------
    # MEDIUM-02: 3-way contradiction on seallink-session-open/1 journal nonce recording
    # ------------------------------------------------------------------
    assert 'scope = "session"' in spec06_lines[178]  # L179
    inv_schema_text = (ROOT / "schemas" / "invocation.schema.json").read_text(encoding="utf-8")
    assert '"enum": ["invocation", "auth", "assent", "owner-command", "session-open"]' in inv_schema_text
    # Attempt to validate a JournalEntry(kind="nonce", scope="session") as mandated by SPEC-06:179
    j_entry_spec06 = {
        "type": "seallink-journal-entry/1",
        "journal_id": "11" * 32,
        "pos": 1,
        "prev_commitment": "22" * 32,
        "kind": "nonce",
        "body": {
            "scope": "session",
            "nonce": "33" * 32,
            "invocation_id": "44" * 32,
            "expires_at": 1795220500,
        },
    }
    err_session_scope = sv.validate_against_schema("schemas/invocation.schema.json#/$defs/JournalEntry", j_entry_spec06, require_jsonschema=True)
    ok_j_wire, wire_j_code = verifier._verify_object_wire(j_entry_spec06, expected_type="seallink-journal-entry/1")
    print(f"\n[MEDIUM-02] SPEC-06:179 JournalEntry(kind='nonce', scope='session') vs schemas/invocation.schema.json#/$defs/JournalEntry:")
    print(f"            Schema rejects with: {err_session_scope}")
    print(f"            verifier._verify_object_wire -> ({ok_j_wire}, {wire_j_code})")
    print("            Meanwhile schemas/invocation.schema.json:665 allows 'session-open', and seallink_verifier.py:12189-12209 writes NO 'nonce' entry (embeds nonce inside 'session-state').")
    assert err_session_scope is not None and (ok_j_wire, wire_j_code) == (False, "WIRE_MEMBER")

    # ------------------------------------------------------------------
    # MEDIUM-03: ipfs:// CIDv0 (Qm...) contradiction (SPEC-01:225 vs locator-schemes.json:58 & verifier:210)
    # ------------------------------------------------------------------
    assert "CIDv0 `Qm...`" in spec01_lines[224]  # L225
    loc_reg = json.loads((ROOT / "registry" / "locator-schemes.json").read_text(encoding="utf-8"))
    ipfs_entry = next(e for e in loc_reg["allowed_schemes"] if e["scheme"] == "ipfs")
    assert "forbids CIDv0" in ipfs_entry["description"]
    cidv0 = "ipfs://QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
    cidv1 = "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
    ok_v0 = sv._validate_locator_uri_step9b(cidv0)
    ok_v1 = sv._validate_locator_uri_step9b(cidv1)
    print(f"\n[MEDIUM-03] ipfs:// CIDv0 ({cidv0}):")
    print(f"            SPEC-01:225 allows CIDv0, registry/locator-schemes.json:58 forbids it.")
    print(f"            seallink_verifier._validate_locator_uri_step9b(CIDv0) = {ok_v0} (CIDv1 = {ok_v1})")
    assert ok_v0 is False and ok_v1 is True

    # ------------------------------------------------------------------
    # MEDIUM-04: _statement_subject_scope_key formula & root-cancel override_id collision
    # ------------------------------------------------------------------
    assert 'SHA256(JCS({"host_id": s.host_id, "override_id": s.override_id}))' in spec03_lines[98]  # L99
    sp_cancel_1 = {"statement_kind": "root-cancel", "subject": {"host_id": "srv-1", "override_id": "11" * 32}}
    sp_cancel_2 = {"statement_kind": "root-cancel", "subject": {"host_id": "srv-1", "override_id": "22" * 32}}
    k_code_1 = sv._statement_subject_scope_key(sp_cancel_1)
    k_code_2 = sv._statement_subject_scope_key(sp_cancel_2)
    k_spec_1 = sl.sha256(sl.jcs_encode({"host_id": "srv-1", "override_id": "11" * 32})).hex()
    k_spec_2 = sl.sha256(sl.jcs_encode({"host_id": "srv-1", "override_id": "22" * 32})).hex()
    print(f"\n[MEDIUM-04] _statement_subject_scope_key on distinct root-cancel override_ids:")
    print(f"            SPEC-03:99 override 11.. : {k_spec_1}")
    print(f"            SPEC-03:99 override 22.. : {k_spec_2}  (distinct)")
    print(f"            verifier.py:448-454 11.. : {k_code_1}")
    print(f"            verifier.py:448-454 22.. : {k_code_2}  (COLLIDES & wrapped in {{scope, statement_kind}}!)")
    assert k_spec_1 != k_spec_2
    assert k_code_1 == k_code_2 and k_code_1 != k_spec_1

    # ------------------------------------------------------------------
    # MEDIUM-06: registry/key-roles.json moderator missing seallink-termination/1
    # ------------------------------------------------------------------
    key_roles = json.loads((ROOT / "registry" / "key-roles.json").read_text(encoding="utf-8"))
    mod_role = next(r for r in key_roles["roles"] if r["role"] == "moderator")
    spec05_text = (ROOT / "spec" / "SPEC-05-contracts-and-credentials.md").read_text(encoding="utf-8")
    verifier_text = (ROOT / "tools" / "seallink_verifier.py").read_text(encoding="utf-8")
    assert "seallink-termination/1" not in mod_role["allowed_operations"]
    assert "moderation.moderator_key" in spec05_text and "moderator_key" in verifier_text
    print(f"\n[MEDIUM-06] registry/key-roles.json moderator.allowed_operations = {mod_role['allowed_operations']} (missing 'seallink-termination/1' allowed by SPEC-05:64 & verifier:9768).")

    # ------------------------------------------------------------------
    # LOW-01: ChainView.apply_patch shallow 2-level merge vs documented recursive RFC 7396
    # ------------------------------------------------------------------
    cv_patch_test = sv.ChainView(
        {
            "network": net, "genesis": gen, "tip_height": 100, "tip_hash": "11" * 32,
            "txs": {"aa" * 32: {"outputs": {"0": {"script_pubkey_hex": "00"}, "1": {"script_pubkey_hex": "01"}}}},
            "blocks": {}, "names": {},
        }
    )
    cv_patch_test.apply_patch({"txs": {"aa" * 32: {"outputs": {"0": {"spent_by_txid": "bb" * 32}}}}, "tip_hash": None})
    outputs_after = cv_patch_test.raw["txs"]["aa" * 32]["outputs"]
    print(f"\n[LOW-01] ChainView.apply_patch depth-3 merge + null deletion:")
    print(f"         outputs after patching only output '0': {outputs_after}  (output '1' & output '0'.script_pubkey_hex wiped!)")
    print(f"         'tip_hash' after patching null        : present={'tip_hash' in cv_patch_test.raw}, value={cv_patch_test.raw.get('tip_hash')!r} (not deleted per RFC 7396)")
    assert "1" not in outputs_after
    assert "tip_hash" in cv_patch_test.raw and cv_patch_test.raw["tip_hash"] is None

    # ------------------------------------------------------------------
    # LOW-02: tools/build_site.py:680 omits conformance/schemas/chainview.schema.json
    # ------------------------------------------------------------------
    bs_lines = (ROOT / "tools" / "build_site.py").read_text(encoding="utf-8").splitlines()
    cv_schema = json.loads((ROOT / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8"))
    assert 'for sub in ("schemas", "registry", "vectors"):' in bs_lines[679]  # L680
    assert "/conformance/schemas/chainview.schema.json" in cv_schema["$id"]
    print(f"\n[LOW-02] build_site.py:680 extracts only ('schemas', 'registry', 'vectors'), omitting {cv_schema['$id']}.")

    # ------------------------------------------------------------------
    # LOW-03: PROFILE-mail-v1.md:107 stale Step 11a reference
    # ------------------------------------------------------------------
    pm_lines = (ROOT / "profiles" / "PROFILE-mail-v1.md").read_text(encoding="utf-8").splitlines()
    assert "Step 11a" in pm_lines[106]  # L107
    assert "11a." not in "\n".join(spec06_lines)
    print(f"\n[LOW-03] profiles/PROFILE-mail-v1.md:107 references removed 'Step 11a' (moved to SPEC-06 §4 Step 5.5).")

    # ------------------------------------------------------------------
    # LOW-04: SPEC-01:223 guardian-roster deferred-to-domain claim vs verifier:1905-1912,2020-2027
    # ------------------------------------------------------------------
    assert "`guardian-roster` consistency" in spec01_lines[222]  # L223
    bad_roster = {
        "payload": {
            "type": "seallink-guardian-roster/1",
            "network": net, "genesis": gen, "origin_id": "11" * 32,
            "revision": 2, "revision_size": 2,
            "prev_roster_outpoint": {"txid": "22" * 32, "vout": 0},
            "next_roster_vout": 0,
            "effective_delay_blocks": 144,
            "disposer_pk": "02" + "11" * 32, "arbiter_pk": "02" + "22" * 32, "challenger_pk": "02" + "33" * 32,
            "next_roster_policy": {"kind": "branch", "template": "both_of_2", "keys": ["02" + "11" * 32, "02" + "22" * 32]},
            "quorums": {
                "routine_read": {"num": 1, "den": 1, "min": 2},
                "effect_grant": {"num": 1, "den": 2, "min": 1},  # non-monotonic!
                "contract_assent": {"num": 1, "den": 1, "min": 2},
                "custody_change": {"num": 1, "den": 1, "min": 2},
            },
            "slots": [
                {"slot": 1, "action": "new_vacant", "new_vacant_vout": 1},
                {"slot": 2, "action": "new_vacant", "new_vacant_vout": 2},
            ],
            "issuer": {"name": "id/iss", "registration": {"txid": "44" * 32, "vout": 0}, "owner_policy": {"kind": "key", "pk": "02" + "44" * 32}},
        },
        "signatures": {"policy": {"m": 1, "pks": ["55" * 32]}, "sigs": [{"pk": "55" * 32, "sig": "66" * 64}]},
    }
    code_pre = verifier._check_wire_semantics_pre_key(bad_roster)
    print(f"\n[LOW-04] SPEC-01:223 says guardian-roster consistency is deferred to domain verifiers,")
    print(f"         but seallink_verifier._check_wire_semantics_pre_key (Step 9b.1) returns {code_pre!r} directly.")
    assert code_pre == "WIRE_INTEGER"

    print("\nALL CONFIRMED CONTRADICTIONS IN POC-07 VERIFIED.")


if __name__ == "__main__":
    main()
