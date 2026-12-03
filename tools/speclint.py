#!/usr/bin/env python3
"""
SealLink Specification Consistency, Schema, Cryptography, and Executable Tier 1 Verifier Linter.

Validates:
  1. All JSON files in registry/, schemas/, and vectors/ are valid JSON.
  2. Every cross-file and local $ref in schemas/*.schema.json resolves.
  3. Every schema target in registry/object-types.json resolves and matches its type const.
  4. Cross-registry signer coherence between object-types.json and key-roles.json.
  5. Every SL-<AREA>-<NNN> rule ID across spec/ and profiles/ is uniquely declared,
     and every referenced SL-* ID is declared.
  6. Every seallink-*/1 type and refusal code cited in spec/ and profiles/ is registered.
  7. Every SPEC-*.md carries Status, Evidence / Maturity, References, and Security Considerations.
  8. Full cryptographic & structural re-verification of all vectors/*.json via seallink_ref.py.
  9. LIVE EXECUTION of trace-01, trace-02, trace-03, trace-04, negative semantic & SL-ORIG-016
     fixtures, ALL 90/90 refusal codes in refusal-coverage-matrix.json, and ALL 40/40 registered
     object types through tools/seallink_verifier.py — asserting computed verdicts, refusal codes,
     and journal hash-chain commitments match expected values.
 10. Full Draft 2020-12 metaschema + instance validation of all vectors, emitted JournalEntry
     objects, and exact negative_schema_fixtures refusal codes (required in CI).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(os.environ.get("SEALLINK_ROOT", str(Path(__file__).resolve().parent.parent))).resolve()
_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)
_ROOT_TOOLS = str(ROOT / "tools")
if _ROOT_TOOLS not in sys.path:
    sys.path.append(_ROOT_TOOLS)

import build_refusal_matrix as rm
import build_security_suite as sec
import seallink_ref as sl
import seallink_verifier as sv

REFUSAL_PREFIXES = (
    "ACTION_",
    "WIRE_",
    "CHAIN_",
    "SEAL_",
    "NAME_",
    "MANIFEST_",
    "AUTH_",
    "DEVICE_",
    "ORIGIN_",
    "WARD_",
    "GUARDIAN_",
    "SUBJECT_",
    "RECOVERY_",
    "CONTRACT_",
    "CRED_",
    "NOTARY_",
    "LOG_",
    "GRANT_",
    "INVOKE_",
    "QUOTA_",
    "SESSION_",
    "JOURNAL_",
    "SERVICE_",
    "FEDERATION_",
    "TICKET_",
    "ARTIFACT_",
)

RULE_ID_RE = re.compile(r"`(SL-[A-Z]+-\d{3})`")
VECTOR_RULE_ID_RE = re.compile(r"\b(SL-[A-Z]+-\d{3})\b")
TYPE_RE = re.compile(r"\b(seallink-[a-z0-9-]+/\d+)\b")
CODE_RE = re.compile(r"\b((?:" + "|".join(REFUSAL_PREFIXES) + r")[A-Z0-9_]+)\b")
DOMAIN_ONLY_TAGS = frozenset({
    "seallink-clause/1",
    "seallink-guardian-approval/1",
    "seallink-journal-init/1",
    "seallink-journal-step/1",
    "seallink-merkle-leaf/1",
    "seallink-merkle-node/1",
    "seallink-set-mask/1",
    "seallink-set-slot/1",
    "seallink-artifact-id/1",
    "seallink-log-id/1",
    "seallink-log-entry/1",
    "seallink-batch-empty/1",
    "seallink-log-ckpt-leaf/1",
    "seallink-log-ckpt-node/1",
    "seallink-log-ckpt-empty/1",
    "seallink-smt-empty/1",
    "seallink-smt-leaf/1",
    "seallink-smt-node/1",
    "seallink-pii-disclosure/1",
})
BASE_NON_REFUSAL_IDENTIFIERS = frozenset({
    "NAME_NEW",
    "NAME_FIRSTUPDATE",
    "NAME_UPDATE",
})
NORMATIVE_REGISTRIES = (
    "actions.json",
    "artifact-schemes.json",
    "constraints.json",
    "crypto-algorithms.json",
    "key-roles.json",
    "locator-schemes.json",
    "object-types.json",
    "opreturn-actions.json",
    "refusal-codes.json",
    "service-types.json",
)
OPEN_SCHEMA_ALLOWLIST = frozenset({
    "common.schema.json#/$defs/DeviceKeyCore",
    "common.schema.json#/$defs/DeviceKeySpec",
    "common.schema.json#/$defs/DeviceEntryKeySpec",
    "name-value.schema.json#",
    "name-value.schema.json#/properties/nostr/oneOf[1]/properties/names",
})


def load_json(path: Path, errors: list[str]) -> dict[str, Any] | None:
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception as exc:
        errors.append(f"Invalid JSON in {path.relative_to(ROOT)}: {exc}")
        return None


def resolve_node(doc: dict[str, Any], pointer: str) -> Any:
    if not pointer or pointer == "#":
        return doc
    if not pointer.startswith("#/"):
        return None
    cur: Any = doc
    for part in pointer[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def find_type_consts(node: Any, doc: dict[str, Any], seen: set[str] | None = None) -> set[str]:
    found: set[str] = set()
    if seen is None:
        seen = set()
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/") and ref not in seen:
            seen.add(ref)
            target = resolve_node(doc, ref)
            if target is not None:
                found |= find_type_consts(target, doc, seen)
        props = node.get("properties", {})
        if "type" in props and isinstance(props["type"], dict) and "const" in props["type"]:
            found.add(props["type"]["const"])
        if "payload" in props:
            found |= find_type_consts(props["payload"], doc, seen)
        for k in ("oneOf", "anyOf", "allOf"):
            for sub in node.get(k, []):
                found |= find_type_consts(sub, doc, seen)
    return found


def resolve_pointer(doc: dict[str, Any], pointer: str) -> bool:
    return resolve_node(doc, pointer) is not None


def walk_refs(obj: Any, refs: list[str]) -> None:
    if isinstance(obj, dict):
        if "$ref" in obj and isinstance(obj["$ref"], str):
            refs.append(obj["$ref"])
        for v in obj.values():
            walk_refs(v, refs)
    elif isinstance(obj, list):
        for item in obj:
            walk_refs(item, refs)


def check_cross_registry_coherence(registries: dict[str, Any], errors: list[str]) -> None:
    if "object-types.json" not in registries or "key-roles.json" not in registries:
        return
    roles = {r["role"]: r for r in registries["key-roles.json"].get("roles", [])}
    for entry in registries["object-types.json"].get("types", []):
        obj_type = entry["type"]
        if not entry.get("signed", False):
            continue
        signer_roles = entry.get("signer_roles", [])
        if not signer_roles:
            errors.append(f"Signed type '{obj_type}' has empty signer_roles in object-types.json")
        for role in signer_roles:
            if role not in roles:
                errors.append(f"object-types.json type '{obj_type}' references unknown role '{role}' missing from key-roles.json")
                continue
            rdef = roles[role]
            allowed = rdef.get("allowed_operations", [])
            forbidden = rdef.get("forbidden_operations", [])
            if obj_type in forbidden:
                errors.append(f"Cross-registry conflict: '{obj_type}' permits role '{role}' in object-types.json, but key-roles.json forbids it")
            if obj_type not in allowed:
                errors.append(f"Cross-registry mismatch: '{obj_type}' permits role '{role}' in object-types.json, but '{obj_type}' is absent from key-roles.json allowed_operations")


def collect_schema_instances(obj: Any, out: list[tuple[str, dict[str, Any], str]]) -> None:
    """Recursively collect (schema_ref, instance_obj, path_hint) pairs for positive vector objects."""
    if isinstance(obj, dict):
        if "schema" in obj and "object" in obj and "expected_refusal" not in obj:
            out.append((obj["schema"], obj["object"], obj.get("id", obj["schema"])))
        if "profile_args_schema" in obj and "invocation" in obj:
            inv_obj = obj["invocation"]["object"]
            out.append((obj["profile_args_schema"], inv_obj["payload"]["arguments"], obj["profile_args_schema"]))
        for k, v in obj.items():
            if k in ("negative_schema_fixtures", "negative_semantic_fixtures", "negative_signaturesets", "cases"):
                continue
            collect_schema_instances(v, out)
    elif isinstance(obj, list):
        for item in obj:
            collect_schema_instances(item, out)


def verify_envelope_record(rec: dict[str, Any], label: str, errors: list[str]) -> None:
    obj = rec["object"]
    raw = sl.jcs_encode(obj).decode("utf-8")
    if raw != rec["canonical_jcs"]:
        errors.append(f"Vector {label}: canonical_jcs mismatch")
    if sl.object_id(obj["payload"]) != rec["object_id"]:
        errors.append(f"Vector {label}: object_id mismatch")
    if sl.signing_digest(obj["payload"]).hex() != rec["signing_digest"]:
        errors.append(f"Vector {label}: signing_digest mismatch")
    if sl.content_addr(obj) != rec["content_addr"]:
        errors.append(f"Vector {label}: content_addr mismatch")
    ok, code = sl.verify_envelope_signatures(obj)
    if not ok:
        errors.append(f"Vector {label}: BIP-340 signature verification failed ({code})")


def verify_unsigned_record(rec: dict[str, Any], label: str, errors: list[str]) -> None:
    obj = rec["object"]
    raw = sl.jcs_encode(obj).decode("utf-8")
    if raw != rec["canonical_jcs"]:
        errors.append(f"Vector {label}: canonical_jcs mismatch")
    if sl.object_id(obj) != rec["object_id"]:
        errors.append(f"Vector {label}: object_id mismatch")
    if sl.content_addr(obj) != rec["content_addr"]:
        errors.append(f"Vector {label}: content_addr mismatch")


def _assert_journal_write(got_jw: dict[str, Any], exp_jw: dict[str, Any], label: str, errors: list[str]) -> None:
    if got_jw["c_before"] != exp_jw["c_before"] or got_jw["c_after"] != exp_jw["c_after"]:
        errors.append(f"Verifier {label}: journal commitment mismatch (got {got_jw['c_before'][:12]}->{got_jw['c_after'][:12]})")
    if got_jw["entry"] != exp_jw["entry"]["object"]:
        errors.append(f"Verifier {label}: journal entry object mismatch")
    j_err = sv.validate_against_schema("schemas/invocation.schema.json#/$defs/JournalEntry", got_jw["entry"], require_jsonschema=False)
    if j_err is not None:
        errors.append(f"Verifier {label}: emitted JournalEntry failed Draft 2020-12 schema: {j_err}")


def execute_traces_and_matrix(
    vectors: dict[str, dict[str, Any]],
    registered_codes: set[str],
    require_jsonschema: bool,
    errors: list[str],
    *,
    fail_fast: bool = False,
) -> tuple[int, int, int]:
    """Execute ALL traces (trace-01..04), ALL 90/90 refusal-coverage-matrix cases,
    ALL security-conformance cases, and 10 live verifier-mutation tests via Tier1Verifier.
    """
    exec_checks = 0
    covered_refusals: set[str] = set()

    # --- Execute trace-01-mail-offline-revoke.json ---
    if "trace-01-mail-offline-revoke.json" in vectors:
        t1 = vectors["trace-01-mail-offline-revoke.json"]
        v = sv.Tier1Verifier(require_jsonschema=require_jsonschema)
        ch = sv.ChainView(t1["initial_chain_state"])
        jr = sv.FencedJournal.from_dict(t1["initial_journal_state"])
        exec_cfg = t1["executor_config"]
        alice_man = t1["ledger_state"]["alice_manifest"]["object"]
        host_man = t1["ledger_state"]["host_manifest"]["object"]
        manifests_t1 = {sl.content_addr(alice_man): alice_man, sl.content_addr(host_man): host_man}
        bundle = {
            "grants": [t1["grant"]["object"]],
            "manifests": manifests_t1,
        }
        if "recipient_manifest" in t1["ledger_state"]:
            rcpt_man = t1["ledger_state"]["recipient_manifest"]["object"]
            bundle["recipient_manifest"] = rcpt_man
            manifests_t1[sl.content_addr(rcpt_man)] = rcpt_man
        if "recipient_auth_proof" in t1["ledger_state"]:
            bundle["recipient_auth_proof"] = t1["ledger_state"]["recipient_auth_proof"]
        mime_b = bytes.fromhex(t1["ledger_state"]["mime_bytes_hex"])
        s1_res_obj = t1["steps"][0]["result_object"]["object"]
        if s1_res_obj["size_bytes"] != str(len(mime_b)) or s1_res_obj["mime_sha256"] != sl.sha256(mime_b).hex():
            errors.append("trace-01: MailReadResult size_bytes/mime_sha256 disagrees with mime_bytes_hex")
        exec_checks += 1

        for st in t1["steps"]:
            if "chain_patch" in st:
                ch.apply_patch(st["chain_patch"])
            if "invocation" in st:
                rcpt_cache = st["receipt"]["object"] if "receipt" in st else None
                res = v.verify_invocation(
                    st["invocation"]["object"],
                    bundle,
                    ch,
                    jr,
                    exec_cfg,
                    receipt_env_for_cache=rcpt_cache,
                    actual_message_meta=st.get("actual_message_meta"),
                )
                if res.verdict != st["expected_verdict"]:
                    errors.append(f"trace-01 step {st['step']}: expected verdict {st['expected_verdict']}, got {res.verdict} ({res.refusal_code})")
                if st.get("expected_refusal") != res.refusal_code:
                    errors.append(f"trace-01 step {st['step']}: expected refusal {st.get('expected_refusal')}, got {res.refusal_code}")
                if res.refusal_code:
                    covered_refusals.add(res.refusal_code)
                if "journal_write" in st:
                    if not res.journal_writes:
                        errors.append(f"trace-01 step {st['step']}: expected journal write, got none")
                    else:
                        _assert_journal_write(res.journal_writes[0], st["journal_write"], f"trace-01/step-{st['step']}", errors)
                if "settlement_journal_write" in st:
                    if len(res.journal_writes) < 2:
                        errors.append(f"trace-01 step {st['step']}: expected terminal settlement journal write")
                    else:
                        _assert_journal_write(res.journal_writes[1], st["settlement_journal_write"], f"trace-01/step-{st['step']}/settlement", errors)
                exec_checks += 1
            else:
                _, serr, jw = v.evaluate_seal(
                    t1["grant"]["object"]["payload"]["revocation"]["seal"],
                    ch,
                    required_depth=1,
                    journal=jr,
                    subject_id=t1["grant"]["object_id"],
                    subject_kind="grant",
                )
                if serr != st["expected_seal_refusal"] or jw is None:
                    errors.append(f"trace-01 step {st['step']}: expected seal refusal {st['expected_seal_refusal']}, got {serr}")
                else:
                    covered_refusals.add(serr)
                    _assert_journal_write(jw, st["journal_write"], f"trace-01/step-{st['step']}", errors)
                exec_checks += 1

    # --- Execute trace-02-guardian-succession-assent.json ---
    if "trace-02-guardian-succession-assent.json" in vectors:
        t2 = vectors["trace-02-guardian-succession-assent.json"]
        if "trusted_origin_issuers" in t2:
            errors.append("trace-02: legacy bare trusted_origin_issuers MUST NOT be published (use trusted_origin_issuer_pins NamePins)")
        v = sv.Tier1Verifier(
            trusted_origin_issuer_pins=t2.get("trusted_origin_issuer_pins"),
            require_jsonschema=require_jsonschema,
        )
        ch = sv.ChainView(t2["chain_state"])
        origin_bundle = {
            "origin": t2["origin"]["object"],
            "origin_anchor_txid": t2["origin_anchor_txid"],
            "name_binding": t2["name_binding"]["object"],
            "name_binding_txid": t2["name_binding_txid"],
            "guardian_records": [
                t2["stage_0_initial_activation"]["guardian_record"]["object"],
                t2["stage_1_appointment"]["guardian_record"]["object"],
            ],
            "guardian_assents": [
                t2["stage_0_initial_activation"]["guardian_assent"]["object"],
                t2["stage_1_appointment"]["guardian_assent"]["object"],
            ],
            "roster_records": [t2["roster_transition"]["roster_record"]["object"]],
            "initial_guardian_disclosures": {"1": t2["initial_guardian_1_disclosure"]},
            "opened_majority_unix": t2["majority_disclosure"]["majority_obj"]["majority_unix"],
            "majority_salt_hex": t2["majority_disclosure"]["salt_hex"],
        }
        contract_obj = t2["contract"]["object"]
        for av in t2["assent_verdicts"]:
            res = v.verify_assent(av["assent"]["object"], contract_obj, origin_bundle, ch)
            if res.verdict != av["expected_verdict"] or res.refusal_code != av.get("expected_refusal"):
                errors.append(f"trace-02 '{av['id']}': expected ({av['expected_verdict']}, {av.get('expected_refusal')}), got ({res.verdict}, {res.refusal_code})")
            elif av["expected_verdict"] == "ADMIT":
                if res.details.get("verified_slots") != av.get("verified_slots") or res.details.get("verified_revision") != av.get("verified_revision") or res.details.get("derived_event_class") != av.get("derived_event_class"):
                    errors.append(f"trace-02 '{av['id']}': details mismatch {res.details}")
            if res.refusal_code:
                covered_refusals.add(res.refusal_code)
            exec_checks += 1

        # Execute co-tenant same-role party_id contract coverage check
        ct = t2["co_tenant_same_role_contract"]
        res_ct = v.verify_contract_assents(
            ct["contract"]["object"],
            [a["object"] for a in ct["assents"]],
            None,
            ch,
        )
        if res_ct.verdict != ct["expected_verdict"] or res_ct.details.get("covered_party_ids") != ct["expected_covered_party_ids"]:
            errors.append(f"trace-02 co_tenant_same_role_contract failed: got {(res_ct.verdict, res_ct.refusal_code, res_ct.details)}")
        exec_checks += 1

        # Execute BOTH positive name_recovery continuation branches!
        nr = t2["name_recovery_positive_traces"]
        b2_obj = nr["candidate_b2"]["object"]
        b3_obj = nr["candidate_b3"]["object"]
        ba = nr["branch_a_timely_0x10_cancel_restores_b1"]
        ob_a = {**origin_bundle, "recovery_bindings": [b2_obj]}
        st_a, err_a = v.verify_origin_and_status(ob_a, sv.ChainView(ba["chain_state"]))
        if err_a is not None or st_a is None or sl.object_id(st_a["binding"]) != ba["expected_active_binding_id"]:
            errors.append(f"trace-02 recovery branch A restore B1 failed: got {(st_a, err_a)}")
        elif st_a["active_recovery_seal"]["txid"] != ba["expected_active_recovery_seal"]["txid"] or st_a["active_recovery_seal"]["vout"] != ba["expected_active_recovery_seal"]["vout"]:
            errors.append(f"trace-02 recovery branch A next_recovery_seal mismatch: {st_a['active_recovery_seal']}")
        _, err_a_b2 = v.verify_origin_and_status(ob_a, sv.ChainView(ba["chain_state"]), assert_binding_id=sl.object_id(b2_obj))
        if err_a_b2 != ba["expected_cancelled_b2_refusal"]:
            errors.append(f"trace-02 recovery branch A cancelled B2 check failed: got {err_a_b2}")
        exec_checks += 2

        bb = nr["branch_b_post_delay_recovery_promotes_b3"]
        ob_b = {**origin_bundle, "recovery_bindings": [b2_obj, b3_obj]}
        st_b, err_b = v.verify_origin_and_status(ob_b, sv.ChainView(bb["chain_state"]))
        if err_b is not None or st_b is None or sl.object_id(st_b["binding"]) != bb["expected_active_binding_id"]:
            errors.append(f"trace-02 recovery branch B promote B3 failed: got {(st_b, err_b)}")
        elif st_b["active_recovery_seal"]["txid"] != bb["expected_active_recovery_seal"]["txid"] or st_b["active_recovery_seal"]["vout"] != bb["expected_active_recovery_seal"]["vout"]:
            errors.append(f"trace-02 recovery branch B next_recovery_seal mismatch: {st_b['active_recovery_seal']}")
        _, err_b_old = v.verify_origin_and_status(ob_b, sv.ChainView(bb["chain_state"]), assert_binding_id=sl.object_id(t2["name_binding"]["object"]))
        if err_b_old != bb["expected_superseded_b1_refusal"]:
            errors.append(f"trace-02 recovery branch B superseded B1 check failed: got {err_b_old}")
        exec_checks += 2

    # --- Execute trace-03-delegation-pool-single-use.json ---
    if "trace-03-delegation-pool-single-use.json" in vectors:
        t3 = vectors["trace-03-delegation-pool-single-use.json"]
        v = sv.Tier1Verifier(require_jsonschema=require_jsonschema)
        ch_a = sv.ChainView(t3["initial_chain_state"])
        jr_a = sv.FencedJournal.from_dict({"journal_id": t3["station_a_journal_id"]})
        exec_a = t3["station_a_config"]
        c1t = t3["child_1_trace"]
        bundle_c1 = {"grants": [t3["parent_grant"]["object"], t3["child_1_single_use"]["object"]]}
        use_txid = c1t["use_txid_wrapper"]
        inv1 = c1t["invocation"]["object"]
        actual_usage = c1t.get("actual_quota_usage")

        # Step A: mempool unconfirmed
        ra = v.verify_invocation(inv1, bundle_c1, ch_a, jr_a, exec_a, use_txid=use_txid, actual_quota_usage=actual_usage)
        if ra.verdict != c1t["step_a_mempool_unconfirmed"]["expected_verdict"] or ra.refusal_code != c1t["step_a_mempool_unconfirmed"]["expected_refusal"]:
            errors.append(f"trace-03 step_a failed: got {(ra.verdict, ra.refusal_code)}")
        exec_checks += 1

        ch_a.apply_patch(t3["confirm_use_tx_patch"])

        # Step B: crash-in-effect-window (4 dual-account reservations) + witness-verified replay_persisted_entries restart!
        jr_crash = sv.FencedJournal.from_dict({"journal_id": t3["station_a_crash_journal_id"]})
        rb1 = v.verify_invocation(inv1, bundle_c1, ch_a, jr_crash, exec_a, use_txid=use_txid, simulate_crash_before_settlement=True, actual_quota_usage=actual_usage)
        jr_restarted = sv.FencedJournal.replay_persisted_entries(
            t3["station_a_crash_journal_id"],
            [w["entry"] for w in rb1.journal_writes],
            chain_scope=(t3["initial_chain_state"]["network"], t3["initial_chain_state"]["genesis"]),
            witness_pos=jr_crash.pos,
            witness_commitment=jr_crash.commitment,
        )
        rb2 = v.verify_invocation(inv1, bundle_c1, ch_a, jr_restarted, exec_a, use_txid=use_txid, actual_quota_usage=actual_usage)
        exp_b = c1t["step_b_crash_in_effect_window"]
        if (
            rb1.verdict != "UNCERTAIN"
            or len(rb1.journal_writes) != len(exp_b["crash_journal_writes"])
            or rb2.verdict != exp_b["expected_verdict_after_restart"]
            or rb2.outcome != exp_b["expected_outcome"]
            or rb2.details.get("unsettled_count") != exp_b["expected_unsettled_count"]
            or rb2.journal_writes
        ):
            errors.append(f"trace-03 step_b crash recovery failed: rb1={(rb1.verdict, len(rb1.journal_writes))} rb2={(rb2.verdict, rb2.outcome, rb2.details)}")
        else:
            for idx, (got_jw, exp_jw) in enumerate(zip(rb1.journal_writes, exp_b["crash_journal_writes"])):
                _assert_journal_write(got_jw, exp_jw, f"trace-03/step_b[{idx}]", errors)
        exec_checks += 2

        # Step C: confirmed execution -> ADMIT + exact 10-entry dual-account multi-quota journal chain + exact settled balances!
        exp_c = c1t["step_c_confirmed_execute"]
        rc = v.verify_invocation(inv1, bundle_c1, ch_a, jr_a, exec_a, use_txid=use_txid, receipt_env_for_cache=exp_c["receipt"]["object"], actual_quota_usage=actual_usage)
        if rc.verdict != exp_c["expected_verdict"] or len(rc.journal_writes) != len(exp_c["journal_chain"]) or jr_a.unsettled_reservations:
            errors.append(f"trace-03 step_c failed: got {(rc.verdict, rc.refusal_code, len(rc.journal_writes), len(jr_a.unsettled_reservations))}")
        else:
            for idx, (got_jw, exp_jw) in enumerate(zip(rc.journal_writes, exp_c["journal_chain"])):
                _assert_journal_write(got_jw, exp_jw, f"trace-03/step_c[{idx}]", errors)
            exp_bals = exp_c["expected_settled_balances"]
            if isinstance(exp_bals, list):
                for b_item in exp_bals:
                    qk_norm = sv._normalize_qkey(b_item["quota_key"])
                    got_bal = jr_a.quotas_used.get((b_item["account"], qk_norm, b_item["bucket_id"]))
                    if got_bal != b_item["used"]:
                        errors.append(f"trace-03 step_c balance {b_item['account']}|{qk_norm}: expected {b_item['used']}, got {got_bal}")
            else:
                for bal_k, exp_bal in exp_bals.items():
                    sc, qk = bal_k.split("|", 1)
                    got_bal = jr_a.quotas_used.get((sc, sv._normalize_qkey(qk), "term"))
                    if got_bal != exp_bal:
                        errors.append(f"trace-03 step_c balance {bal_k}: expected {exp_bal}, got {got_bal}")
        exec_checks += 1

        # Step D: unauthenticated forged replay -> WIRE_SIGNATURE
        exp_d = c1t["step_d_unauthenticated_replay_rejected"]
        rd = v.verify_invocation(exp_d["invocation"]["object"], bundle_c1, ch_a, jr_a, exec_a, use_txid=use_txid)
        if rd.verdict != exp_d["expected_verdict"] or rd.refusal_code != exp_d["expected_refusal"]:
            errors.append(f"trace-03 step_d forged replay failed: got {(rd.verdict, rd.refusal_code)}")
        exec_checks += 1

        # Step E: authenticated replay same invocation_id -> cached receipt
        exp_e = c1t["step_e_authenticated_replay_same_invocation_id"]
        re_res = v.verify_invocation(inv1, bundle_c1, ch_a, jr_a, exec_a, use_txid=use_txid)
        if re_res.verdict != exp_e["expected_verdict"] or re_res.cached_receipt_content_addr != exp_e["cached_receipt_content_addr"] or re_res.journal_writes:
            errors.append(f"trace-03 step_e cached replay failed: got {(re_res.verdict, re_res.cached_receipt_content_addr)}")
        exec_checks += 1

        # Step F: new nonce replay -> INVOKE_REPLAY
        exp_f = c1t["step_f_new_nonce_replay"]
        if "chain_patch" in exp_f:
            ch_a.apply_patch(exp_f["chain_patch"])
        rf = v.verify_invocation(exp_f["invocation"]["object"], bundle_c1, ch_a, jr_a, exec_a, use_txid=use_txid)
        if rf.verdict != exp_f["expected_verdict"] or rf.refusal_code != exp_f["expected_refusal"]:
            errors.append(f"trace-03 step_f new nonce replay failed: got {(rf.verdict, rf.refusal_code)}")
        exec_checks += 1

        # Atomic multi-quota rollback check
        rb_case = t3["atomic_quota_rollback"]
        jr_rb = sv.FencedJournal.from_dict({"journal_id": t3["station_a_rollback_journal_id"]})
        r_rb = v.verify_invocation(
            rb_case["invocation"]["object"],
            {"grants": [t3["parent_grant"]["object"], rb_case["grant"]["object"]]},
            sv.ChainView(t3["initial_chain_state"]),
            jr_rb,
            exec_a,
        )
        if (
            r_rb.verdict != rb_case["expected_verdict"]
            or r_rb.refusal_code != rb_case["expected_refusal"]
            or len(r_rb.journal_writes) != rb_case["expected_journal_writes"]
            or bool(jr_rb.quotas_used)
        ):
            errors.append(f"trace-03 atomic_quota_rollback failed: got {(r_rb.verdict, r_rb.refusal_code, len(r_rb.journal_writes), jr_rb.quotas_used)}")
        exec_checks += 1

        # Child 2 issuer branch-1 revocation -> SEAL_SPENT then GRANT_CLOSED
        c2 = t3["child_2_issuer_revocation"]
        ch_b = sv.ChainView(t3["initial_chain_state"])
        jr_b = sv.FencedJournal.from_dict({"journal_id": t3["station_b_journal_id"]})
        bundle_c2 = {"grants": [t3["parent_grant"]["object"], c2["grant"]["object"]]}
        r2a = v.verify_invocation(c2["first_invocation"]["object"], bundle_c2, ch_b, jr_b, t3["station_b_config"])
        r2b = v.verify_invocation(c2["subsequent_invocation"]["object"], bundle_c2, ch_b, jr_b, t3["station_b_config"])
        if r2a.refusal_code != c2["first_observation_refusal"] or r2b.refusal_code != c2["subsequent_request_refusal"]:
            errors.append(f"trace-03 child_2 revocation failed: got {(r2a.refusal_code, r2b.refusal_code)}")
        else:
            _assert_journal_write(r2a.journal_writes[0], c2["closure_journal_write"], "trace-03/child_2_closure", errors)
        exec_checks += 2

    # --- Execute trace-04-agent-guardian-intake.json ---
    if "trace-04-agent-guardian-intake.json" in vectors:
        t4 = vectors["trace-04-agent-guardian-intake.json"]
        if "trusted_origin_issuers" in t4:
            errors.append("trace-04: legacy bare trusted_origin_issuers MUST NOT be published (use trusted_origin_issuer_pins NamePins)")
        v = sv.Tier1Verifier(
            trusted_origin_issuer_pins=t4.get("trusted_origin_issuer_pins"),
            require_jsonschema=require_jsonschema,
        )
        ch = sv.ChainView(t4["initial_chain_state"])
        jr = sv.FencedJournal.from_dict(t4["initial_journal_state"])
        exec_cfg = t4["executor_config"]
        raw_msg = t4["raw_message_utf8"].encode("utf-8")
        origin_bundle = {
            "origin": t4["origin"]["object"],
            "origin_anchor_txid": t4["origin_anchor_txid"],
            "name_binding": t4["name_binding"]["object"],
            "name_binding_txid": t4["name_binding_txid"],
            "guardian_records": [g["object"] for g in t4["guardian_records"]],
            "guardian_assents": [ga["object"] for ga in t4["guardian_assents"]],
            "roster_records": [],
            "initial_guardian_disclosures": t4["initial_guardian_disclosures"],
        }
        for st in t4["steps"]:
            if "chain_patch" in st:
                ch.apply_patch(st["chain_patch"])
            grant_obj = t4[st["grant_ref"]]["object"]
            bundle = {"grants": [grant_obj], "origin_bundle": origin_bundle}
            rcpt_cache = st["receipt"]["object"] if "receipt" in st else None
            res = v.verify_invocation(st["invocation"]["object"], bundle, ch, jr, exec_cfg, receipt_env_for_cache=rcpt_cache, raw_message_bytes=raw_msg)
            if res.verdict != st["expected_verdict"] or res.refusal_code != st.get("expected_refusal"):
                errors.append(f"trace-04 step {st['step']}: expected ({st['expected_verdict']}, {st.get('expected_refusal')}), got ({res.verdict}, {res.refusal_code})")
            elif st["expected_verdict"] == "ADMIT":
                if res.details.get("derived_event_class") != st.get("derived_event_class") or res.details.get("verified_slots") != st.get("verified_slots") or res.details.get("verified_guardians") != st.get("verified_guardians"):
                    errors.append(f"trace-04 step {st['step']}: verified details mismatch {res.details}")
                if res.journal_writes and "journal_write" in st:
                    _assert_journal_write(res.journal_writes[0], st["journal_write"], f"trace-04/step-{st['step']}", errors)
                if "settlement_journal_write" in st:
                    if len(res.journal_writes) < 2:
                        errors.append(f"trace-04 step {st['step']}: expected terminal settlement journal write")
                    else:
                        _assert_journal_write(res.journal_writes[1], st["settlement_journal_write"], f"trace-04/step-{st['step']}/settlement", errors)
            exec_checks += 1

    # --- Execute refusal-coverage-matrix.json (MUST cover 100% = 90/90 refusal codes, all tagged with module!) ---
    valid_modules = {"core", "bearer-sessions", "service-migration", "federated-screening", "artifact-notarization", "webauthn-fido2"}
    if fail_fast and errors:
        return exec_checks, len(covered_refusals), 0
    if "refusal-coverage-matrix.json" not in vectors:
        errors.append("Missing vectors/refusal-coverage-matrix.json")
    else:
        mat = vectors["refusal-coverage-matrix.json"]
        for case in mat.get("cases", []):
            if case.get("module") not in valid_modules:
                errors.append(f"refusal-coverage-matrix '{case.get('code')}': missing or invalid module tag {case.get('module')!r}")
            run_case = case
            if case.get("module") == "core" and "enabled_modules" not in case.get("inputs", {}):
                run_case = {**case, "inputs": {**case["inputs"], "enabled_modules": ["core"]}}
            got = rm.execute_matrix_case(run_case, require_jsonschema=require_jsonschema)
            if got != case["expected_refusal"]:
                errors.append(f"refusal-coverage-matrix '{case['code']}': expected {case['expected_refusal']}, verifier computed {got!r}")
                if fail_fast:
                    return exec_checks, len(covered_refusals), 0
            else:
                covered_refusals.add(got)
            exec_checks += 1

    # --- Execute security-conformance.json (all adversarial false-admit & interop cases, all tagged with module!) ---
    mutations_killed = 0
    if "security-conformance.json" not in vectors:
        errors.append("Missing vectors/security-conformance.json")
    else:
        ss = vectors["security-conformance.json"]
        seen_sec_ids: set[str] = set()
        for case in ss.get("cases", []):
            cid = case["id"]
            if case.get("module") not in valid_modules:
                errors.append(f"security-conformance '{cid}': missing or invalid module tag {case.get('module')!r}")
            if cid in seen_sec_ids:
                errors.append(f"Duplicate security-conformance case id: '{cid}'")
            seen_sec_ids.add(cid)
            if "trusted_origin_issuers" in case.get("inputs", {}):
                errors.append(f"security-conformance '{cid}': legacy bare trusted_origin_issuers MUST NOT be published")
            run_case = case
            if case.get("module") == "core" and "enabled_modules" not in case.get("inputs", {}):
                run_case = {**case, "inputs": {**case["inputs"], "enabled_modules": ["core"]}}
            got_v, got_c = sec.execute_security_case(run_case, require_jsonschema=require_jsonschema)
            if (got_v, got_c) != (case["expected_verdict"], case.get("expected_refusal")):
                errors.append(f"security-conformance '{cid}': expected {(case['expected_verdict'], case.get('expected_refusal'))}, got {(got_v, got_c)}")
                if fail_fast:
                    return exec_checks, len(covered_refusals), 0
            exec_checks += 1
        if "refusal-coverage-matrix.json" in vectors:
            mutations_killed, mut_errs = sec.run_verifier_mutation_tests(
                ss, vectors["refusal-coverage-matrix.json"], require_jsonschema=require_jsonschema
            )
            errors.extend(mut_errs)

    missing_exec = sorted(registered_codes - covered_refusals)
    if missing_exec:
        errors.append(f"Incomplete executable refusal coverage ({len(covered_refusals)}/{len(registered_codes)}): missing {', '.join(missing_exec)}")

    return exec_checks, len(covered_refusals), mutations_killed


def verify_all_vectors(
    vectors: dict[str, dict[str, Any]],
    registered_codes: set[str],
    require_jsonschema: bool,
    errors: list[str],
    *,
    fail_fast: bool = False,
) -> tuple[int, int, int, int]:
    checked = 0
    # 1. wire-jcs-and-hashes.json
    if "wire-jcs-and-hashes.json" in vectors:
        v = vectors["wire-jcs-and-hashes.json"]
        for c in v["jcs_positive"]:
            ok, res = sl.jcs_validate(c["input_utf8"].encode("utf-8"))
            if not ok:
                errors.append(f"wire positive JCS '{c['id']}' failed: {res}")
            checked += 1
        for c in v["jcs_negative"]:
            ok, code = sl.jcs_validate(bytes.fromhex(c["input_hex"]))
            if ok or code != c["expected_refusal"]:
                errors.append(f"wire negative JCS '{c['id']}' expected {c['expected_refusal']}, got {(ok, code)}")
            checked += 1
        cc = v["clause_commitment"]
        got_cc = sl.clause_commit(cc["salt_hex"], cc["clause_obj"])
        if got_cc != cc["commitment_hex"]:
            errors.append(f"clause_commitment mismatch: {got_cc} != {cc['commitment_hex']}")
        checked += 1
        th = v["three_hashes_and_signatureset"]
        verify_envelope_record(th["envelope_2of3_subset_ab"], "wire/2of3_ab", errors)
        verify_envelope_record(th["envelope_2of3_subset_ac"], "wire/2of3_ac", errors)
        if th["envelope_2of3_subset_ab"]["object_id"] != th["envelope_2of3_subset_ac"]["object_id"]:
            errors.append("wire/2of3 object_id invariance failed")
        t1v_w = sv.Tier1Verifier(require_jsonschema=require_jsonschema, enabled_modules=sv.ALL_OPTIONAL_MODULES)
        for neg in th["negative_signaturesets"]:
            ok, code = sl.verify_envelope_signatures(neg["object"])
            if ok or code != neg["expected_refusal"]:
                errors.append(f"wire negative sigset '{neg['id']}' expected {neg['expected_refusal']}, got {(ok, code)}")
            ok_w, code_w = t1v_w.verify_wire_bytes(sl.jcs_encode(neg["object"]))
            if ok_w or code_w != neg["expected_refusal"]:
                errors.append(f"wire negative sigset '{neg['id']}' verify_wire_bytes expected {neg['expected_refusal']}, got {(ok_w, code_w)}")
            checked += 2
        if "device_signature_algorithms" in v:
            dsa = v["device_signature_algorithms"]
            verify_envelope_record(dsa["owner_command_ed25519"], "wire/ed25519", errors)
            verify_envelope_record(dsa["owner_command_p256_low_s"], "wire/p256_low_s", errors)
            for k_hw in ("owner_command_ssh_ed25519", "owner_command_fido2_es256", "owner_command_fido2_eddsa"):
                if k_hw in dsa:
                    verify_envelope_record(dsa[k_hw], f"wire/{k_hw}", errors)
                    checked += 1
            checked += 2
        if "ed25519_speccheck" in v:
            for ec in v["ed25519_speccheck"]:
                got_ok = sl.ed25519_verify(bytes.fromhex(ec["msg_hex"]), ec["pubkey_hex"], ec["sig_hex"])
                if got_ok is not bool(ec["expected_valid"]):
                    errors.append(f"wire ed25519_speccheck '{ec['id']}' expected {ec['expected_valid']}, got {got_ok}")
                checked += 1
        if "journal_commit_vectors" in v:
            jcv = v["journal_commit_vectors"]
            c0 = sl.journal_commit_init(jcv["journal_id"], jcv["network"], jcv["genesis"])
            if c0 != jcv["c0"]:
                errors.append(f"wire journal_commit_init mismatch: {c0} != {jcv['c0']}")
            cur_c = c0
            for st in jcv["steps"]:
                cur_c = sl.journal_commit_step(cur_c, st["entry"])
                if cur_c != st["c_after"]:
                    errors.append(f"wire journal_commit_step '{st['id']}' mismatch: {cur_c} != {st['c_after']}")
                checked += 1
            checked += 1
        if "artifact_and_log_primitives" in v:
            alp = v["artifact_and_log_primitives"]
            for fv in alp["fsverity_sha256_linux"]:
                if "data_hex" in fv:
                    raw_b = bytes.fromhex(fv["data_hex"])
                elif "data_segments" in fv:
                    raw_b = b"".join(bytes([int(seg["byte"])]) * int(seg["length"]) for seg in fv["data_segments"])
                elif "data_pattern" in fv:
                    dp = fv["data_pattern"]
                    raw_b = bytes([int(dp["byte"])]) * int(dp["length"])
                else:
                    raw_b = (b"A" * 4096) + (b"B" * 100)
                if sl.fsverity_sha256_digest(raw_b) != fv["digest"]:
                    errors.append(f"wire fsverity '{fv['id']}' digest mismatch")
                checked += 1
            for tv in alp["artifact_target_ids"]:
                if sl.artifact_target_id(tv["artifact_identity"]) != tv["target_id"]:
                    errors.append(f"wire artifact_target_id '{tv['id']}' mismatch")
                checked += 1
            lg = alp["log_id_golden"]
            lg_name = lg.get("issuer_name", lg.get("name"))
            lg_reg = lg.get("issuer_registration", lg.get("registration"))
            if sl.compute_log_id(lg["network"], lg["genesis"], lg["role"], lg_name, lg_reg, lg["genesis_seal_outpoint"]) != lg["log_id"]:
                errors.append("wire log_id_golden mismatch")
            checked += 1
            if "log_id_with_predecessor" in alp:
                lgp = alp["log_id_with_predecessor"]
                lgp_name = lgp.get("issuer_name", lgp.get("name"))
                lgp_reg = lgp.get("issuer_registration", lgp.get("registration"))
                if not lgp.get("predecessor_terminal_denials_root") or sl.compute_log_id(
                    lgp["network"],
                    lgp["genesis"],
                    lgp["role"],
                    lgp_name,
                    lgp_reg,
                    lgp["genesis_seal_outpoint"],
                    predecessor_log_id=lgp["predecessor_log_id"],
                    predecessor_terminal_denials_root=lgp["predecessor_terminal_denials_root"],
                ) != lgp["log_id"]:
                    errors.append("wire log_id_with_predecessor mismatch")
                checked += 1
            if "salted_set_merkle_construction" in alp:
                for smc in alp["salted_set_merkle_construction"]:
                    seed_b = bytes.fromhex(smc["mask_seed_hex"])
                    d_val = int(smc["depth"])
                    got_root, got_proofs = sl.build_salted_set_merkle(smc["entries"], depth=d_val, mask_seed=seed_b)
                    if got_root != smc["root"]:
                        errors.append(f"wire salted_set_merkle_construction '{smc['id']}' root mismatch")
                    if smc["entries"]:
                        if len(got_proofs) != len(smc["proofs"]):
                            errors.append(f"wire salted_set_merkle_construction '{smc['id']}' proof count mismatch")
                        for ep_i in smc["proofs"]:
                            gp_i = got_proofs.get(ep_i.get("leaf_digest"))
                            if gp_i != ep_i or len(gp_i.get("steps", [])) != d_val or not sl.verify_merkle_proof(gp_i, max_steps=d_val):
                                errors.append(f"wire salted_set_merkle_construction '{smc['id']}' proof verification mismatch")
                            checked += 1
                    else:
                        exp_empty = sl.salted_set_empty_mask(seed_b, d_val, 0).hex()
                        if got_root != exp_empty:
                            errors.append(f"wire salted_set_merkle_construction '{smc['id']}' empty root != M(D, 0)")
                    checked += 2
            if "sshsig_real_keygen" in alp:
                skg = alp["sshsig_real_keygen"]
                got_pre = sl.sshsig_preimage(bytes.fromhex(skg["digest_hex"]))
                if got_pre.hex() != skg["preimage_hex"] or len(got_pre) != 103:
                    errors.append("wire sshsig_real_keygen 103-byte preimage mismatch")
                if not sl.ssh_ed25519_verify(bytes.fromhex(skg["digest_hex"]), skg["pubkey_hex"], skg["sig_hex"]):
                    errors.append("wire sshsig_real_keygen signature verification failed")
                checked += 2
            if "loc_type_frames" in alp:
                for ltf in alp["loc_type_frames"]:
                    lt_int = int(ltf["loc_type_byte"])
                    act_int = int(ltf["action"], 16)
                    ptr_h = ltf["locator_hex"] or None
                    enc_f = sl.encode_opreturn(
                        act_int,
                        ltf["commitment"],
                        loc_type=lt_int,
                        pointer_hex=ptr_h,
                    )
                    dec_f = sl.decode_opreturn(enc_f)
                    if (
                        enc_f.hex() != ltf["script_pubkey_hex"]
                        or dec_f["action"] != ltf["action"]
                        or dec_f["commitment"] != ltf["commitment"]
                        or dec_f["loc_type"] != f"0x{lt_int:02x}"
                        or dec_f.get("pointer", "") != ltf["locator_hex"]
                    ):
                        errors.append(f"wire loc_type_frames '{ltf['id']}' mismatch")
                    checked += 1
            if "x25519_low_order_rejects" in alp:
                for xlo in alp["x25519_low_order_rejects"]:
                    if sl.is_valid_x25519_pubkey(xlo):
                        errors.append(f"wire x25519_low_order_rejects accepted invalid/low-order key {xlo}")
                    checked += 1
            if "ed25519_mixed_order_R_reject" in alp:
                em = alp["ed25519_mixed_order_R_reject"]
                if sl.ed25519_verify(bytes.fromhex(em["msg_hex"]), em["pk_hex"], em["sig_hex"]):
                    errors.append("wire ed25519_mixed_order_R_reject unexpectedly verified mixed-order R!")
                checked += 1
            if "auxpow_parent_is_auxpow_reject" in alp:
                ab8 = alp["auxpow_parent_is_auxpow_reject"]
                if sl.verify_namecoin_auxpow(ab8["header_hex"], ab8["auxpow"], network=ab8["network"], height=int(ab8["height"])):
                    errors.append("wire auxpow_parent_is_auxpow_reject unexpectedly accepted parent block with auxpow bit 0x100!")
                checked += 1
            led = alp.get("log_entry_digests")
            if isinstance(led, dict) and isinstance(led.get("input_content_addr"), str):
                ica = led["input_content_addr"]
                for k_le, b_le in (("entry_0x01", 0x01), ("entry_0x02", 0x02), ("entry_0x03", 0x03), ("entry_0x04", 0x04)):
                    if k_le in led:
                        got_le = sl.log_entry_digest(b_le, ica)
                        if got_le != led[k_le]:
                            errors.append(f"wire log_entry_digests.{k_le} mismatch: {got_le} != {led[k_le]}")
                        checked += 1
            rt = alp["rfc9162_checkpoints_tree"]
            ck_leaves = [sl.ckpt_leaf(i + 1, ca) for i, ca in enumerate(rt.get("checkpoint_state_ids", rt.get("checkpoint_object_ids", rt.get("checkpoint_content_addrs", []))))]
            if (
                sl.rfc9162_mth(ck_leaves[:3]).hex() != rt["mth_3"]
                or sl.rfc9162_peaks(ck_leaves[:3]) != rt["peaks_3"]
                or sl.rfc9162_append_leaf_to_peaks(rt["peaks_3"], 3, ck_leaves[3]) != rt["mth_4"]
                or sl.rfc9162_mth(ck_leaves).hex() != rt["mth_5"]
                or not sl.rfc9162_verify_inclusion(ck_leaves[2], 2, 5, rt["inclusion_idx2_in_5"]["hashes"], rt["mth_5"])
            ):
                errors.append("wire rfc9162_checkpoints_tree mismatch")
            checked += 5
            sm = alp["smt256_fixed_depth"]
            if (
                sl.SMT_DEFAULTS[0].hex() != sm["D0"]
                or sl.SMT_DEFAULTS[1].hex() != sm["D1"]
                or sl.SMT_EMPTY_ROOT != sm["D256_empty_root"]
                or sl.smt_root(sm["kv"]) != sm["root"]
                or not sl.smt_verify_proof(sm["inclusion_proof"])
                or sm["inclusion_proof"]["root"] != sm["root"]
                or not sl.smt_verify_proof(sm["absence_proof"])
                or sm["absence_proof"]["root"] != sm["root"]
            ):
                errors.append("wire smt256_fixed_depth mismatch")
            checked += 4
            if "smt256_multi_leaf" in alp:
                sm2 = alp["smt256_multi_leaf"]
                if sl.smt_root(sm2["kv"]) != sm2["root"]:
                    errors.append("wire smt256_multi_leaf root mismatch")
                for pf_m in sm2["proofs"]:
                    if not sl.smt_verify_proof(pf_m) or pf_m["root"] != sm2["root"]:
                        errors.append(f"wire smt256_multi_leaf proof failed for key {pf_m.get('key')}")
                    checked += 1
                checked += 1
            if "auxpow_expected_index_goldens" in alp:
                for aeg in alp["auxpow_expected_index_goldens"]:
                    got_idx = sl.auxpow_expected_index(int(aeg["nonce"]), int(aeg["chain_id"]), int(aeg["merkle_size"]))
                    if got_idx != int(aeg["expected_index"]):
                        errors.append(f"wire auxpow_expected_index_goldens '{aeg['id']}': expected {aeg['expected_index']}, got {got_idx}")
                    checked += 1
            if "pii_disclosure_golden" in alp:
                pdg = alp["pii_disclosure_golden"]
                got_pd = sl.pii_disclosure_digest(
                    pdg["holder"],
                    pdg["recipient"],
                    pdg["vault"],
                    pdg["fields"],
                )
                if got_pd != pdg["expected_fields_sha256"]:
                    errors.append(f"wire pii_disclosure_golden mismatch: {got_pd} != {pdg['expected_fields_sha256']}")
                checked += 1

    if fail_fast and errors:
        return checked, 0, 0, 0

    # 2. ledger-scripts-and-opreturn.json
    if "ledger-scripts-and-opreturn.json" in vectors:
        v = vectors["ledger-scripts-and-opreturn.json"]
        for item in v["script_policies"]:
            spk, ws = sl.compile_script_policy(item["policy"])
            if spk.hex() != item["script_pubkey_hex"] or (ws.hex() if ws else "") != item["witness_script_hex"]:
                errors.append(f"ledger script_policy '{item['id']}' mismatch")
            checked += 1
        for item in v.get("script_policies_negative", []):
            try:
                sl.compile_script_policy(item["policy"])
                errors.append(f"ledger script_policy negative '{item['id']}' unexpectedly compiled")
            except ValueError as exc:
                if str(exc) != item["expected_refusal"]:
                    errors.append(f"ledger script_policy negative '{item['id']}' wrong refusal: {exc}")
            checked += 1
        for item in v.get("bip68_csv_golden", []):
            got_enc = sl.encode_script_int(int(item["delay_blocks"])).hex()
            spk_c, ws_c = sl.compile_script_policy(item["policy"])
            if got_enc != item["script_int_hex"] or spk_c.hex() != item["script_pubkey_hex"] or (ws_c.hex() if ws_c else "") != item["witness_script_hex"]:
                errors.append(f"ledger bip68_csv_golden '{item['id']}' mismatch")
            checked += 1
        for item in v["namecoin_prefix_scripts"]["positive"]:
            parsed = sl.parse_name_output(bytes.fromhex(item["script_hex"]))
            if parsed != item["parsed"]:
                errors.append(f"ledger namecoin positive '{item['id']}' parse mismatch")
            checked += 1
        for item in v["namecoin_prefix_scripts"]["negative"]:
            try:
                sl.parse_name_output(bytes.fromhex(item["script_hex"]))
                errors.append(f"ledger namecoin negative '{item['id']}' unexpectedly parsed")
            except ValueError as exc:
                if str(exc) != item["expected_refusal"]:
                    errors.append(f"ledger namecoin negative '{item['id']}' wrong refusal: {exc}")
            checked += 1
        for item in v["opreturn_frames"]:
            dec = sl.decode_opreturn(bytes.fromhex(item["script_hex"]))
            if dec != item["decoded"]:
                errors.append(f"ledger opreturn '{item['id']}' decode mismatch")
            checked += 1
        for item in v["opreturn_negative"]:
            try:
                sl.decode_opreturn(bytes.fromhex(item["script_hex"]))
                errors.append(f"ledger opreturn negative '{item['id']}' unexpectedly decoded")
            except ValueError as exc:
                if str(exc) != item["expected_refusal"]:
                    errors.append(f"ledger opreturn negative '{item['id']}' wrong refusal: {exc}")
            checked += 1
        for item in v.get("opreturn_criticality", []):
            dec_c = sl.decode_opreturn_with_criticality(bytes.fromhex(item["script_hex"]))
            if dec_c != item["decoded"]:
                errors.append(f"ledger opreturn_criticality '{item['id']}' mismatch")
            checked += 1
        for item in v.get("opreturn_ignored", []):
            if sl.is_slnk_opreturn(bytes.fromhex(item["script_hex"])):
                errors.append(f"ledger opreturn_ignored '{item['id']}' unexpectedly matched SLNK")
            checked += 1
        for item in v.get("namecoin_consensus_retargets", {}).get("mainnet_archival", []):
            h_rt = int(item["height"])
            if sl.namecoin_retarget_ancestor_height(h_rt, network="main") != int(item["ancestor_height"]):
                errors.append(f"ledger retarget {h_rt} ancestor height mismatch")
            got_nb = sl.compute_namecoin_next_bits(int(item["prev_bits_hex"], 16), int(item["epoch_start_time"]), int(item["prev_block_time"]), network="main")
            if f"{got_nb:08x}" != item["expected_next_bits_hex"]:
                errors.append(f"ledger retarget {h_rt} next bits mismatch: {got_nb:08x} != {item['expected_next_bits_hex']}")
            checked += 2
        for item in v.get("mainnet_auxpow_archival", []):
            ok_ap = sl.verify_namecoin_auxpow(
                item["header_hex"],
                item["auxpow_hex"],
                network=item.get("network", "main"),
                height=int(item["height"]),
            )
            if ok_ap is not bool(item["expected_valid"]):
                errors.append(f"ledger mainnet_auxpow_archival '{item['id']}' expected {item['expected_valid']}, got {ok_ap}")
            checked += 1
        mb = v["merkle_batch_0x02"]
        root, _ = sl.build_merkle_tree(mb["unsorted_input_digests"])
        if root != mb["merkle_root"]:
            errors.append("ledger merkle_batch_0x02 root mismatch")
        for pf in mb["proofs"]:
            if not sl.verify_merkle_proof(pf):
                errors.append("ledger merkle_batch_0x02 valid proof failed verification")
            checked += 1
        if sl.verify_merkle_proof(mb["negative_tampered_proof"]):
            errors.append("ledger merkle_batch_0x02 tampered proof unexpectedly verified")
        checked += 1

    if fail_fast and errors:
        return checked, 0, 0, 0

    # 3. constraints-and-schemas.json (including LIVE semantic & SL-ORIG-016 checks!)
    if "constraints-and-schemas.json" in vectors:
        v = vectors["constraints-and-schemas.json"]
        for c in v["predicate_matches"]:
            if sl.match_predicate(c["pred"], c["arg"]) is not c["expected"]:
                errors.append(f"constraint match '{c['id']}' failed")
            checked += 1
        for c in v["predicate_narrowing"]:
            if sl.narrows_predicate(c["child"], c["parent"]) is not c["expected"]:
                errors.append(f"constraint narrowing '{c['id']}' failed")
            checked += 1
        t1v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
        for neg in v.get("negative_semantic_fixtures", []):
            ok_w, code_w = t1v.verify_wire_bytes(sl.jcs_encode(neg["object"]))
            if neg["expected_refusal"] == "GRANT_TEXT_FORBIDDEN":
                # Wire-valid; text ban enforced at Step 11c by mechanical effect executors
                if not ok_w or "terms_text" not in neg["object"]["payload"]:
                    errors.append(f"semantic fixture '{neg['id']}' unexpected wire failure {code_w}")
            else:
                if ok_w or code_w != neg["expected_refusal"]:
                    errors.append(f"semantic fixture '{neg['id']}' expected {neg['expected_refusal']}, got {(ok_w, code_w)}")
            checked += 1
        for gc in v.get("negative_guardian_consistency_fixtures", []):
            ok_gc, code_gc = sl.check_guardian_policy_consistency(gc["guardian_policy"], prev_roster=gc.get("prev_roster"))
            if ok_gc or code_gc != gc["expected_refusal"]:
                errors.append(f"guardian consistency fixture '{gc['id']}' expected {gc['expected_refusal']}, got {(ok_gc, code_gc)}")
            checked += 1

    if fail_fast and errors:
        return checked, 0, 0, 0

    # 4. Walk all trace files: verify every signed/unsigned record, journal chain, disclosures, and R8.5/R8.6
    def walk_records(node: Any, prefix: str) -> None:
        nonlocal checked
        if isinstance(node, dict):
            if "canonical_jcs" in node and "object" in node:
                if "signing_digest" in node:
                    verify_envelope_record(node, prefix, errors)
                else:
                    verify_unsigned_record(node, prefix, errors)
                checked += 1
            if "c_before" in node and "c_after" in node and "entry" in node:
                got_after = sl.journal_commit_step(node["c_before"], node["entry"]["object"])
                if got_after != node["c_after"]:
                    errors.append(f"Journal hash chain mismatch at {prefix}: {got_after} != {node['c_after']}")
                checked += 1
            if "salt_hex" in node and "commitment_hex" in node:
                target_obj = node.get("name_pin") or node.get("clause") or node.get("majority_obj")
                if target_obj is not None:
                    got_c = sl.clause_commit(node["salt_hex"], target_obj)
                    if got_c != node["commitment_hex"]:
                        errors.append(f"Salted disclosure mismatch at {prefix}")
                    checked += 1
            for k, val in node.items():
                walk_records(val, f"{prefix}.{k}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                walk_records(item, f"{prefix}[{idx}]")

    for tname in (
        "trace-01-mail-offline-revoke.json",
        "trace-02-guardian-succession-assent.json",
        "trace-03-delegation-pool-single-use.json",
        "trace-04-agent-guardian-intake.json",
    ):
        if tname in vectors:
            walk_records(vectors[tname], tname)

    if "trace-03-delegation-pool-single-use.json" in vectors:
        t3 = vectors["trace-03-delegation-pool-single-use.json"]
        p_payload = t3["parent_grant"]["object"]["payload"]
        if not sl.check_whole_parent_budget_r85(p_payload["delegate"])[0]:
            errors.append("trace-03 positive R8.5 failed")
        if not sl.check_disjoint_ranges_r86(p_payload):
            errors.append("trace-03 positive R8.6 failed")
        if sl.check_whole_parent_budget_r85(t3["r85_negative_parent"]["object"]["payload"]["delegate"])[0]:
            errors.append("trace-03 negative R8.5 unexpectedly passed")
        if sl.check_disjoint_ranges_r86(t3["r86_negative_parent"]["object"]["payload"]):
            errors.append("trace-03 negative R8.6 unexpectedly passed")
        checked += 4

    if fail_fast and errors:
        return checked, 0, 0, 0

    # 5. Live executable Reference Verifier Core replay + security conformance + verifier mutations!
    exec_checks, covered_cnt, mutations_killed = execute_traces_and_matrix(
        vectors, registered_codes, require_jsonschema, errors, fail_fast=fail_fast
    )
    return checked, exec_checks, covered_cnt, mutations_killed


def _collect_typed_objects(node: Any, reg_types: dict[str, dict[str, Any]], out: list[tuple[str, dict[str, Any], str]], path: str) -> None:
    """Recursively collect every recognizable SealLink typed object inside semantic matrix/security inputs."""
    if isinstance(node, dict):
        obj_type = node["payload"].get("type") if isinstance(node.get("payload"), dict) else node.get("type")
        if isinstance(obj_type, str) and obj_type in reg_types:
            out.append((reg_types[obj_type]["schema"], node, f"{path}({obj_type})"))
            # Also validate invocation profile arguments!
            if obj_type == "seallink-invocation/1":
                act = node["payload"].get("action")
                aprof = sv.ACTION_PROFILES.get(act)
                if aprof and "args_schema" in aprof:
                    out.append((aprof["args_schema"], node["payload"]["arguments"], f"{path}.arguments({act})"))
            return  # Don't recurse inside a validated object's payload
        for k, v in node.items():
            _collect_typed_objects(v, reg_types, out, f"{path}.{k}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _collect_typed_objects(item, reg_types, out, f"{path}[{idx}]")


def verify_jsonschema(
    schemas: dict[str, dict[str, Any]],
    vectors: dict[str, dict[str, Any]],
    require: bool,
    errors: list[str],
    warnings: list[str],
) -> tuple[bool, int]:
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012
    except ImportError:
        msg = "Python package 'jsonschema' not installed; Draft 2020-12 metaschema/instance checks skipped."
        if require:
            errors.append(msg)
        else:
            warnings.append(msg)
        return False, 0

    resources = []
    id_by_name: dict[str, str] = {}
    all_schemas = dict(schemas)
    cv_path = ROOT / "conformance" / "schemas" / "chainview.schema.json"
    if cv_path.exists():
        cv_doc = load_json(cv_path, errors)
        if cv_doc is not None:
            all_schemas["chainview.schema.json"] = cv_doc
    for sname, sdoc in all_schemas.items():
        try:
            Draft202012Validator.check_schema(sdoc)
        except Exception as exc:
            errors.append(f"Metaschema failure in {sname}: {exc}")
        uri = sdoc.get("$id", f"https://seallink.org/schemas/{sname}")
        id_by_name[sname] = uri
        resources.append((uri, Resource.from_contents(sdoc, default_specification=DRAFT202012)))
    registry = Registry().with_resources(resources)

    def get_validator(schema_ref: str) -> Draft202012Validator:
        if "#" in schema_ref:
            spath, ptr = schema_ref.split("#", 1)
            base_uri = id_by_name[Path(spath).name]
            sub = {"$ref": f"{base_uri}#{ptr}"}
        else:
            base_uri = id_by_name[Path(schema_ref).name]
            sub = {"$ref": base_uri}
        return Draft202012Validator(sub, registry=registry)

    validated = 0
    reg_types = sv.registered_types()
    covered_types: set[str] = set()
    t1v_neg = sv.Tier1Verifier(require_jsonschema=require, enabled_modules=sv.ALL_OPTIONAL_MODULES)

    def _record_type(inst: Any) -> None:
        if isinstance(inst, dict):
            ot = inst["payload"].get("type") if isinstance(inst.get("payload"), dict) else inst.get("type")
            if isinstance(ot, str) and ot in reg_types:
                covered_types.add(ot)

    for vname, vdoc in vectors.items():
        pos_instances: list[tuple[str, dict[str, Any], str]] = []
        collect_schema_instances(vdoc, pos_instances)
        for sref, inst, hint in pos_instances:
            val = get_validator(sref)
            errs = list(val.iter_errors(inst))
            if errs:
                errors.append(f"Schema validation failed for {vname} ({hint} against {sref}): {errs[0].message}")
            else:
                _record_type(inst)
            validated += 1
        for neg in vdoc.get("negative_schema_fixtures", []):
            val = get_validator(neg["schema"])
            errs = list(val.iter_errors(neg["object"]))
            if not errs:
                errors.append(f"Negative schema fixture '{neg['id']}' in {vname} unexpectedly PASSED {neg['schema']}")
            if "expected_refusal" in neg:
                ok_nw, code_nw = t1v_neg.verify_wire_bytes(sl.jcs_encode(neg["object"]))
                if ok_nw or code_nw != neg["expected_refusal"]:
                    errors.append(f"Negative schema fixture '{neg['id']}' in {vname}: expected refusal {neg['expected_refusal']}, verifier computed {(ok_nw, code_nw)}")
            validated += 1
        # Validate EVERY recognizable typed object inside non-WIRE_* refusal-coverage-matrix cases,
        # AND validate the entire suite document against closed schemas/runner-contract.schema.json!
        if vname == "refusal-coverage-matrix.json":
            if "runner-contract.schema.json" in id_by_name:
                val_rc_m = get_validator("schemas/runner-contract.schema.json#/$defs/RefusalMatrixDocument")
                errs_rc_m = list(val_rc_m.iter_errors(vdoc))
                if errs_rc_m:
                    errors.append(f"refusal-coverage-matrix.json FAILED runner-contract.schema.json: {errs_rc_m[0].message} at {list(errs_rc_m[0].path)}")
                validated += 1
            for case in vdoc.get("cases", []):
                if case["code"].startswith("WIRE_"):
                    continue
                typed_objs: list[tuple[str, dict[str, Any], str]] = []
                _collect_typed_objects(case["inputs"], reg_types, typed_objs, f"matrix[{case['code']}]")
                for sref, inst, hint in typed_objs:
                    val = get_validator(sref)
                    errs = list(val.iter_errors(inst))
                    if errs:
                        errors.append(f"Semantic refusal case {hint} FAILED Draft 2020-12 schema {sref}: {errs[0].message}")
                    else:
                        _record_type(inst)
                    validated += 1
        # Validate trace-01..04 initial chain snapshots against closed ChainViewSnapshot schema (SL-LDGR-015)!
        val_cvs = get_validator("conformance/schemas/chainview.schema.json#/$defs/ChainViewSnapshot")
        val_bhp = get_validator("schemas/profile-artifact.schema.json#/$defs/BlockHeaderProof")
        if vname.startswith("trace-0"):
            for ck in ("initial_chain_state", "chain_state"):
                if ck in vdoc and isinstance(vdoc[ck], dict):
                    errs_cv = list(val_cvs.iter_errors(vdoc[ck]))
                    if errs_cv:
                        errors.append(f"{vname} {ck} FAILED ChainViewSnapshot schema: {errs_cv[0].message}")
                    validated += 1
        # Validate trace-02 disclosed machine clause against canonical ClauseObject schema (R2-01)!
        if vname == "trace-02-guardian-succession-assent.json" and "machine_clause_0_disclosure" in vdoc:
            mc_obj = vdoc["machine_clause_0_disclosure"].get("clause")
            val_mc = get_validator("schemas/contract.schema.json#/$defs/ClauseObject")
            errs_mc = list(val_mc.iter_errors(mc_obj))
            if errs_mc:
                errors.append(f"trace-02 machine_clause_0_disclosure FAILED ClauseObject schema: {errs_mc[0].message}")
            validated += 1
        # Validate EVERY recognizable typed object inside non-wire-syntax security-conformance cases,
        # module tags, AND closed ChainViewSnapshot on all positive (ADMIT*) cases & positive sub-steps!
        if vname == "security-conformance.json":
            if "runner-contract.schema.json" in id_by_name:
                val_rc_s = get_validator("schemas/runner-contract.schema.json#/$defs/SecurityConformanceDocument")
                errs_rc_s = list(val_rc_s.iter_errors(vdoc))
                if errs_rc_s:
                    errors.append(f"security-conformance.json FAILED runner-contract.schema.json: {errs_rc_s[0].message} at {list(errs_rc_s[0].path)}")
                validated += 1
            valid_modules = {"core", "bearer-sessions", "service-migration", "federated-screening", "artifact-notarization", "webauthn-fido2"}
            for case in vdoc.get("cases", []):
                if case.get("module") not in valid_modules:
                    errors.append(f"Security conformance case '{case.get('id')}' has missing/invalid module tag: {case.get('module')!r}")
                exp_v = str(case.get("expected_verdict") or "")
                exp_r = case.get("expected_refusal") or ""
                if exp_v.startswith("ADMIT"):
                    inp_c = case.get("inputs", {})
                    if isinstance(inp_c.get("chain"), dict):
                        errs_cv = list(val_cvs.iter_errors(inp_c["chain"]))
                        if errs_cv:
                            errors.append(f"Security conformance positive case '{case['id']}' chain FAILED ChainViewSnapshot schema: {errs_cv[0].message}")
                        validated += 1
                    for st_i, st in enumerate(inp_c.get("steps", [])):
                        if isinstance(st, dict) and isinstance(st.get("chain"), dict) and str(st.get("want_verdict") or "").startswith("ADMIT"):
                            errs_cv = list(val_cvs.iter_errors(st["chain"]))
                            if errs_cv:
                                errors.append(f"Security conformance positive step '{case['id']}[{st.get('label', st_i)}]' chain FAILED ChainViewSnapshot schema: {errs_cv[0].message}")
                            validated += 1
                    if case.get("runner") == "tier2_name_history" and isinstance(inp_c.get("page"), dict):
                        val_t2p = get_validator("schemas/profile-artifact.schema.json#/$defs/Tier2NameHistoryPage")
                        errs_t2p = list(val_t2p.iter_errors(inp_c["page"]))
                        if errs_t2p:
                            errors.append(f"Security conformance positive case '{case['id']}' page FAILED Tier2NameHistoryPage schema: {errs_t2p[0].message}")
                        validated += 1
                        if isinstance(inp_c.get("trusted_checkpoint"), dict):
                            val_tc = get_validator("schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint")
                            errs_tc = list(val_tc.iter_errors(inp_c["trusted_checkpoint"]))
                            if errs_tc:
                                errors.append(f"Security conformance positive case '{case['id']}' trusted_checkpoint FAILED TrustedHeaderCheckpoint schema: {errs_tc[0].message}")
                            validated += 1
                if exp_r.startswith("WIRE_") and exp_r not in ("WIRE_SIGNATURE", "WIRE_KEY"):
                    continue
                typed_objs = []
                _collect_typed_objects(case["inputs"], reg_types, typed_objs, f"security[{case['id']}]")
                for sref, inst, hint in typed_objs:
                    val = get_validator(sref)
                    errs = list(val.iter_errors(inst))
                    if errs:
                        errors.append(f"Security conformance case {hint} FAILED Draft 2020-12 schema {sref}: {errs[0].message}")
                    else:
                        _record_type(inst)
                    validated += 1
    missing_types = sorted(set(reg_types.keys()) - covered_types)
    if missing_types:
        errors.append(f"Incomplete object-type conformance coverage ({len(covered_types)}/{len(reg_types)}): missing {', '.join(missing_types)}")
    return True, validated


def main() -> int:
    parser = argparse.ArgumentParser(description="SealLink specification consistency, schema, and executable verifier linter.")
    parser.add_argument("--require-jsonschema", action="store_true", help="Fail if 'jsonschema' package is unavailable.")
    parser.add_argument("--fail-fast", action="store_true", help="Stop immediately on first error (used by mutation_audit.py; surviving mutants still run all checks).")
    parser.add_argument("--vectors-only", action="store_true", help="Skip Python self_test() suites and validate strictly against published vectors/*.json + schemas/ (D19-DEC-10B).")
    args = parser.parse_args()

    errors: list[str] = []
    warnings: list[str] = []

    # 0. Reference crypto, verifier, & cold RPC adapter self-tests (skipped under --vectors-only)
    if not args.vectors_only:
        import traceback as _tb_mod
        for _st_label, _st_fn in (
            ("seallink_ref.self_test", sl.self_test),
            ("seallink_verifier.self_test", sv.self_test),
        ):
            try:
                _st_fn()
            except AssertionError as exc:
                _frames = _tb_mod.extract_tb(exc.__traceback__)
                if not _frames or _frames[-1].name not in ("self_test", "_self_test_impl", "run_verifier_mutation_tests"):
                    raise
                errors.append(f"{_st_label} failed: {exc}")
            if args.fail_fast and errors:
                print(f"ERROR: {errors[0]}")
                return 1
        import nc_rpc_adapter as nca
        try:
            nca.self_test()
        except AssertionError as exc:
            _frames = _tb_mod.extract_tb(exc.__traceback__)
            if not _frames or _frames[-1].name not in ("self_test", "_self_test_impl"):
                raise
            errors.append(f"nc_rpc_adapter.self_test failed: {exc}")
        if args.fail_fast and errors:
            print(f"ERROR: {errors[0]}")
            return 1

    # 1. Load registries & enforce exact 10-registry normative allowlist (Q7d: zero exploratory-draft leakage!)
    registries: dict[str, Any] = {}
    actual_reg_files = sorted((ROOT / "registry").glob("*.json"))
    actual_reg_names = [p.name for p in actual_reg_files]
    if actual_reg_names != sorted(NORMATIVE_REGISTRIES):
        errors.append(
            f"registry/ allowlist violation: found {actual_reg_names}, expected exact 10 normative registries {sorted(NORMATIVE_REGISTRIES)}"
        )
    for p in actual_reg_files:
        data = load_json(p, errors)
        if data is not None:
            if isinstance(data, dict) and data.get("status") == "exploratory-draft":
                errors.append(f"Exploratory draft registry forbidden inside normative registry/: {p.name}")
            registries[p.name] = data

    # Build NON_REFUSAL_IDENTIFIERS dynamically from opreturn-actions.json
    non_refusal_ids = set(BASE_NON_REFUSAL_IDENTIFIERS)
    if "opreturn-actions.json" in registries:
        for act in registries["opreturn-actions.json"].get("actions", []):
            non_refusal_ids.add(act["name"])

    # 2. Load schemas & validate all $refs
    schemas: dict[str, dict[str, Any]] = {}
    for p in sorted((ROOT / "schemas").glob("*.schema.json")):
        data = load_json(p, errors)
        if data is not None:
            schemas[p.name] = data

    # 2b. Portable regex audit across all schemas (B5: forbid {m,n}/{n} quantifiers > 1000 incompatible with Go RE2 / Rust regex)
    def _audit_portable_regex(node: Any, sname: str, path: str = "#") -> None:
        if isinstance(node, dict):
            pat = node.get("pattern")
            if isinstance(pat, str):
                for m_q in re.finditer(r"\{(\d+)(?:,(\d*))?\}", pat):
                    hi_s = m_q.group(2) if m_q.group(2) is not None else m_q.group(1)
                    if hi_s and int(hi_s) > 1000:
                        errors.append(f"Non-portable regex quantifier '{m_q.group(0)}' (> 1000, breaks Go RE2) in schemas/{sname}{path}: {pat!r}")
            for k_s, v_s in node.items():
                if k_s == "patternProperties" and isinstance(v_s, dict):
                    for pk_s, pv_s in v_s.items():
                        for m_q in re.finditer(r"\{(\d+)(?:,(\d*))?\}", pk_s):
                            hi_s = m_q.group(2) if m_q.group(2) is not None else m_q.group(1)
                            if hi_s and int(hi_s) > 1000:
                                errors.append(f"Non-portable patternProperties regex quantifier in schemas/{sname}{path}: {pk_s!r}")
                        _audit_portable_regex(pv_s, sname, f"{path}/patternProperties/{pk_s}")
                else:
                    _audit_portable_regex(v_s, sname, f"{path}/{k_s}")
        elif isinstance(node, list):
            for idx_s, it_s in enumerate(node):
                _audit_portable_regex(it_s, sname, f"{path}/{idx_s}")

    for name, schema in schemas.items():
        _audit_portable_regex(schema, name)
        refs: list[str] = []
        walk_refs(schema, refs)
        for ref in refs:
            if "#" in ref:
                file_part, ptr = ref.split("#", 1)
                ptr = "#" + ptr
            else:
                file_part, ptr = ref, "#"
            target_name = file_part if file_part else name
            if target_name not in schemas:
                errors.append(f"Unresolved schema $ref '{ref}' in schemas/{name}")
                continue
            if not resolve_pointer(schemas[target_name], ptr):
                errors.append(f"Unresolved JSON pointer '{ref}' in schemas/{name}")

    # 3. Validate object-types.json schema links & cross-registry coherence
    registered_types: set[str] = set()
    if "object-types.json" in registries:
        for entry in registries["object-types.json"].get("types", []):
            t = entry["type"]
            if t in registered_types:
                errors.append(f"Duplicate object type in registry/object-types.json: {t}")
            registered_types.add(t)
            sref = entry.get("schema", "")
            if "#" in sref:
                spath, ptr = sref.split("#", 1)
                ptr = "#" + ptr
            else:
                spath, ptr = sref, "#"
            sname = Path(spath).name
            if sname not in schemas or not resolve_pointer(schemas[sname], ptr):
                errors.append(f"object-types.json type '{t}' points to missing schema '{sref}'")
            else:
                target_node = resolve_node(schemas[sname], ptr)
                consts = find_type_consts(target_node, schemas[sname])
                if consts != {t}:
                    errors.append(f"object-types.json type '{t}' schema '{sref}' has mismatched type consts: {sorted(consts)}")

    check_cross_registry_coherence(registries, errors)

    # 3b. Validate locator-schemes.json and crypto-algorithms.json structure
    if "locator-schemes.json" not in registries:
        errors.append("Missing registry/locator-schemes.json")
    else:
        ls_reg = registries["locator-schemes.json"]
        if not ls_reg.get("allowed_schemes") or not ls_reg.get("forbidden_schemes") or not ls_reg.get("ssrf_protection_rules"):
            errors.append("registry/locator-schemes.json missing required allowed_schemes/forbidden_schemes/ssrf_protection_rules")
    if "crypto-algorithms.json" not in registries:
        errors.append("Missing registry/crypto-algorithms.json")
    else:
        ca_algs = registries["crypto-algorithms.json"].get("algorithms", [])
        statuses = {a.get("status") for a in ca_algs if isinstance(a, dict)}
        if "mti_v1" not in statuses or "reserved_optional_module" not in statuses:
            errors.append("registry/crypto-algorithms.json missing required mti_v1 and reserved_optional_module algorithm entries")

    # 4. Load registered refusal codes
    registered_codes: set[str] = set()
    if "refusal-codes.json" in registries:
        for entry in registries["refusal-codes.json"].get("codes", []):
            c = entry["code"]
            if c in registered_codes:
                errors.append(f"Duplicate refusal code in registry/refusal-codes.json: {c}")
            registered_codes.add(c)

    # 5. Scan normative spec/ and profiles/ markdown files
    rule_locations: dict[str, str] = {}
    referenced_rules: list[tuple[str, str]] = []
    used_codes: set[str] = set()
    used_types: set[str] = set()

    normative_files = sorted((ROOT / "spec").glob("SPEC-*.md")) + sorted(
        (ROOT / "profiles").glob("PROFILE-*.md")
    )

    for path in normative_files:
        rel = str(path.relative_to(ROOT))
        text = path.read_text(encoding="utf-8")

        if path.name.startswith("SPEC-"):
            for req in ("**Status:**", "**Evidence / Maturity:**", "## "):
                if req not in text:
                    errors.append(f"{rel}: missing required section/header '{req}'")
            if "Security Considerations" not in text and "Threat Model" not in text:
                errors.append(f"{rel}: missing Security Considerations / Threat Model section")
            if "References" not in text:
                errors.append(f"{rel}: missing References section")

        for line_no, line in enumerate(text.splitlines(), 1):
            table_match = re.match(r"^\|\s*`(SL-[A-Z]+-\d{3})`\s*\|", line)
            declared: list[str] = [table_match.group(1)] if table_match else []
            for paren_group in re.findall(r"\(([^()\n]+?)\)", line):
                if re.search(r",\s*`(?:decided|open)`", paren_group):
                    for rid in RULE_ID_RE.findall(paren_group):
                        if rid not in declared:
                            declared.append(rid)

            for rid in declared:
                if rid in rule_locations:
                    errors.append(f"Duplicate Rule ID declaration {rid}: {rule_locations[rid]} and {rel}:{line_no}")
                else:
                    rule_locations[rid] = f"{rel}:{line_no}"

            for rid in RULE_ID_RE.findall(line):
                referenced_rules.append((rid, f"{rel}:{line_no}"))

        for t in TYPE_RE.findall(text):
            if t in DOMAIN_ONLY_TAGS:
                continue
            used_types.add(t)
            if t not in registered_types:
                errors.append(f"{rel}: unregistered object type '{t}'")

        for c in CODE_RE.findall(text):
            if c.endswith("_") or c in non_refusal_ids:
                continue
            used_codes.add(c)
            if c not in registered_codes:
                errors.append(f"{rel}: unregistered refusal code '{c}'")

    for rid, loc in referenced_rules:
        if rid not in rule_locations:
            errors.append(f"Undeclared Rule ID referenced: {rid} at {loc}")

    # 5b. Check archive/rule-inventory.md Section 1 indexes 100% of declared SL-* rule IDs AND cites only registered refusal codes
    inv_path = ROOT / "archive" / "rule-inventory.md"
    if not inv_path.exists():
        errors.append("Missing required archive/rule-inventory.md")
    else:
        inv_text = inv_path.read_text(encoding="utf-8")
        inv_indexed: set[str] = set()
        for line in inv_text.splitlines():
            m = re.match(r"^\|\s*`(SL-[A-Z]+-\d{3})`\s*\|", line)
            if m:
                inv_indexed.add(m.group(1))
        missing_inv = sorted(set(rule_locations.keys()) - inv_indexed)
        extra_inv = sorted(inv_indexed - set(rule_locations.keys()))
        if missing_inv:
            errors.append(f"archive/rule-inventory.md missing per-rule rows for {len(missing_inv)} rule(s): {', '.join(missing_inv)}")
        if extra_inv:
            errors.append(f"archive/rule-inventory.md lists undeclared rule(s): {', '.join(extra_inv)}")
        for c in CODE_RE.findall(inv_text):
            if c.endswith("_") or c in non_refusal_ids:
                continue
            if c not in registered_codes:
                errors.append(f"archive/rule-inventory.md: unregistered refusal code '{c}'")

    # 5c. M-7 / F-12a: Scan Python verifier/reference refusal literals AND all vectors/*.json refusal codes against registry/refusal-codes.json!
    py_non_refusal = set(non_refusal_ids) | {
        "OK", "ADMIT", "REFUSE", "UNCERTAIN", "ADMIT_WARD", "ADMIT_AUTONOMOUS",
        "NAME_NEW", "NAME_FIRSTUPDATE", "NAME_UPDATE", "SINGLE_USE_CONSUMED",
        "ALL_OPTIONAL_MODULES", "ACTION_PROFILES", "EMPTY_BATCH_ROOT", "EMPTY_CHECKPOINTS_ROOT",
        "SMT_EMPTY_ROOT", "P2A_SCRIPTPUBKEY", "CLAUSE_LF_PATHS", "ALLOW_LF_BY_TYPE",
    }
    py_ref_re = re.compile(
        r'(?:VerifierResult\(\s*"REFUSE"\s*,\s*|return\s+(?:False|None|\"revoked\"|\"spent\"|\"burned\"|\"unconfirmed\")\s*,\s*|raise\s+ValueError\(\s*)"([A-Z][A-Z0-9_]{3,})"'
    )
    for py_path in (ROOT / "tools" / "seallink_verifier.py", ROOT / "tools" / "seallink_ref.py"):
        if py_path.exists():
            py_txt = py_path.read_text(encoding="utf-8")
            for ln_no, line in enumerate(py_txt.splitlines(), 1):
                for m_pr in py_ref_re.finditer(line):
                    cand_c = m_pr.group(1)
                    if cand_c in py_non_refusal or cand_c.endswith("_"):
                        continue
                    if cand_c not in registered_codes:
                        errors.append(f"{py_path.relative_to(ROOT)}:{ln_no}: unregistered refusal code '{cand_c}'")

    # 5d. D14-B01: Automated parity check — SPEC-02 §5.2 loc_type table vs registry/opreturn-actions.json
    spec02_path = ROOT / "spec" / "SPEC-02-ledger-and-names.md"
    opret_reg = registries.get("opreturn-actions.json", {})
    if spec02_path.exists() and isinstance(opret_reg.get("locator_types"), list):
        spec02_txt = spec02_path.read_text(encoding="utf-8")
        reg_loc_map = {str(lt["code"]).lower(): str(lt["name"]) for lt in opret_reg["locator_types"]}
        found_loc_rows: dict[str, str] = {}
        for m_lt in re.finditer(r"^\|\s*`(0x0[0-9a-f])`\s*\|\s*`([^`]+)`\s*\|", spec02_txt, re.M):
            found_loc_rows[m_lt.group(1).lower()] = m_lt.group(2)
        for b_hex, l_name in sorted(reg_loc_map.items()):
            if found_loc_rows.get(b_hex) != l_name:
                errors.append(
                    f"SPEC-02 §5.2 loc_type parity mismatch for {b_hex}: prose has '{found_loc_rows.get(b_hex)}', "
                    f"registry/opreturn-actions.json has '{l_name}'"
                )

    # 5e. Q3 Automated parity check — SPEC-01 §7 Step 9b deterministic semantic pass order vs common.schema.json
    spec01_path = ROOT / "spec" / "SPEC-01-wire-and-crypto.md"
    common_sch = schemas.get("common.schema.json", {})
    exp_step9b = ["WIRE_INTEGER", "WIRE_STRING", "WIRE_KEY", "WIRE_SIGNATURE", "WIRE_CONSTRAINT", "CHAIN_SCRIPT_UNSUPPORTED"]
    if spec01_path.exists():
        spec01_txt = spec01_path.read_text(encoding="utf-8")
        if "WIRE_MEMBER" not in spec01_txt or "Step 9a" not in spec01_txt or "Step 9b" not in spec01_txt:
            errors.append("SPEC-01 §7 missing Q3 Step 8 (WIRE_MEMBER) / Step 9a / Step 9b specification")
        pos_prev = -1
        for idx_s, tok in enumerate(exp_step9b, start=1):
            pos_cur = spec01_txt.find(f"{idx_s}. **`{tok}` pass")
            if pos_cur < 0 or pos_cur <= pos_prev:
                errors.append(f"SPEC-01 §7 Step 9b order mismatch at '{tok}' (expected {exp_step9b})")
                break
            pos_prev = pos_cur
    if "WIRE_MEMBER" not in str(common_sch.get("description", "")):
        errors.append("schemas/common.schema.json description missing Q3 Step 8 WIRE_MEMBER note")

    # 5f. SL-ARCH-010 automated parity checks:
    # (a) ssh-ed25519 103B SSHSIG formula parity across registry/crypto-algorithms.json, SPEC-01, and GUIDE-01
    if "crypto-algorithms.json" in registries:
        ca_by_id = {a.get("id"): a for a in registries["crypto-algorithms.json"].get("algorithms", []) if isinstance(a, dict)}
        ssh_entry = ca_by_id.get("ssh-ed25519")
        if not isinstance(ssh_entry, dict) or "seallink-v1" not in json.dumps(ssh_entry) or "sha512" not in json.dumps(ssh_entry).lower():
            errors.append("SL-ARCH-010: registry/crypto-algorithms.json ssh-ed25519 entry missing canonical 'seallink-v1' / 'sha512' SSHSIG specification")
        for doc_rel in ("spec/SPEC-01-wire-and-crypto.md", "guides/GUIDE-01-custody-and-signers.md"):
            dp = ROOT / doc_rel
            if dp.exists():
                dtxt = dp.read_text(encoding="utf-8")
                if "seallink-v1" not in dtxt or "sha512" not in dtxt.lower():
                    errors.append(f"SL-ARCH-010: {doc_rel} missing canonical ssh-ed25519 'seallink-v1' / 'sha512' SSHSIG formula")
                if 'string("seallink")' in dtxt or 'string("sha256")' in dtxt:
                    errors.append(f"SL-ARCH-010: {doc_rel} contains stale non-OpenSSH SSHSIG formula ('seallink' / 'sha256')")

    # (b) locator-schemes.json exact forbidden_schemes & well_known_max_redirects == 0 parity across SPEC-01 and SPEC-03
    if "locator-schemes.json" in registries:
        ls_reg = registries["locator-schemes.json"]
        reg_forb = [str(x).lower() for x in ls_reg.get("forbidden_schemes", [])]
        wk_red = ls_reg.get("ssrf_protection_rules", {}).get("well_known_max_redirects")
        if wk_red != 0:
            errors.append(f"SL-ARCH-010: registry/locator-schemes.json well_known_max_redirects must be 0, got {wk_red!r}")
        for doc_rel in ("spec/SPEC-01-wire-and-crypto.md", "spec/SPEC-03-identity-and-custody.md"):
            dp = ROOT / doc_rel
            if dp.exists():
                dtxt = dp.read_text(encoding="utf-8")
                for sch_f in reg_forb:
                    if f"`{sch_f}`" not in dtxt:
                        errors.append(f"SL-ARCH-010: {doc_rel} missing forbidden locator scheme `{sch_f}` from registry/locator-schemes.json")
                if doc_rel.endswith("SPEC-03-identity-and-custody.md") and "well_known_max_redirects = 0" not in dtxt:
                    errors.append("SL-ARCH-010: SPEC-03 missing `well_known_max_redirects = 0` parity with registry/locator-schemes.json")

    # (c) Closed-schema (additionalProperties: false or unevaluatedProperties: false) parity across all schemas/*.schema.json
    def _audit_closed_objects(node: Any, sname: str, path: str = "#") -> None:
        if isinstance(node, dict):
            if (
                node.get("type") == "object"
                and "properties" in node
                and node.get("additionalProperties") is not False
                and node.get("unevaluatedProperties") is not False
            ):
                loc = f"{sname}{path}"
                if loc not in OPEN_SCHEMA_ALLOWLIST:
                    errors.append(f"SL-ARCH-010: schema object '{loc}' lacks closed additionalProperties/unevaluatedProperties: false")
            for k_c, v_c in node.items():
                if k_c not in ("if", "then", "else"):
                    _audit_closed_objects(v_c, sname, f"{path}/{k_c}")
        elif isinstance(node, list):
            for idx_c, it_c in enumerate(node):
                _audit_closed_objects(it_c, sname, f"{path}[{idx_c}]")

    for sname_c, sdoc_c in schemas.items():
        _audit_closed_objects(sdoc_c, sname_c)

    # (c2) D18-B12 / D19-DEC-10A: Inspect ALL 58 runner schemas in MatrixCase/SecurityCase allOf -> then.properties.inputs
    #      to verify ZERO empty {} or open runner input stubs exist, AND verify object-types.json parity!
    rc_sch = schemas.get("runner-contract.schema.json", {})
    if isinstance(rc_sch, dict):
        rc_defs = rc_sch.get("$defs", {})
        checked_runners = 0
        for case_def_k, expected_cnt in (("MatrixCase", 15), ("SecurityCase", 43)):
            case_def = rc_defs.get(case_def_k, {})
            branches = case_def.get("allOf", []) if isinstance(case_def, dict) else []
            if len(branches) != expected_cnt:
                errors.append(
                    f"D19-DEC-10A: schemas/runner-contract.schema.json#/$defs/{case_def_k}.allOf has {len(branches)} runners (expected {expected_cnt})"
                )
            for b_idx, br in enumerate(branches):
                if not isinstance(br, dict):
                    errors.append(f"D18-B12: {case_def_k}.allOf[{b_idx}] is not an object")
                    continue
                r_name = (
                    br.get("if", {}).get("properties", {}).get("runner", {}).get("const")
                    if isinstance(br.get("if"), dict)
                    else None
                )
                inp_sch = (
                    br.get("then", {}).get("properties", {}).get("inputs")
                    if isinstance(br.get("then"), dict)
                    else None
                )
                if not isinstance(r_name, str) or not isinstance(inp_sch, dict):
                    errors.append(f"D18-B12: {case_def_k}.allOf[{b_idx}] missing runner const or then.properties.inputs")
                    continue
                checked_runners += 1
                if (
                    inp_sch.get("type") != "object"
                    or inp_sch.get("additionalProperties") is not False
                    or not inp_sch.get("properties")
                ):
                    errors.append(
                        f"D18-B12: runner-contract.schema.json {case_def_k}[{r_name}].inputs MUST be a closed typed object with explicit properties"
                    )
        if checked_runners < 58:
            errors.append(f"D18-B12: checked only {checked_runners} runner input schemas in runner-contract.schema.json (expected >= 58)")
    if "object-types.json" in registries:
        reg_internal = set(registries["object-types.json"].get("reserved_internal_domains", []))
        if reg_internal != set(DOMAIN_ONLY_TAGS):
            errors.append(f"SL-ARCH-010: registry/object-types.json reserved_internal_domains mismatch with DOMAIN_ONLY_TAGS: diff={sorted(reg_internal ^ set(DOMAIN_ONLY_TAGS))}")
        ot_by_name: dict[str, dict[str, Any]] = {}
        for ot_e in registries["object-types.json"].get("types", []):
            ot_n = ot_e.get("type")
            if isinstance(ot_n, str):
                ot_by_name[ot_n] = ot_e
            mb = ot_e.get("max_bytes")
            if not isinstance(mb, int) or mb <= 0 or mb > 1048576:
                errors.append(f"R17-8 H-3: registry/object-types.json '{ot_n}' invalid max_bytes={mb!r}")
            if ot_n == "seallink-log-checkpoint/1" and "checkpoint_object_ids" in json.dumps(ot_e):
                errors.append("D18-B02: registry/object-types.json still references stale checkpoint_object_ids")
        if spec01_path.exists():
            spec01_mb_txt = spec01_path.read_text(encoding="utf-8")
            for mb_val_s, ot_ref_s in re.findall(r"`(\d+)`\s+for\s+`(seallink-[a-z0-9-]+/\d+)`", spec01_mb_txt):
                if ot_ref_s in ot_by_name and ot_by_name[ot_ref_s].get("max_bytes") != int(mb_val_s):
                    errors.append(
                        f"R17-8 H-3: SPEC-01 cites max_bytes={mb_val_s} for {ot_ref_s}, "
                        f"but registry/object-types.json has {ot_by_name[ot_ref_s].get('max_bytes')}"
                    )
    if "key-roles.json" in registries:
        kr_names = {r.get("role") for r in registries["key-roles.json"].get("roles", []) if isinstance(r, dict)}
        if "moderator" not in kr_names:
            errors.append("D18-M09: registry/key-roles.json missing 'moderator' role")

    # (d) L5-L13: Automated parity check — PROFILE-{mail,agent}-v1.md `Supported where Predicates` tables vs registry/actions.json
    if "actions.json" in registries:
        reg_actions_by_name = {
            a["action"]: a for a in registries["actions.json"].get("actions", []) if isinstance(a, dict) and "action" in a
        }
        prose_preds: dict[tuple[str, str], set[str]] = {}
        for prof_rel in ("profiles/PROFILE-mail-v1.md", "profiles/PROFILE-agent-v1.md"):
            pp = ROOT / prof_rel
            if not pp.exists():
                continue
            for line in pp.read_text(encoding="utf-8").splitlines():
                if not line.lstrip().startswith("|"):
                    continue
                cols = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]
                if len(cols) < 4:
                    continue
                acts_in_row = re.findall(r"`([a-z]+/[a-z-]+)`", cols[0])
                if not acts_in_row:
                    continue
                m_arg = re.match(r"^`([^`]+)`", cols[1])
                if not m_arg:
                    continue
                arg_name = m_arg.group(1).strip()
                # Strip parenthetical notes like `*(pre-hashed digest; use eq/in, never hash_eq)*`
                pred_cell = re.sub(r"\*\([^)]*\)\*", "", cols[3])
                preds = set(re.findall(r"`(eq|in|not_in|prefix|suffix|range|hash_eq)`", pred_cell))
                for act_n in acts_in_row:
                    if act_n in reg_actions_by_name:
                        prose_preds[(act_n, arg_name)] = preds
        for act_n, act_obj in sorted(reg_actions_by_name.items()):
            for arg_n, reg_p_list in sorted(act_obj.get("allowed_where_predicates", {}).items()):
                got_p = prose_preds.get((act_n, arg_n))
                want_p = set(reg_p_list)
                if got_p != want_p:
                    errors.append(
                        f"SL-ARCH-010: {act_obj.get('profile')} where-predicate table mismatch for {act_n}.{arg_n}: "
                        f"prose={sorted(got_p) if got_p is not None else None}, registry/actions.json={sorted(want_p)}"
                    )

    # (e) L4-32: Automated hygiene & Core-invariant check over exploratory profiles/drafts/
    drafts_dir = ROOT / "profiles" / "drafts"
    if drafts_dir.is_dir():
        ps_reg = drafts_dir / "registry" / "payment-schemes.json"
        if ps_reg.is_file():
            load_json(ps_reg, errors)
        for dp in sorted(drafts_dir.glob("PROFILE-*.md")):
            drel = str(dp.relative_to(ROOT))
            dtxt = dp.read_text(encoding="utf-8")
            # Validate concrete JSON code blocks (without <placeholder> markers) for JSON syntax & ScriptPolicy compilation
            for blk_idx, m_jb in enumerate(re.finditer(r"```json\n(.*?)```", dtxt, re.S), 1):
                raw_jb = m_jb.group(1)
                if "<" in raw_jb and ">" in raw_jb:
                    # Still verify any concrete multisig/key ScriptPolicy arrays inside templated examples
                    for m_ms in re.finditer(r'\{\s*"kind"\s*:\s*"multisig"\s*,\s*"m"\s*:\s*(\d+)\s*,\s*"pks"\s*:\s*\[([^\]]+)\]\s*\}', raw_jb, re.S):
                        pks_found = re.findall(r'"([0-9a-f]{66})"', m_ms.group(2))
                        if pks_found:
                            try:
                                sl.compile_script_policy({"kind": "multisig", "m": int(m_ms.group(1)), "pks": pks_found})
                            except ValueError as exc:
                                errors.append(f"L4-32: {drel} json block #{blk_idx} invalid multisig ScriptPolicy: {exc}")
                    continue
                try:
                    parsed_jb = json.loads(raw_jb)
                except json.JSONDecodeError as exc:
                    errors.append(f"L4-32: {drel} json block #{blk_idx} invalid JSON: {exc}")
                    continue
                def _check_draft_policies(node: Any) -> None:
                    if isinstance(node, dict):
                        if node.get("kind") in ("key", "multisig") and ("pk" in node or "pks" in node):
                            try:
                                sl.compile_script_policy(node)
                            except ValueError as exc:
                                errors.append(f"L4-32: {drel} json block #{blk_idx} invalid ScriptPolicy: {exc}")
                        for vv in node.values():
                            _check_draft_policies(vv)
                    elif isinstance(node, list):
                        for vv in node:
                            _check_draft_policies(vv)
                _check_draft_policies(parsed_jb)
            for bad_tok in ("contract.termination.seal", "subject.body_sha256", "memo_sha256` (`hash_eq`)"):
                if bad_tok in dtxt:
                    errors.append(f"L4-32: {drel} contains Core-contradictory token '{bad_tok}'")

    # 6. Check all registry files share the same protocol version string AND zero stale prior draft versions remain in normative docs/schemas
    reg_versions = {name: data.get("version") for name, data in registries.items() if "version" in data}
    if len(set(reg_versions.values())) > 1:
        errors.append(f"Inconsistent version strings across registry/*.json: {reg_versions}")
    cur_ver = next(iter(reg_versions.values()), "")
    if cur_ver:
        for sname, sdoc in schemas.items():
            sid = sdoc.get("$id", "")
            if f"/releases/v{cur_ver}/schemas/{sname}" not in sid:
                errors.append(f"schemas/{sname}: $id '{sid}' does not match current version v{cur_ver}")
        ver_check_files = list(normative_files) + [ROOT / "CONFORMANCE.md", ROOT / "vectors" / "RUNNERS.md"] + sorted((ROOT / "guides").glob("*.md"))
        for vpath in ver_check_files:
            if not vpath.exists():
                continue
            vtxt = vpath.read_text(encoding="utf-8")
            for m in re.finditer(r"\b1\.0\.0-draft\.\d+\b", vtxt):
                if m.group(0) != cur_ver:
                    errors.append(f"{vpath.relative_to(ROOT)}: stale protocol version '{m.group(0)}' (expected '{cur_ver}')")
                    break

    # 7. Load, cryptographically verify, and LIVE-EXECUTE all vectors/
    vectors: dict[str, dict[str, Any]] = {}
    for p in sorted((ROOT / "vectors").glob("*.json")):
        data = load_json(p, errors)
        if data is not None:
            vectors[p.name] = data
    if not vectors:
        errors.append("No conformance vector files found under vectors/")
    # 7b. M-7 / F-12a / D14-M08: Verify every refusal code AND every rule ID cited in vectors/*.json is registered/declared!
    def _audit_vector_refusals(node: Any, ctx: str) -> None:
        if isinstance(node, dict):
            for rk in ("expected_refusal", "want_refusal", "first_observation_refusal", "subsequent_request_refusal"):
                rv = node.get(rk)
                if isinstance(rv, str) and rv not in registered_codes:
                    errors.append(f"{ctx}.{rk}: unregistered refusal code '{rv}'")
            if ctx.startswith("refusal-coverage-matrix.json") and isinstance(node.get("code"), str):
                if node["code"] not in registered_codes:
                    errors.append(f"{ctx}.code: unregistered refusal code '{node['code']}'")
            for rfk in ("rule", "violated_rule", "rule_id", "rule_ids", "rules"):
                rv_r = node.get(rfk)
                if isinstance(rv_r, str):
                    for rid_tok in VECTOR_RULE_ID_RE.findall(rv_r):
                        if rid_tok not in rule_locations:
                            errors.append(f"{ctx}.{rfk}: undeclared rule ID '{rid_tok}'")
                elif isinstance(rv_r, list):
                    for r_item in rv_r:
                        if isinstance(r_item, str):
                            for rid_tok in VECTOR_RULE_ID_RE.findall(r_item):
                                if rid_tok not in rule_locations:
                                    errors.append(f"{ctx}.{rfk}: undeclared rule ID '{rid_tok}'")
            for k_v, v_v in node.items():
                _audit_vector_refusals(v_v, f"{ctx}.{k_v}")
        elif isinstance(node, list):
            for i_v, it_v in enumerate(node):
                _audit_vector_refusals(it_v, f"{ctx}[{i_v}]")

    for vname_r, vdoc_r in vectors.items():
        _audit_vector_refusals(vdoc_r, vname_r)

    # 7c. D18-DEC-4 / D19-DEC-10A: Strict ChainView Physical-Consistency & Witness Profile W Gate!
    def _audit_chainview_integrity(
        ch_d: dict[str, Any],
        ctx: str,
        *,
        is_positive: bool,
        allow_bad_blocks: bool = False,
        allow_bad_prevout: bool = False,
    ) -> None:
        blocks = ch_d.get("blocks")
        if not allow_bad_blocks and isinstance(blocks, dict):
            vals = list(blocks.values())
            if len(set(vals)) != len(vals):
                errors.append(f"D19-DEC-10A physical consistency ({ctx}): blocks maps two distinct hashes to the same height")
            th = ch_d.get("tip_hash")
            th_h = ch_d.get("tip_height")
            if isinstance(th, str) and isinstance(th_h, int) and th in blocks and blocks[th] != th_h:
                errors.append(f"D19-DEC-10A physical consistency ({ctx}): blocks[tip_hash]={blocks[th]} != tip_height={th_h}")
        txs = ch_d.get("txs")
        if not isinstance(txs, dict):
            return
        # Track physical-chain invariants across positive fixtures:
        #   (1) <=1 confirmed spender per (txid, vout)
        #   (2) funding_h < spend_h on every confirmed spend
        #   (3) single MTP (block_time) per height across block_times, txs, names, name_registrations
        #   (4) single confirming block (height, hash) per txid
        #   (5) single scriptPubKey per outpoint between txs and names/name_registrations
        #   (6) materialized indexed zero-value outputs[] (no bare opreturn_hex shortcuts)
        confirmed_spenders: dict[tuple[str, int], str] = {}
        same_h_deps: dict[str, set[str]] = {}
        mtp_by_height: dict[int, int] = {}
        tx_block_loc: dict[str, tuple[int, str]] = {}
        raw_btimes = ch_d.get("block_times")
        if is_positive and isinstance(raw_btimes, dict):
            for hk_bt, hv_bt in raw_btimes.items():
                if isinstance(hv_bt, int) and not isinstance(hv_bt, bool):
                    try:
                        mtp_by_height[int(hk_bt)] = hv_bt
                    except ValueError:
                        pass
        for txid_k, tx_v in txs.items():
            if not isinstance(tx_v, dict):
                continue
            tx_h = tx_v.get("confirmed_height")
            tx_confirmed = isinstance(tx_h, int) and not isinstance(tx_h, bool)
            tx_bh = tx_v.get("block_hash")
            if is_positive and "opreturn_hex" in tx_v:
                errors.append(f"D19-DEC-10A physical consistency ({ctx} tx {txid_k[:12]}): positive fixture MUST use indexed outputs[] instead of bare opreturn_hex")
            if is_positive and tx_confirmed:
                if isinstance(tx_bh, str):
                    tx_block_loc[txid_k] = (tx_h, tx_bh)
                    if not allow_bad_blocks and isinstance(blocks, dict) and blocks.get(tx_bh) != tx_h:
                        errors.append(f"D19-DEC-10A physical consistency ({ctx} tx {txid_k[:12]}): block_hash not bound to confirmed_height={tx_h} in blocks")
                tx_bt = tx_v.get("block_time")
                if isinstance(tx_bt, int) and not isinstance(tx_bt, bool):
                    prev_bt = mtp_by_height.get(tx_h)
                    if prev_bt is not None and prev_bt != tx_bt:
                        errors.append(f"D19-DEC-10A physical consistency ({ctx} tx {txid_k[:12]}): conflicting MTP at h={tx_h} ({tx_bt} != {prev_bt})")
                    else:
                        mtp_by_height[tx_h] = tx_bt
            outs_m = tx_v.get("outputs") if isinstance(tx_v.get("outputs"), dict) else {}
            if is_positive:
                for vk_o, ov_o in outs_m.items():
                    if not isinstance(ov_o, dict):
                        continue
                    spk_o = ov_o.get("script_pubkey_hex")
                    if isinstance(spk_o, str) and spk_o.startswith("6a"):
                        try:
                            if sl.is_slnk_opreturn(bytes.fromhex(spk_o)) and ov_o.get("value_sat") != 0:
                                errors.append(f"D19-DEC-10A physical consistency ({ctx} tx {txid_k[:12]}:{vk_o}): SLNK OP_RETURN must have value_sat == 0")
                        except ValueError:
                            pass
            if not allow_bad_prevout:
                for inp_i, inp_v in enumerate(tx_v.get("inputs") or []):
                    if not isinstance(inp_v, dict):
                        continue
                    ptx_id = inp_v.get("prev_txid")
                    pv_i = inp_v.get("prev_vout")
                    in_spk = inp_v.get("prevout_script_pubkey_hex")
                    if isinstance(ptx_id, str) and ptx_id in txs and isinstance(in_spk, str):
                        p_outs = txs[ptx_id].get("outputs") if isinstance(txs[ptx_id], dict) else None
                        if isinstance(p_outs, dict) and str(pv_i) in p_outs:
                            out_spk = p_outs[str(pv_i)].get("script_pubkey_hex")
                            if isinstance(out_spk, str) and out_spk != in_spk:
                                errors.append(f"D19-DEC-10A physical consistency ({ctx} tx {txid_k[:12]} in[{inp_i}]): prevout_script_pubkey_hex disagrees with funding tx output")
                    if is_positive and tx_confirmed and isinstance(ptx_id, str) and isinstance(pv_i, int) and not isinstance(pv_i, bool):
                        op_key = (ptx_id, pv_i)
                        prior_sp = confirmed_spenders.get(op_key)
                        if prior_sp is not None and prior_sp != txid_k:
                            errors.append(f"D19-DEC-10A physical consistency ({ctx}): confirmed double spend of {ptx_id[:12]}:{pv_i} by {prior_sp[:12]} and {txid_k[:12]}")
                        else:
                            confirmed_spenders[op_key] = txid_k
                        ptx_obj = txs.get(ptx_id)
                        if isinstance(ptx_obj, dict):
                            ph = ptx_obj.get("confirmed_height")
                            if isinstance(ph, int) and not isinstance(ph, bool):
                                if ph > tx_h:
                                    errors.append(f"D19-DEC-10A physical consistency ({ctx} tx {txid_k[:12]} in[{inp_i}]): future-funded prevout {ptx_id[:12]}:{pv_i} at h={ph} > spend h={tx_h}")
                                elif ph == tx_h:
                                    # Same-block parent->child spend is consensus-valid in Bitcoin/Namecoin iff acyclic!
                                    same_h_deps.setdefault(txid_k, set()).add(ptx_id)
            if is_positive and tx_confirmed:
                has_slnk_out = False
                for ov in outs_m.values():
                    if isinstance(ov, dict) and isinstance(ov.get("script_pubkey_hex"), str) and ov["script_pubkey_hex"].startswith("6a"):
                        try:
                            if sl.is_slnk_opreturn(bytes.fromhex(ov["script_pubkey_hex"])):
                                has_slnk_out = True
                                break
                        except ValueError:
                            pass
                if has_slnk_out and not (isinstance(tx_v.get("inputs"), list) and len(tx_v["inputs"]) >= 1):
                    errors.append(f"D19-DEC-10A physical consistency ({ctx} tx {txid_k[:12]}): positive Profile-W SLNK tx missing non-empty inputs[]")
        # Reject any same-block dependency cycle (tx_A -> tx_B -> tx_A at identical confirmed_height)
        if is_positive and same_h_deps:
            vis_state: dict[str, int] = {}
            def _has_cycle(node: str) -> bool:
                vis_state[node] = 1
                for nxt in same_h_deps.get(node, ()):
                    st_n = vis_state.get(nxt, 0)
                    if st_n == 1 or (st_n == 0 and _has_cycle(nxt)):
                        return True
                vis_state[node] = 2
                return False
            for n_tx in sorted(same_h_deps.keys()):
                if vis_state.get(n_tx, 0) == 0 and _has_cycle(n_tx):
                    errors.append(f"D19-DEC-10A physical consistency ({ctx} tx {n_tx[:12]}): cyclic same-block input dependency")
        # Cross-check names & name_registrations against txs & blocks & block_times on positive snapshots
        if is_positive:
            all_nrecs: list[dict[str, Any]] = []
            if isinstance(ch_d.get("names"), dict):
                all_nrecs.extend(nr for nr in ch_d["names"].values() if isinstance(nr, dict))
            if isinstance(ch_d.get("name_registrations"), dict):
                for lins in ch_d["name_registrations"].values():
                    if isinstance(lins, list):
                        all_nrecs.extend(nr for nr in lins if isinstance(nr, dict))
            for nr in all_nrecs:
                for u in nr.get("updates", []):
                    if not isinstance(u, dict):
                        continue
                    utx = u.get("txid")
                    uv = u.get("vout")
                    uh = u.get("confirmed_height")
                    ubh = u.get("block_hash")
                    ubt = u.get("block_time")
                    uspk = u.get("output_script_hex")
                    if isinstance(uh, int) and not isinstance(uh, bool):
                        if isinstance(ubt, int) and not isinstance(ubt, bool):
                            prev_bt = mtp_by_height.get(uh)
                            if prev_bt is not None and prev_bt != ubt:
                                errors.append(f"D19-DEC-10A physical consistency ({ctx} name tx {str(utx)[:12]}): conflicting MTP at h={uh} ({ubt} != {prev_bt})")
                            else:
                                mtp_by_height[uh] = ubt
                        if isinstance(utx, str) and isinstance(ubh, str):
                            prior_loc = tx_block_loc.get(utx)
                            if prior_loc is not None and prior_loc != (uh, ubh):
                                errors.append(f"D19-DEC-10A physical consistency ({ctx} tx {utx[:12]}): conflicting block between txs and names ({prior_loc} != {(uh, ubh)})")
                            else:
                                tx_block_loc[utx] = (uh, ubh)
                    if isinstance(utx, str) and utx in txs and isinstance(uv, int) and isinstance(uspk, str):
                        t_outs = txs[utx].get("outputs") if isinstance(txs[utx], dict) else None
                        if isinstance(t_outs, dict) and str(uv) in t_outs:
                            t_spk = t_outs[str(uv)].get("script_pubkey_hex")
                            if isinstance(t_spk, str) and t_spk != uspk:
                                errors.append(f"D19-DEC-10A physical consistency ({ctx} tx {utx[:12]}:{uv}): scriptPubKey mismatch between txs and name update")

    for tname_i in (
        "trace-01-mail-offline-revoke.json",
        "trace-02-guardian-succession-assent.json",
        "trace-03-delegation-pool-single-use.json",
        "trace-04-agent-guardian-intake.json",
    ):
        tdoc_i = vectors.get(tname_i)
        if isinstance(tdoc_i, dict):
            for ck_i in ("initial_chain_state", "chain_state"):
                if isinstance(tdoc_i.get(ck_i), dict):
                    _audit_chainview_integrity(tdoc_i[ck_i], f"{tname_i}.{ck_i}", is_positive=True)
            # Also audit post-patch states & trace-02 recovery branch states!
            if "initial_chain_state" in tdoc_i and isinstance(tdoc_i.get("steps"), list):
                ch_sim = sv.ChainView(tdoc_i["initial_chain_state"])
                for st_idx_t, st_t in enumerate(tdoc_i["steps"]):
                    if isinstance(st_t, dict) and isinstance(st_t.get("chain_patch"), dict):
                        ch_sim.apply_patch(st_t["chain_patch"])
                        _audit_chainview_integrity(ch_sim.raw, f"{tname_i}.step[{st_idx_t}]", is_positive=True)
            if tname_i == "trace-02-guardian-succession-assent.json" and isinstance(tdoc_i.get("name_recovery_positive_traces"), dict):
                nr_t2 = tdoc_i["name_recovery_positive_traces"]
                for br_k in ("branch_a_timely_0x10_cancel_restores_b1", "branch_b_post_delay_recovery_promotes_b3"):
                    if isinstance(nr_t2.get(br_k), dict) and isinstance(nr_t2[br_k].get("chain_state"), dict):
                        _audit_chainview_integrity(nr_t2[br_k]["chain_state"], f"{tname_i}.{br_k}", is_positive=True)
            if tname_i == "trace-03-delegation-pool-single-use.json" and isinstance(tdoc_i.get("confirm_use_tx_patch"), dict):
                ch_sim3 = sv.ChainView(tdoc_i["initial_chain_state"])
                ch_sim3.apply_patch(tdoc_i["confirm_use_tx_patch"])
                _audit_chainview_integrity(ch_sim3.raw, f"{tname_i}.confirm_use_tx_patch", is_positive=True)
                sf_p = tdoc_i.get("child_1_trace", {}).get("step_f_new_nonce_replay", {}).get("chain_patch")
                if isinstance(sf_p, dict):
                    ch_sim3.apply_patch(sf_p)
                    _audit_chainview_integrity(ch_sim3.raw, f"{tname_i}.step_f", is_positive=True)
    if "security-conformance.json" in vectors:
        for sc_i in vectors["security-conformance.json"].get("cases", []):
            cid_i = sc_i.get("id", "?")
            run_i = sc_i.get("runner", "")
            ev_i = str(sc_i.get("expected_verdict") or "")
            er_i = str(sc_i.get("expected_refusal") or "")
            is_pos_i = ev_i.startswith("ADMIT")
            bad_blk_ok = (run_i == "chain_obs") or er_i in ("CHAIN_OBSERVATION_VOID", "CHAIN_UNHEALTHY", "CHAIN_CLOCK_ERROR")
            bad_prev_ok = er_i in ("CHAIN_TX_CONSTRUCTION", "GRANT_ROW_INVALID", "SEAL_UNAVAILABLE")
            inp_i = sc_i.get("inputs", {})
            if isinstance(inp_i.get("chain"), dict):
                _audit_chainview_integrity(inp_i["chain"], f"sec[{cid_i}]", is_positive=is_pos_i, allow_bad_blocks=bad_blk_ok, allow_bad_prevout=bad_prev_ok)
            for lk_i in ("steps", "pre_restart_steps", "post_restart_steps"):
                for st_idx_i, st_i in enumerate(inp_i.get(lk_i, []) if isinstance(inp_i.get(lk_i), list) else []):
                    if isinstance(st_i, dict) and isinstance(st_i.get("chain"), dict):
                        st_pos = is_pos_i and str(st_i.get("want_verdict") or "ADMIT").startswith("ADMIT")
                        _audit_chainview_integrity(st_i["chain"], f"sec[{cid_i}].{lk_i}[{st_idx_i}]", is_positive=st_pos, allow_bad_blocks=bad_blk_ok, allow_bad_prevout=bad_prev_ok or not st_pos)
    if "refusal-coverage-matrix.json" in vectors:
        for mc_i in vectors["refusal-coverage-matrix.json"].get("cases", []):
            run_m = mc_i.get("runner", "")
            code_m = mc_i.get("code", "?")
            inp_m = mc_i.get("inputs", {})
            if isinstance(inp_m.get("chain"), dict):
                _audit_chainview_integrity(
                    inp_m["chain"],
                    f"matrix[{code_m}]",
                    is_positive=False,
                    allow_bad_blocks=(run_m == "chain_obs" or code_m in ("CHAIN_OBSERVATION_VOID", "CHAIN_UNHEALTHY", "CHAIN_CLOCK_ERROR")),
                    allow_bad_prevout=(code_m in ("CHAIN_TX_CONSTRUCTION", "GRANT_ROW_INVALID", "SEAL_UNAVAILABLE")),
                )

    vector_checks, exec_checks, covered_cnt, mutations_killed = verify_all_vectors(
        vectors, registered_codes, args.require_jsonschema, errors, fail_fast=args.fail_fast
    )

    # 8. Draft 2020-12 metaschema & instance validation (including all semantic matrix/security fixtures!)
    if args.fail_fast and errors:
        js_ok, schema_checks = False, 0
    else:
        js_ok, schema_checks = verify_jsonschema(schemas, vectors, args.require_jsonschema, errors, warnings)

    # 8b. Enforce monotonic conformance floors (conformance/floor.json — blocks silent suite gutting)
    floor_path = ROOT / "conformance" / "floor.json"
    if not floor_path.is_file():
        errors.append("Missing required conformance/floor.json")
    elif not (args.fail_fast and errors):
        floor_cfg = load_json(floor_path, errors)
        if isinstance(floor_cfg, dict):
            req_suites = floor_cfg.get("required_vector_suites", [])
            for req_s in req_suites:
                if req_s not in vectors:
                    errors.append(f"conformance/floor.json: missing required vector suite 'vectors/{req_s}'")
            sec_cases = vectors.get("security-conformance.json", {}).get("cases", [])
            sec_refuse = sum(
                1 for c in sec_cases if isinstance(c, dict) and c.get("expected_verdict") == "REFUSE"
            )
            mat_cases = vectors.get("refusal-coverage-matrix.json", {}).get("cases", [])
            floor_checks = [
                ("min_normative_docs", len(normative_files)),
                ("min_unique_rule_ids", len(rule_locations)),
                ("min_object_types", len(registered_types)),
                ("min_refusal_codes", len(registered_codes)),
                ("min_schemas", len(schemas)),
                ("min_matrix_cases", len(mat_cases)),
                ("min_security_cases", len(sec_cases)),
                ("min_security_refuse_cases", sec_refuse),
                ("min_vector_checks", vector_checks),
                ("min_exec_checks", exec_checks),
            ]
            if js_ok:
                floor_checks.append(("min_schema_checks", schema_checks))
            for fk, actual_v in floor_checks:
                min_v = floor_cfg.get(fk)
                if isinstance(min_v, int) and actual_v < min_v:
                    errors.append(f"conformance/floor.json: {fk} violated (actual={actual_v} < min={min_v})")

    unused_codes = sorted(registered_codes - used_codes)
    if unused_codes:
        warnings.append(f"Registered refusal codes not cited in SPEC/PROFILE prose ({len(unused_codes)}): {', '.join(unused_codes)}")
    unused_types = sorted(registered_types - used_types)
    if unused_types:
        warnings.append(f"Registered object types not cited in SPEC/PROFILE prose ({len(unused_types)}): {', '.join(unused_types)}")

    print(
        f"SealLink speclint: {len(normative_files)} normative docs | "
        f"{len(rule_locations)} unique rule IDs | "
        f"{len(registered_types)} object types | "
        f"{len(registered_codes)} refusal codes ({covered_cnt}/{len(registered_codes)} executed) | "
        f"{len(schemas)} schemas | "
        f"{len(vectors)} vector suites ({vector_checks} crypto/logic checks, {exec_checks} live verifier checks, "
        f"{mutations_killed}/10 verifier mutations killed"
        + (f", {schema_checks} Draft 2020-12 schema checks)" if js_ok else ")")
    )
    for w in warnings:
        print(f"WARN:  {w}")
    for e in errors:
        print(f"ERROR: {e}")

    if errors:
        print(f"FAILED with {len(errors)} error(s).")
        return 1
    print("PASS: 0 errors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
