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
     fixtures, ALL 95/95 refusal codes in refusal-coverage-matrix.json, and ALL 69/69 registered
     object types through tools/seallink_verifier.py — asserting computed verdicts, refusal codes,
     and journal hash-chain commitments match expected values.
 10. Full Draft 2020-12 metaschema + instance validation of all vectors, emitted JournalEntry
     objects, and exact negative_schema_fixtures refusal codes (required in CI).
"""

from __future__ import annotations

import argparse
import ast
from types import SimpleNamespace
import hashlib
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

import build_refusal_matrix as rm
import build_security_suite as sec
import build_pqc_wire_v2_suite as pqv
import build_controller_continuity_v2_suite as cv2
import build_core_authority_v2_suite as core
import build_product_modules_v2_suite as products
import build_curator_interop_v2_suite as curator
import mutation_audit as ma
import nc_rpc_adapter as nca
import seallink_ref as sl
import seallink_verifier as sv

# Size limits apply independently to each stored file, before object-table expansion.
_VECTOR_LIMITS_MIB = {
    **dict.fromkeys(sec.SECURITY_SHARD_NAMES, 55),
    pqv.SUITE_NAME: 20,
    cv2.SUITE_NAME: 15,
    core.SUITE_NAME: 15,
    products.SUITE_NAME: 15,
    curator.SUITE_NAME: curator.LIMIT // (1024 * 1024),
}


def check_vector_size(name: str, size: int) -> None:
    limit = _VECTOR_LIMITS_MIB.get(name)
    if limit is not None and size > limit * 1024 * 1024:
        raise ValueError(f"{name}: suite exceeds {limit} MiB")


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
    "CRYPTO_",
    "CONTROLLER_",
    "AFFILIATION_",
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
    "seallink-journal-init/2",
    "seallink-journal-step/2",
    "seallink-cert-entry/2",
    "seallink-merkle-leaf/1",
    "seallink-merkle-node/1",
    "seallink-set-mask/1",
    "seallink-set-slot/1",
    "seallink-artifact-id/1",
    "seallink-log-id/1",
    "seallink-log-entry/1",
    "seallink-log-entry/2",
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
    "modules.json",
    "object-types.json",
    "opreturn-actions.json",
    "refusal-codes.json",
    "service-types.json",
)
OPEN_SCHEMA_ALLOWLIST = frozenset({
    "common.schema.json#/$defs/DeviceKeyCore",
    "common.schema.json#/$defs/DeviceKeySpec",
    "common.schema.json#/$defs/DeviceEntryKeySpec",
    "name-value-v2.schema.json#",
    "name-value-v2.schema.json#/properties/nostr/oneOf[1]/properties/names",
    "name-value.schema.json#",
    "name-value.schema.json#/properties/nostr/oneOf[1]/properties/names",
})


# The handoff keeps its original genesis and graph edits as the runtime expands.
PR1_GENESIS_FIELDS = frozenset({"controller_policy_sha256", "created_at", "genesis", "genesis_nonce", "network", "recovery_policy_sha256"})
PR1_MODULE_IDS = frozenset({"core", "notarization-v1", "devices-auth-v1", "contracts-v1", "mail-v1", "agent-rental-v1", "artifact-release-v1", "transparency-v1", "delegation-pools-v1", "slip-spv", "slip-civil", "slip-arbitration"})
PROPOSED_V2_DOMAINS = frozenset({"seallink-actor-id/2"})
PROPOSED_V2_TYPES = frozenset({"seallink-controller-record/2", "seallink-manifest/2", "seallink-set-head/2", "seallink-credential-break/2", "seallink-statement/2", "seallink-transport-binding/2", "seallink-grant/2", "seallink-invocation/2", "seallink-receipt/2", "seallink-journal-entry/2", "seallink-release/2", "seallink-notary/2", "seallink-log-revocation/2", "seallink-log-reinstatement/2", "seallink-contract/2", "seallink-assent/2"})


def check_module_graph(document: dict[str, Any], errors: list[str]) -> None:
    """Validate the target graph, including operation edges, without enabling any module."""
    if not isinstance(document, dict) or not isinstance(document.get("modules"), list):
        errors.append("modules: document must contain a modules array")
        return
    nodes: dict[str, dict[str, Any]] = {}
    for node in document["modules"]:
        if not isinstance(node, dict) or not isinstance(node.get("id"), str) or node["id"] in nodes:
            errors.append("modules: invalid or duplicate module id")
            continue
        nodes[node["id"]] = node
    if PR1_MODULE_IDS != nodes.keys():
        errors.append("modules: missing required target module or unknown node")
    edges: dict[str, set[str]] = {}
    unconditional: dict[str, set[str]] = {}
    operations: dict[str, dict[str, list[str]]] = {}
    for name, node in nodes.items():
        req = node.get("requires")
        ops = node.get("operation_requires")
        if not isinstance(req, list) or not all(isinstance(d, str) for d in req) or len(set(req)) != len(req):
            errors.append(f"modules: invalid requires in {name}")
            req = []
        if not isinstance(ops, dict) or not all(isinstance(op, str) and isinstance(ds, list) and all(isinstance(d, str) for d in ds) and len(set(ds)) == len(ds) for op, ds in ops.items()):
            errors.append(f"modules: invalid operation_requires in {name}")
            ops = {}
        operations[name] = ops
        unconditional[name] = set(req)
        edges[name] = set(req) | {d for ds in ops.values() for d in ds}
        for dep in sorted(edges[name] - nodes.keys()):
            errors.append(f"modules: unknown dependency {name} -> {dep}")
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(name: str) -> None:
        if name in visiting:
            errors.append(f"modules: cycle through {name}")
            return
        if name in visited:
            return
        visiting.add(name)
        for dep in sorted(edges.get(name, set()) & nodes.keys()):
            visit(dep)
        visiting.remove(name)
        visited.add(name)

    for name in sorted(nodes):
        visit(name)

    def closure(name: str, graph: dict[str, set[str]]) -> set[str]:
        found: set[str] = set()
        pending = list(graph.get(name, set()))
        while pending:
            dep = pending.pop()
            if dep not in found:
                found.add(dep)
                pending.extend(graph.get(dep, set()))
        return found

    if nodes.get("core", {}).get("requires") != [] or closure("core", edges):
        errors.append("modules: core must have zero dependencies")
    for name, forbidden, graph in (
        ("transparency-v1", {"slip-spv", "notarization-v1", "artifact-release-v1"}, edges),
        ("artifact-release-v1", {"contracts-v1", "agent-rental-v1"}, edges),
        ("artifact-release-v1", {"transparency-v1"}, unconditional),
        ("mail-v1", {"contracts-v1", "devices-auth-v1"}, unconditional),
    ):
        bad = closure(name, graph) & forbidden
        if bad:
            errors.append(f"modules: forbidden transitive dependency {name} -> {','.join(sorted(bad))}")
    expected_requires = {
        "devices-auth-v1": {"core"}, "contracts-v1": {"core"}, "mail-v1": {"core"},
        "agent-rental-v1": {"core", "contracts-v1"}, "artifact-release-v1": {"core"},
        "notarization-v1": {"core"}, "transparency-v1": {"core"}, "delegation-pools-v1": {"core"},
    }
    if sum(map(len, edges.values())) != 16:
        errors.append("modules: expected exactly 16 directed edges")
    expected_requires.update({name: set() for name in PR1_MODULE_IDS if name.startswith("slip-")})
    for name, expected in expected_requires.items():
        if expected != unconditional.get(name, set()):
            errors.append(f"modules: missing required dependency in {name}")
    mail_ops = operations.get("mail-v1", {})
    for op, dep in (("service-migration", "contracts-v1"), ("contract-bound-mail", "contracts-v1"), ("federated-screening", "devices-auth-v1"), ("approve-pii-disclosure", "devices-auth-v1")):
        if dep not in mail_ops.get(op, []):
            errors.append(f"modules: missing mail operation dependency {op} -> {dep}")
    for op in ("mail/list", "mail/read", "mail/send"):
        if set(mail_ops.get(op, [])) - {"core"}:
            errors.append(f"modules: standalone mail operation dependency {op}")
    for name in ("slip-spv", "slip-civil", "slip-arbitration"):
        if nodes.get(name, {}).get("status") != "deferred_post_v1":
            errors.append(f"modules: {name} must remain deferred_post_v1")

    expected_ownership = {
        "core": ["seallink-controller-record/2", "seallink-manifest/2", "seallink-set-head/2", "seallink-auth-entry/2", "seallink-member-entry/2", "seallink-statement/2", "seallink-transport-binding/2", "seallink-credential-break/2", "seallink-grant/2", "seallink-invocation/2", "seallink-receipt/2", "seallink-journal-entry/2"],
        "devices-auth-v1": ["seallink-device-entry/2", "seallink-owner-command/2", "seallink-auth-challenge/2", "seallink-auth-upgrade/2", "seallink-card/2"],
        "contracts-v1": ["seallink-contract/2", "seallink-assent/2", "seallink-termination/2"],
        "mail-v1": ["seallink-migration/2"], "agent-rental-v1": ["seallink-session-open/2"],
        "artifact-release-v1": ["seallink-release/2"],
        "notarization-v1": ["seallink-notary/2", "seallink-credential/2", "seallink-credential-withdrawal/2"],
        "transparency-v1": ["seallink-log-checkpoint/2", "seallink-log-revocation/2", "seallink-log-reinstatement/2", "seallink-log-fraud/2"],
        "delegation-pools-v1": [], "slip-spv": ["seallink-tier2-name-history/1"],
        "slip-civil": ["seallink-origin/1", "seallink-name-binding/1", "seallink-guardian/1", "seallink-guardian-roster/1", "seallink-capacity/1", "seallink-end/1"],
        "slip-arbitration": ["seallink-verdict/1"],
    }
    expected_mail_ops = {"mail/list": [], "mail/read": [], "mail/send": [], "service-migration": ["contracts-v1"], "contract-bound-mail": ["contracts-v1"], "federated-screening": ["devices-auth-v1"], "approve-pii-disclosure": ["devices-auth-v1"]}
    expected_ops = {
        "mail-v1": expected_mail_ops,
        "contracts-v1": {"notarized-contract": ["notarization-v1"]},
        "delegation-pools-v1": {"delegate": [], "required-act-delegation": ["notarization-v1"]},
        "artifact-release-v1": {"notarized-release": ["notarization-v1"],
                                "log-tracked-release": ["transparency-v1"],
                                "hardened-gatekeeper": ["notarization-v1", "transparency-v1"]},
        "notarization-v1": {"log-tracked-notary": ["transparency-v1"],
                            "log-tracked-credential": ["transparency-v1"]},
    }
    for name in PR1_MODULE_IDS & nodes.keys():
        node = nodes[name]
        expected_kind = "mandatory_core" if name == "core" else ("deferred_slip" if name.startswith("slip-") else "product_module")
        if node.get("kind") != expected_kind:
            errors.append(f"modules: kind mismatch in {name}")
        owned = node.get("owned_object_types")
        if not isinstance(owned, list) or not all(isinstance(t, str) for t in owned) or len(owned) != len(expected_ownership[name]) or set(owned) != set(expected_ownership[name]):
            errors.append(f"modules: ownership mismatch in {name}")
        if node.get("refines_object_types", []) != (["seallink-grant/2"] if name == "delegation-pools-v1" else []):
            errors.append(f"modules: object refinement mismatch in {name}")
        if operations[name] != expected_ops.get(name, {}):
            errors.append(f"modules: exact operation declaration mismatch in {name}")
    if set(document) != {"version", "description", "active_v1", "target_v2", "modules", "transitional_mapping"}:
        errors.append("modules: unknown or missing registry member")
    for name, node in nodes.items():
        if set(node) - {"id", "kind", "status", "runtime_status", "requires", "operation_requires", "owned_object_types", "refines_object_types", "disabled_refusal", "disabled_journal_mutation", "description"}:
            errors.append(f"modules: unknown declaration member in {name}")
        expected_status = "deferred_post_v1" if name.startswith("slip-") else "active"
        runtime = "unimplemented" if name.startswith("slip-") else "active"
        if node.get("status") != expected_status or node.get("runtime_status") != runtime:
            errors.append(f"modules: target {name} must remain {expected_status}/{runtime}")
        if node.get("disabled_refusal") != "ACTION_UNSUPPORTED" or node.get("disabled_journal_mutation") is not False:
            errors.append(f"modules: disabled boundary invalid in {name}")
    expected_legacy = {"bearer-sessions": {"agent-rental-v1"}, "service-migration": {"mail-v1", "contracts-v1"},
                       "federated-screening": {"mail-v1", "devices-auth-v1"}, "artifact-notarization": {"artifact-release-v1", "notarization-v1", "transparency-v1"},
                       "webauthn-fido2": {"devices-auth-v1"}}
    active = document.get("active_v1", {})
    target = document.get("target_v2", {})
    if isinstance(active, dict) and set(active) != {"profile", "baseline", "status", "enabled_modules_default", "optional_modules", "object_type_registry", "vector_migration"}:
        errors.append("modules: unknown or missing active v1 declaration member")
    if isinstance(target, dict) and set(target) != {"profile", "status", "runtime_status", "activation_prs", "enabled_modules_default", "core_blocks", "operation_dependency_semantics", "ownership_semantics"}:
        errors.append("modules: unknown or missing target v2 declaration member")
    if not isinstance(active, dict) or active.get("profile") != "seallink_v1" or active.get("status") != "active" or active.get("enabled_modules_default") != ["core"] or active.get("optional_modules") != list(expected_legacy):
        errors.append("modules: active v1 declaration changed")
    if not isinstance(target, dict) or target.get("profile") != "seallink_v2" or target.get("status") != "active" or target.get("runtime_status") != "active" or target.get("enabled_modules_default") != ["core"]:
        errors.append("modules: target v2 must be active with Core alone by default")
    mapping = document.get("transitional_mapping")
    if not isinstance(mapping, dict) or set(mapping) != set(expected_legacy):
        errors.append("modules: invalid legacy preservation mapping")
    else:
        for name, expected in expected_legacy.items():
            item = mapping[name]
            if not isinstance(item, dict) or item.get("status") != "preserved_v1" or not isinstance(item.get("target_modules"), list) or not all(isinstance(d, str) for d in item["target_modules"]) or set(item["target_modules"]) != expected:
                errors.append(f"modules: invalid legacy preservation mapping for {name}")



def module_graph_self_test(document: dict[str, Any]) -> None:
    """Paired controls detect cycles, unknown edges and forbidden indirect/operation edges."""
    import copy
    clean: list[str] = []
    check_module_graph(document, clean)
    assert not clean, f"invalid module baseline: {clean}"
    cases = (
        ("cycle", "contracts-v1", "devices-auth-v1", "cycle"),
        ("unknown", "contracts-v1", "missing-module", "unknown dependency"),
        ("core", "core", "devices-auth-v1", "core must have zero dependencies"),
        ("spv", "transparency-v1", "slip-spv", "forbidden transitive dependency transparency-v1"),
        ("artifact-contract", "artifact-release-v1", "contracts-v1", "forbidden transitive dependency artifact-release-v1"),
        ("artifact-rental", "artifact-release-v1", "agent-rental-v1", "forbidden transitive dependency artifact-release-v1"),
        ("log-notary", "transparency-v1", "notarization-v1", "forbidden transitive dependency transparency-v1"),
        ("log-release", "transparency-v1", "artifact-release-v1", "forbidden transitive dependency transparency-v1"),
        ("artifact-log", "artifact-release-v1", "transparency-v1", "forbidden transitive dependency artifact-release-v1"),
        ("mail-contract", "mail-v1", "contracts-v1", "forbidden transitive dependency mail-v1"),
        ("mail-device", "mail-v1", "devices-auth-v1", "forbidden transitive dependency mail-v1"),
    )
    for label, source, dep, marker in cases:
        mutant = copy.deepcopy(document)
        by_id = {n["id"]: n for n in mutant["modules"]}
        if label == "cycle":
            by_id["devices-auth-v1"]["requires"].append("contracts-v1")
        by_id[source]["requires"].append(dep)
        actual: list[str] = []
        check_module_graph(mutant, actual)
        assert any(marker in e for e in actual), f"module negative control survived: {label}: {actual}"
    # The helper node forces the traversal to prove indirect detection, not a direct-edge check.
    for source, target in (("transparency-v1", "slip-spv"), ("transparency-v1", "notarization-v1"),
                           ("transparency-v1", "artifact-release-v1"), ("artifact-release-v1", "contracts-v1"),
                           ("artifact-release-v1", "transparency-v1"), ("mail-v1", "devices-auth-v1")):
        for operation_edge in (False, True):
            if operation_edge and (source == "mail-v1" or target == "transparency-v1"):
                continue  # Mail and release opt into these dependencies per operation.
            mutant = copy.deepcopy(document)
            by_id = {n["id"]: n for n in mutant["modules"]}
            mutant["modules"].append({"id": "helper", "requires": [target], "operation_requires": {}})
            if operation_edge:
                by_id[source]["operation_requires"]["test-operation"] = ["helper"]
            else:
                by_id[source]["requires"].append("helper")
            actual = []
            check_module_graph(mutant, actual)
            assert any(f"forbidden transitive dependency {source}" in e for e in actual), f"indirect dependency control survived: {source}, operation={operation_edge}: {actual}"
    # Removing a required operation and referencing an unknown operation target are independent errors.
    for op, replacement, marker in (("service-migration", [], "missing mail operation dependency"),
                                     ("federated-screening", ["missing-module"], "unknown dependency")):
        mutant = copy.deepcopy(document)
        next(n for n in mutant["modules"] if n["id"] == "mail-v1")["operation_requires"][op] = replacement
        actual = []
        check_module_graph(mutant, actual)
        assert any(marker in e for e in actual), f"operation control survived: {op}"

    for label, mutate, marker in (
        ("target-disabled", lambda d: d["target_v2"].update(status="proposed"), "target v2 must be active"),
        ("node-active", lambda d: d["modules"][0].update(runtime_status="implemented"), "must remain"),
        ("legacy-tag-loss", lambda d: d["transitional_mapping"].pop("bearer-sessions"), "invalid legacy preservation mapping"),
        ("legacy-wrong-target", lambda d: d["transitional_mapping"]["bearer-sessions"].update(target_modules=["mail-v1"]), "invalid legacy preservation mapping"),
        ("disabled-write", lambda d: d["modules"][0].update(disabled_journal_mutation=True), "disabled boundary invalid"),
        ("malformed-graph", lambda d: d.update(modules={}), "modules array"),
        ("malformed-edges", lambda d: d["modules"][0].update(requires={}), "invalid requires"),
    ):
        mutant = copy.deepcopy(document)
        mutate(mutant)
        actual = []
        check_module_graph(mutant, actual)
        assert any(marker in e for e in actual), f"module metadata control survived: {label}: {actual}"



def prerequisite_controller_chain(records: list[dict[str, Any]]) -> tuple[str | None, str | None]:
    """Check only an epoch-1 planned-rotation shape; no signature/ledger verification."""
    if not records or any(not isinstance(r, dict) for r in records):
        return None, "WIRE_MEMBER"
    first = records[0]
    if any(v is None for r in records for v in r.values()):
        return None, "WIRE_VALUE"
    if "prev_ctrl_id" in first or type(first.get("controller_epoch")) is not int or first["controller_epoch"] != 1:
        return None, "WIRE_MEMBER"
    try:
        actor = sl.derive_actor_id_v2({k: first[k] for k in PR1_GENESIS_FIELDS})
    except KeyError:
        return None, "WIRE_MEMBER"
    except ValueError as exc:
        return None, str(exc)
    if "actor_id" in first and first["actor_id"] != actor:
        return None, "WIRE_VALUE"
    for index, record in enumerate(records):
        if record.get("type") != "seallink-controller-record/2":
            return None, "WIRE_MEMBER"
        if index:
            if "prev_ctrl_id" not in record or "actor_id" not in record:
                return None, "WIRE_MEMBER"
            if record["prev_ctrl_id"] != sl.object_id(records[index - 1]) or record["actor_id"] != actor or type(record.get("controller_epoch")) is not int or record["controller_epoch"] != 1:
                return None, "WIRE_VALUE"
    return actor, None


def prerequisite_evidence_policy_shape(observation: dict[str, Any], policy: dict[str, Any]) -> tuple[bool, str]:
    """Policy-shape example only: authority verification and local admission remain PR4/5."""
    common = {"evidence_mode", "veto_coverage", "issuer", "release_id", "content_addr", "product", "version", "sequence", "artifact_identity", "target_sha256", "subject_mapping_version", "break_status", "observation_point", "presented_acts"}
    if not isinstance(observation, dict) or not isinstance(policy, dict):
        return False, "invalid_evidence_shape"
    mode = observation.get("evidence_mode")
    allowed = common | ({"release_anchor"} if mode == "seallink_direct_release" else {"per_authority_status"})
    if not isinstance(mode, str) or mode not in {"seallink_direct_release", "seallink_transparency"} or set(observation) != allowed:
        return False, "invalid_evidence_shape"
    if not isinstance(observation.get("issuer"), dict) or not isinstance(observation.get("presented_acts"), list) or not isinstance(observation["veto_coverage"], str):
        return False, "invalid_evidence_shape"
    if mode == "seallink_direct_release":
        if not isinstance(observation["release_anchor"], dict):
            return False, "invalid_evidence_shape"
        if observation["veto_coverage"] not in {"none", "presented_only"} or set(observation["release_anchor"]) != {"txid", "block_height", "block_hash", "seal_opcode"} or observation["release_anchor"]["seal_opcode"] != "0x09":
            return False, "invalid_evidence_shape"
    elif not isinstance(observation["per_authority_status"], list) or not all(isinstance(r, dict) for r in observation["per_authority_status"]) or observation["veto_coverage"] not in {"none", "presented_only", "complete"}:
        return False, "invalid_evidence_shape"
    if policy.get("require_veto_coverage"):
        required = policy.get("required_veto_authorities", [])
        if not isinstance(required, list) or not all(isinstance(r, str) for r in required):
            return False, "invalid_evidence_shape"
        covered = {r["authority"] for r in observation.get("per_authority_status", [])
                   if isinstance(r.get("authority"), str) and r.get("role") == "notary" and r.get("fresh") is True and isinstance(r.get("coverage"), list) and all(isinstance(item, str) for item in r["coverage"]) and {"act:", "target:"} <= set(r["coverage"])}
        if mode != "seallink_transparency" or observation["veto_coverage"] != "complete" or not required or not set(required) <= covered:
            return False, "veto_coverage_required"
    return True, "qualified_shape"


def joint_prerequisite_handoff(vectors: dict[str, dict[str, Any]]) -> bytes:
    """Deterministic JSON projection, including inert null/overflow rejection inputs."""
    return (json.dumps({"format": "seallink-joint-interop-v2-prereq/1", "status": "prerequisite_only_not_live_pqc_or_interop",
                        "source_suites": {name: vectors[name]["joint_prerequisites"] for name in ("wire-jcs-and-hashes.json", "constraints-and-schemas.json")}},
                       sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def check_joint_prerequisite_inventory(wire: Any, constraints: Any, errors: list[str]) -> None:
    """Required frozen family/member IDs are independent of the generated projection."""
    def members(value: Any, required: dict[str, type], label: str) -> bool:
        if not isinstance(value, dict) or set(value) != set(required) or any(not isinstance(value[k], kind) for k, kind in required.items()):
            errors.append(f"PR1 prerequisite malformed required shape {label}")
            return False
        return True

    for label, suite in (("wire", wire), ("constraints", constraints)):
        if isinstance(suite, dict) and suite.get("status") != "prerequisite_only_not_live_pqc_or_interop":
            errors.append(f"PR1 prerequisite invalid capability status in {label}")
    if wire is not None:
        if not isinstance(wire, dict) or set(wire) != {"status", "artifact_identity", "name_value", "signing", "actor"}:
            errors.append("PR1 prerequisite required wire families missing or unknown")
        else:
            if not all(isinstance(wire[family], dict) for family in ("artifact_identity", "name_value", "signing", "actor")):
                errors.append("PR1 prerequisite malformed required wire family")
                return
            family_shapes = {
                "artifact_identity": {"id": str, "positive": dict, "negative": dict, "expected_target_sha256": str, "expected_negative_refusal": str},
                "name_value": {"id": str, "nested": dict, "legacy_control": dict, "flat_rejected_design": dict, "expected_bytes": int, "maximum_sequence": int, "expected_maximum_bytes": int, "expected_legacy_schema_refusal": str, "expected_legacy_resolver_refusal": str},
                "signing": {"id": str, "payload": dict, "expected_object_id": str, "expected_signing_digest": str, "contexts": dict, "legacy_context_hex": str, "negative_type": str, "invalid_algorithms": list},
                "actor": {"id": str, "genesis_preimage": dict, "expected_preimage_bytes": int, "expected_actor_id": str, "legacy_alias_raw_hash": str, "mutations": dict},
            }
            valid_shapes = [members(wire[family], shape, family) for family, shape in family_shapes.items()]
            if not all(valid_shapes):
                return
            for label in ("positive", "negative"):
                members(wire["artifact_identity"][label], {"scheme": str, "digest": str}, "artifact_identity." + label)
            signing = wire["signing"]
            members(signing["payload"], {**{k: int if k == "created_at" else str for k in PR1_GENESIS_FIELDS}, "type": str, "controller_epoch": int, "role_policies_sha256": str}, "signing.payload")
            members(wire["actor"]["genesis_preimage"], {k: int if k == "created_at" else str for k in PR1_GENESIS_FIELDS}, "actor.genesis_preimage")
            members(wire["actor"]["mutations"], {k: int if k == "created_at" else str for k in PR1_GENESIS_FIELDS}, "actor.mutations")
            nv = wire["name_value"]
            if members(nv["nested"], {"link": dict, "m": dict}, "name_value.nested"):
                members(nv["nested"]["link"], {"c": str, "ctrl": str, "v": int}, "name_value.nested.link")
                members(nv["nested"]["m"], {"h": str, "s": int}, "name_value.nested.m")
            for label in ("legacy_control", "flat_rejected_design"):
                members(nv[label].get("m"), {"h": str, "s": int}, "name_value." + label + ".m")
            frozen_genesis = {"controller_policy_sha256": "1" * 64, "created_at": 1765756800, "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770", "genesis_nonce": "4" * 64, "network": "namecoin:main", "recovery_policy_sha256": "2" * 64}
            frozen_payload = {**frozen_genesis, "controller_epoch": 1, "role_policies_sha256": "3" * 64, "type": "seallink-controller-record/2"}
            if wire["actor"]["genesis_preimage"] != frozen_genesis or signing["payload"] != frozen_payload:
                errors.append("PR1 prerequisite frozen genesis/signing input changed")
            expected_nested = {"link": {"c": "r", "ctrl": "a" * 64, "v": 2}, "m": {"h": "b" * 64, "s": 1}}
            expected_flat = {"v": 2, "c": "r", "ctrl": "a" * 64, "m": {"h": "b" * 64, "s": 1}}
            expected_v1 = {"link": {"grant": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}, "m": {"h": "b" * 64, "s": 1}}
            if nv["nested"] != expected_nested or nv["flat_rejected_design"] != expected_flat or nv["legacy_control"] != expected_v1 or (nv["expected_bytes"], nv["expected_maximum_bytes"], nv["maximum_sequence"]) != (181, 196, 9007199254740991):
                errors.append("PR1 prerequisite frozen nested/flat/legacy name input changed")
            expected_contexts = {"ml-dsa-65": "7365616c6c696e6b2d76323a6d6c2d6473612d3635", "slh-dsa-sha2-192s": "7365616c6c696e6b2d76323a736c682d6473612d736861322d31393273"}
            if signing["contexts"] != expected_contexts or signing["legacy_context_hex"] != "7365616c6c696e6b2d76313a6d6c2d6473612d3635" or signing["negative_type"] != "seallink-controller-record/1":
                errors.append("PR1 prerequisite frozen context/type separation input changed")
            invalid_contexts = signing["invalid_algorithms"]
            if not all(isinstance(c, dict) and set(c) == {"id", "alg"} and isinstance(c["id"], str) and isinstance(c["alg"], str) for c in invalid_contexts):
                errors.append("PR1 prerequisite malformed invalid algorithm inputs")
            elif len(invalid_contexts) != 7 or {c["id"] for c in invalid_contexts} != {"classical-bip340", "classical-p256", "classical-ed25519", "inactive-p256-hybrid", "inactive-ssh-hybrid", "unknown", "bad-suffix"}:
                errors.append("PR1 prerequisite all inactive algorithm controls required")
            for family, expected_id in (("artifact_identity", "joint-1-artifact"), ("name_value", "joint-2-nested-name"), ("signing", "joint-3-preimage"), ("actor", "joint-4-genesis")):
                if not isinstance(wire[family], dict) or wire[family].get("id") != expected_id:
                    errors.append(f"PR1 prerequisite missing family id {expected_id}")
            if set(wire.get("actor", {}).get("mutations", {})) != PR1_GENESIS_FIELDS:
                errors.append("PR1 prerequisite all six genesis field mutations required")
            if set(wire.get("signing", {}).get("contexts", {})) != {"ml-dsa-65", "slh-dsa-sha2-192s"}:
                errors.append("PR1 prerequisite both frozen contexts required")
    if constraints is not None:
        if not isinstance(constraints, dict) or set(constraints) != {"status", "actor_invalid", "actor_valid_boundaries", "controller_chains", "evidence_policy_shapes", "module_graph"}:
            errors.append("PR1 prerequisite required constraint families missing or unknown")
            return
        invalid_ids = {"joint-4-extra-" + k for k in ("actor_id", "signatures", "prev_ctrl_id", "role_policies_sha256", "unknown")}
        invalid_ids |= {"joint-4-null-" + k for k in PR1_GENESIS_FIELDS}
        invalid_ids |= {"joint-4-missing-" + k for k in PR1_GENESIS_FIELDS}
        invalid_ids |= {"joint-4-" + k for k in ("alias", "empty-recovery", "boolean-created", "zero-created", "overflow-created", "upper-hex", "nondict", "null-unknown", "malformed-hex")}
        expected_ids = {
            "actor_invalid": invalid_ids,
            "actor_valid_boundaries": {"joint-4-created-min", "joint-4-created-max"},
            "controller_chains": {"joint-4-epoch1-rotation", "joint-4-epoch1-missing-prev", "joint-4-epoch1-wrong-prev", "joint-4-epoch1-null-prev", "joint-4-epoch1-rederived-actor", "joint-4-genesis-null-prev", "joint-4-genesis-bool-epoch", "joint-4-genesis-wrong-actor"},
            "evidence_policy_shapes": {"joint-5-direct-publication", "joint-5-direct-veto-required", "joint-5-transparency-complete", "joint-5-direct-fake-complete", "joint-5-direct-fake-checkpoint", "joint-5-transparency-missing-authority", "joint-5-publisher-cannot-veto", "joint-5-stale-authority"},
        }
        for family, ids in expected_ids.items():
            cases = constraints[family]
            if not isinstance(cases, list) or not all(isinstance(c, dict) for c in cases):
                errors.append(f"PR1 prerequisite malformed required family {family}")
                continue
            actual = [c.get("id") for c in cases]
            if not all(isinstance(case_id, str) for case_id in actual):
                errors.append(f"PR1 prerequisite malformed case ID in {family}")
                continue
            if len(actual) != len(ids) or set(actual) != ids:
                errors.append(f"PR1 prerequisite missing/duplicate/unknown case IDs in {family}")
        case_shapes = {
            "actor_invalid": {"id": str, "input": object, "expected_refusal": str},
            "actor_valid_boundaries": {"id": str, "input": dict},
            "controller_chains": {"id": str, "records": list, "expected_refusal": (str, type(None))},
            "evidence_policy_shapes": {"id": str, "observation": dict, "policy": dict, "expected_qualified": bool, "expected_reason": str},
        }
        for family, shape in case_shapes.items():
            if not isinstance(constraints[family], list):
                continue
            for case in constraints[family]:
                if not isinstance(case, dict):
                    continue
                actual_shape = {**shape, **({"expected_actor_id": str} if family == "controller_chains" and case.get("expected_refusal") is None else {})}
                valid = members(case, actual_shape, family)
                if valid and family == "controller_chains" and not all(isinstance(r, dict) for r in case["records"]):
                    errors.append("PR1 prerequisite malformed controller records")
        chains = constraints["controller_chains"]
        if isinstance(chains, list) and all(isinstance(c, dict) and isinstance(c.get("id"), str) for c in chains):
            rotation = next((c for c in chains if c["id"] == "joint-4-epoch1-rotation"), {})
            records = rotation.get("records", [])
            if not isinstance(records, list) or len(records) != 2 or not all(isinstance(r, dict) for r in records) or records[0].get("controller_policy_sha256") != "1" * 64 or records[1].get("controller_policy_sha256") != "5" * 64 or records[1].get("controller_epoch") != 1 or records[1].get("prev_ctrl_id") != "6fde67bfec0010d72d68e6d02ad06895fac9c058e676daadd8eb012844a63c65" or records[1].get("actor_id") != "e020d6cbb94e29d023b2874c0c5a934920a8caaf99f8436abdd02a606dd951d3":
                errors.append("PR1 prerequisite frozen epoch-1 planned rotation changed")
        evidence = constraints["evidence_policy_shapes"]
        if isinstance(evidence, list) and all(isinstance(c, dict) and isinstance(c.get("id"), str) for c in evidence):
            by_id = {c["id"]: c for c in evidence}
            publication = by_id.get("joint-5-direct-publication", {})
            veto = by_id.get("joint-5-direct-veto-required", {})
            observation = publication.get("observation", {})
            if observation != veto.get("observation") or not isinstance(observation, dict) or observation.get("evidence_mode") != "seallink_direct_release" or observation.get("veto_coverage") != "presented_only" or "checkpoint" in observation or "per_authority_status" in observation or publication.get("policy") != {"require_veto_coverage": False} or veto.get("policy") != {"require_veto_coverage": True, "required_veto_authorities": ["id/notary-a"]}:
                errors.append("PR1 prerequisite identical direct observation/opposite policy pair required")
            positive_ids = {"joint-5-direct-publication", "joint-5-transparency-complete"}
            if any(c.get("expected_qualified") is not (c["id"] in positive_ids) for c in evidence):
                errors.append("PR1 prerequisite evidence qualification polarity changed")
        graph_cases = constraints["module_graph"]

        graph_ids = {"joint-module-dag-" + label for label in ("clean", "cycle", "unknown-operation", "indirect-spv", "core-optional", "missing-operation")}
        if not isinstance(graph_cases, list) or len(graph_cases) != len(graph_ids) or not all(isinstance(c, dict) for c in graph_cases) or not all(isinstance(c.get("id"), str) for c in graph_cases) or {c.get("id") for c in graph_cases} != graph_ids:
            errors.append("PR1 prerequisite module graph controls required")
        else:
            allowed_edits = {"append_requires": {"op": str, "module": str, "target": str},
                             "set_operation": {"op": str, "module": str, "operation": str, "targets": list},
                             "remove_operation": {"op": str, "module": str, "operation": str},
                             "add_helper": {"op": str, "target": str}}
            for case in graph_cases:
                if not members(case, {"id": str, "edits": list, "expected_valid": bool, "expected_error": (str, type(None))}, "module_graph"):
                    continue
                for edit in case["edits"]:
                    if not isinstance(edit, dict) or not isinstance(edit.get("op"), str) or edit["op"] not in allowed_edits:
                        errors.append("PR1 prerequisite malformed graph edit")
                    else:
                        if members(edit, allowed_edits[edit["op"]], "module_graph.edit"):
                            if "module" in edit and edit["module"] not in PR1_MODULE_IDS:
                                errors.append("PR1 prerequisite graph edit references unknown source module")
                            if edit["op"] == "remove_operation" and (edit["module"] != "mail-v1" or edit["operation"] != "approve-pii-disclosure"):
                                errors.append("PR1 prerequisite graph removal must target approve-pii-disclosure")
                            if edit["op"] == "set_operation" and not all(isinstance(target, str) for target in edit["targets"]):
                                errors.append("PR1 prerequisite malformed graph operation targets")


class _JointPrerequisiteFailure(Exception):
    """Internal fail-fast control after a recorded semantic mismatch."""


def verify_joint_prerequisite_vectors(vectors: dict[str, dict[str, Any]], errors: list[str], ndjson_rows: list[dict[str, Any]] | None = None, *, fail_fast: bool = False) -> int:
    """Execute frozen independent positive/negative controls, also under --vectors-only."""
    import copy
    inventory_errors = len(errors)
    check_joint_prerequisite_inventory(vectors.get("wire-jcs-and-hashes.json", {}).get("joint_prerequisites") if "wire-jcs-and-hashes.json" in vectors else None,
                                       vectors.get("constraints-and-schemas.json", {}).get("joint_prerequisites") if "constraints-and-schemas.json" in vectors else None, errors)
    if len(errors) != inventory_errors:
        return 0
    checks = 0
    suite_name = "wire-jcs-and-hashes.json"

    def expect(claim: str, actual: Any, expected: Any) -> None:
        nonlocal checks
        checks += 1
        if actual != expected:
            errors.append(f"PR1 prerequisite {claim}: expected {expected!r}, got {actual!r}")
        code = actual if isinstance(actual, str) else (actual[1] if isinstance(actual, tuple) and len(actual) == 2 and actual[0] is None else None)
        refusal = code if isinstance(code, str) and code.startswith(("WIRE_", "NAME_")) else None
        row_id = re.sub(r"[^a-zA-Z0-9._-]+", "-", claim).strip("-")
        _emit_ndjson_row(ndjson_rows, suite_name, "joint_prerequisites#" + row_id, actual == expected, "REFUSE" if refusal else ("PASS" if actual == expected else "FAIL"), refusal)
        if fail_fast and actual != expected:
            raise _JointPrerequisiteFailure(claim)

    def actor_result(value: Any) -> tuple[str | None, str | None]:
        try:
            return sl.derive_actor_id_v2(value), None
        except ValueError as exc:
            return None, str(exc)

    if "wire-jcs-and-hashes.json" in vectors:
        v = vectors["wire-jcs-and-hashes.json"].get("joint_prerequisites")
        if not isinstance(v, dict):
            errors.append("PR1 prerequisite wire suite missing joint_prerequisites")
            return checks
        # Joint 1: the actual legacy ArtifactIdentity schema accepts SHA256 and refuses SHA512.
        art = v["artifact_identity"]
        expect("joint-1 artifact schema", sv.validate_against_schema("schemas/log.schema.json#/$defs/ArtifactIdentity", art["positive"]), None)
        expect("joint-1 artifact target", sl.artifact_target_id(art["positive"]), art["expected_target_sha256"])
        expect("joint-1 sha512 refusal", sv.validate_against_schema("schemas/log.schema.json#/$defs/ArtifactIdentity", art["negative"]), art["expected_negative_refusal"])
        # Joint 2: valid v1 and flat-v2 leak controls share the real name-history/resolver path.
        nv = v["name_value"]
        expect("joint-2 bytes", len(sl.jcs_encode(nv["nested"])), nv["expected_bytes"])
        maximum = copy.deepcopy(nv["nested"])
        maximum["m"]["s"] = nv["maximum_sequence"]
        expect("joint-2 max bytes", len(sl.jcs_encode(maximum)), nv["expected_maximum_bytes"])
        expect("joint-2 name budget", len(sl.jcs_encode(maximum)) <= 520, True)
        owner = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("pr1-name-owner"))}
        control = nv["legacy_control"]
        expect("joint-2 control bytes", len(sl.jcs_encode(control)), 168)
        expect("joint-2 flat bytes", len(sl.jcs_encode(nv["flat_rejected_design"])), 172)
        flat_max = copy.deepcopy(nv["flat_rejected_design"])
        flat_max["m"]["s"] = nv["maximum_sequence"]
        expect("joint-2 flat max bytes", len(sl.jcs_encode(flat_max)), 187)
        for label, value, schema_expected, resolver_expected in (
            ("v1-control", control, None, None),
            ("flat-v2-leak", nv["flat_rejected_design"], None, None),
            ("nested-v2", nv["nested"], nv["expected_legacy_schema_refusal"], nv["expected_legacy_resolver_refusal"]),
        ):
            expect("joint-2 " + label + " schema", sv.validate_against_schema("schemas/name-value.schema.json", value), schema_expected)
            chain = {"network": "main", "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770", "tip_height": 750000, "tip_hash": "e" * 64, "now": 1765756800, "blocks": {}, "txs": {}, "names": {"id/pr1": sv.make_name_history("id/pr1", {"txid": "f" * 64, "vout": 0}, owner, value)}}
            rm.sync_chain_tip(chain)
            rm.normalize_chain_fixture(chain)
            resolved, code = sv.Tier1Verifier(require_jsonschema=True).resolve_name("id/pr1", sv.ChainView(chain))
            expect("joint-2 " + label + " resolver", code, resolver_expected)
            expect("joint-2 " + label + " resolution", resolved is not None, resolver_expected is None)
        # Joint 3: independent pinned digest/context bytes; vary tag and payload type separately.
        signing = v["signing"]
        payload = signing["payload"]
        digest = sl.h_tag512(payload["type"], sl.jcs_encode(payload))
        expect("joint-3 object ID", sl.object_id(payload), signing["expected_object_id"])
        expect("joint-3 signing digest", digest.hex(), signing["expected_signing_digest"])
        changed = {**payload, "type": signing["negative_type"]}
        expect("joint-3 changed payload type", sl.h_tag512(changed["type"], sl.jcs_encode(changed)) != digest, True)
        expect("joint-3 changed tag only", sl.h_tag512(signing["negative_type"], sl.jcs_encode(payload)) != digest, True)
        contexts = []
        for alg, expected in sorted(signing["contexts"].items()):
            context = sl.seallink_v2_fips_context(alg)
            contexts.append(context)
            expect("joint-3 context " + alg, context.hex(), expected)
            expect("joint-3 profile separation " + alg, context.hex() != signing["legacy_context_hex"], True)
            expect("joint-3 context-independent digest " + alg, sl.h_tag512(payload["type"], sl.jcs_encode(payload)), digest)
        expect("joint-3 algorithm separation", len(set(contexts)), 2)
        for bad in signing["invalid_algorithms"]:
            try:
                sl.seallink_v2_fips_context(bad["alg"])
                got = None
            except ValueError as exc:
                got = str(exc)
            expect("joint-3-inactive-" + bad["id"], got, "WIRE_VALUE")
        # Joint 4: projection excludes mutable metadata; six raw hash changes and alias refusal are independent.
        actor = v["actor"]
        preimage = actor["genesis_preimage"]
        expect("joint-4 preimage bytes", len(sl.jcs_encode(preimage)), actor["expected_preimage_bytes"])
        expect("joint-4 actor", actor_result(preimage), (actor["expected_actor_id"], None))
        for metadata in ({"role_policies_sha256": "9" * 64}, {"controller_epoch": 2}):
            projected = {k: {**payload, **metadata}[k] for k in PR1_GENESIS_FIELDS}
            expect("joint-4 projection " + next(iter(metadata)), actor_result(projected), (actor["expected_actor_id"], None))
        for field, value in sorted(actor["mutations"].items()):
            mutated = {**preimage, field: value}
            raw = sl.tagged_hash("seallink-actor-id/2", sl.jcs_encode(mutated)).hex()
            expect("joint-4 changed " + field, raw != actor["expected_actor_id"], True)
            if field == "network":
                expect("joint-4 alias raw hash", raw, actor["legacy_alias_raw_hash"])
                expect("joint-4 alias refusal", actor_result(mutated), (None, "WIRE_VALUE"))
            else:
                expect("joint-4 valid changed " + field, actor_result(mutated), (raw, None))
    if "constraints-and-schemas.json" in vectors:
        suite_name = "constraints-and-schemas.json"
        v = vectors["constraints-and-schemas.json"].get("joint_prerequisites")
        if not isinstance(v, dict):
            errors.append("PR1 prerequisite constraint suite missing joint_prerequisites")
            return checks
        for case in v["actor_invalid"]:
            expect(case["id"], actor_result(case["input"]), (None, case["expected_refusal"]))
        # Independent boundary hashes use literal canonical JSON and hashlib, not the helper/tagged_hash.
        for case in v["actor_valid_boundaries"]:
            encoded = json.dumps(case["input"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            tag = hashlib.sha256(b"seallink-actor-id/2").digest()
            expected = hashlib.sha256(tag + tag + encoded).hexdigest()
            expect(case["id"], actor_result(case["input"]), (expected, None))
        # A supplied sequence distinguishes genesis from another record in epoch 1.
        for case in v["controller_chains"]:
            expect(case["id"], prerequisite_controller_chain(case["records"]), (case.get("expected_actor_id"), case["expected_refusal"]))
        for case in v["evidence_policy_shapes"]:
            before = copy.deepcopy(case)
            expect(case["id"], prerequisite_evidence_policy_shape(case["observation"], case["policy"]), (case["expected_qualified"], case["expected_reason"]))
            expect(case["id"] + " no mutation", case, before)
        graph_document = load_json(ROOT / "registry" / "modules.json", errors)
        baseline_errors: list[str] = []
        check_module_graph(graph_document, baseline_errors)
        if baseline_errors:
            errors.extend(baseline_errors)
            return checks
        for case in v["module_graph"]:
            mutant = copy.deepcopy(graph_document)
            nodes = {n["id"]: n for n in mutant["modules"]}
            for edit in case["edits"]:
                op = edit["op"]
                if op == "append_requires":
                    nodes[edit["module"]]["requires"].append(edit["target"])
                elif op == "set_operation":
                    nodes[edit["module"]]["operation_requires"][edit["operation"]] = edit["targets"]
                elif op == "remove_operation":
                    del nodes[edit["module"]]["operation_requires"][edit["operation"]]
                elif op == "add_helper":
                    mutant["modules"].append({"id": "pr1-helper", "kind": "product_module", "status": "proposed", "runtime_status": "unimplemented", "requires": [edit["target"]], "operation_requires": {}, "owned_object_types": [], "disabled_refusal": "ACTION_UNSUPPORTED", "disabled_journal_mutation": False})
                else:
                    errors.append(f"PR1 prerequisite unknown graph edit {op!r}")
            graph_errors: list[str] = []
            check_module_graph(mutant, graph_errors)
            targeted = case["expected_error"] is None or any(case["expected_error"] in error for error in graph_errors)
            expect(case["id"], (not graph_errors, targeted), (case["expected_valid"], True))
    return checks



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


def find_type_consts(node: Any, doc: dict[str, Any], seen: set[str] | None = None,
                     documents: dict[str, Any] | None = None) -> set[str]:
    found: set[str] = set()
    if seen is None:
        seen = set()
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and "#/" in ref:
            path, ptr = ref.split("#", 1)
            source = (documents or {}).get(path) if path else doc
            key = str((source or {}).get("$id")) + "#" + ptr
            if source is not None and key not in seen:
                seen.add(key)
                found |= find_type_consts(resolve_node(source, "#" + ptr), source, seen, documents)
        props = node.get("properties", {})
        if "type" in props and isinstance(props["type"], dict) and "const" in props["type"]:
            found.add(props["type"]["const"])
        if "payload" in props:
            found |= find_type_consts(props["payload"], doc, seen, documents)
        for k in ("oneOf", "anyOf", "allOf"):
            for sub in node.get(k, []):
                found |= find_type_consts(sub, doc, seen, documents)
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


def _emit_ndjson_row(
    ndjson_rows: list[dict[str, Any]] | None,
    suite: str,
    cid: str,
    ok: bool,
    verdict: str,
    refusal_code: str | None = None,
) -> None:
    if ndjson_rows is None:
        return
    ndjson_rows.append({
        "id": str(cid),
        "ok": bool(ok),
        "refusal_code": str(refusal_code) if refusal_code else "",
        "suite": str(suite),
        "verdict": str(verdict),
    })


def execute_traces_and_matrix(
    vectors: dict[str, dict[str, Any]],
    registered_codes: set[str],
    require_jsonschema: bool,
    errors: list[str],
    *,
    fail_fast: bool = False,
    include_mutation_tests: bool = True,
    ndjson_rows: list[dict[str, Any]] | None = None,
    single_suite_mode: bool = False,
) -> tuple[int, int, int]:
    """Execute ALL traces (trace-01..04), ALL 95/95 refusal-coverage-matrix cases,
    ALL security-conformance cases, and (unless vectors-only) 10 live verifier-mutation tests via Tier1Verifier.
    """
    exec_checks = 0
    covered_refusals: set[str] = set()

    # --- Execute trace-01-mail-offline-revoke.json ---
    if "trace-01-mail-offline-revoke.json" in vectors:
        t1 = vectors["trace-01-mail-offline-revoke.json"]
        v = sv.Tier1Verifier(require_jsonschema=require_jsonschema)
        ch = sv.ChainView(t1["initial_chain_state"])
        jr = sv.FencedJournal.from_dict(t1["initial_journal_state"], default_chain_scope=(v.pinned_network, v.pinned_genesis))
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

        for st_idx_1, st in enumerate(t1["steps"], 1):
            err_before_t1 = len(errors)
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
                _emit_ndjson_row(ndjson_rows, "trace-01-mail-offline-revoke.json", f"trace-01#step-{st_idx_1}", len(errors) == err_before_t1, res.verdict, res.refusal_code)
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
                _emit_ndjson_row(ndjson_rows, "trace-01-mail-offline-revoke.json", f"trace-01#step-{st_idx_1}", len(errors) == err_before_t1, "REFUSE" if serr else "ADMIT", serr)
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
            **(
                {"guardian_assent_anchors": t2["guardian_assent_anchors"]}
                if isinstance(t2.get("guardian_assent_anchors"), dict)
                else {}
            ),
            "roster_records": [t2["roster_transition"]["roster_record"]["object"]],
            "initial_guardian_disclosures": {"1": t2["initial_guardian_1_disclosure"]},
            "opened_majority_unix": t2["majority_disclosure"]["majority_obj"]["majority_unix"],
            "majority_salt_hex": t2["majority_disclosure"]["salt_hex"],
        }
        contract_obj = t2["contract"]["object"]
        t2_step_n = 0
        for av in t2["assent_verdicts"]:
            t2_step_n += 1
            err_b2 = len(errors)
            res = v.verify_assent(av["assent"]["object"], contract_obj, origin_bundle, ch)
            if res.verdict != av["expected_verdict"] or res.refusal_code != av.get("expected_refusal"):
                errors.append(f"trace-02 '{av['id']}': expected ({av['expected_verdict']}, {av.get('expected_refusal')}), got ({res.verdict}, {res.refusal_code})")
            elif av["expected_verdict"] == "ADMIT":
                if res.details.get("verified_slots") != av.get("verified_slots") or res.details.get("verified_revision") != av.get("verified_revision") or res.details.get("derived_event_class") != av.get("derived_event_class"):
                    errors.append(f"trace-02 '{av['id']}': details mismatch {res.details}")
            if res.refusal_code:
                covered_refusals.add(res.refusal_code)
            _emit_ndjson_row(ndjson_rows, "trace-02-guardian-succession-assent.json", f"trace-02#step-{t2_step_n}", len(errors) == err_b2, res.verdict, res.refusal_code)
            exec_checks += 1

        # Execute co-tenant same-role party_id contract coverage check
        ct = t2["co_tenant_same_role_contract"]
        t2_step_n += 1
        err_b2 = len(errors)
        res_ct = v.verify_contract_assents(
            ct["contract"]["object"],
            [a["object"] for a in ct["assents"]],
            None,
            ch,
        )
        if res_ct.verdict != ct["expected_verdict"] or res_ct.details.get("covered_party_ids") != ct["expected_covered_party_ids"]:
            errors.append(f"trace-02 co_tenant_same_role_contract failed: got {(res_ct.verdict, res_ct.refusal_code, res_ct.details)}")
        _emit_ndjson_row(ndjson_rows, "trace-02-guardian-succession-assent.json", f"trace-02#step-{t2_step_n}", len(errors) == err_b2, res_ct.verdict, res_ct.refusal_code)
        exec_checks += 1

        # Execute BOTH positive name_recovery continuation branches!
        nr = t2["name_recovery_positive_traces"]
        b2_obj = nr["candidate_b2"]["object"]
        b3_obj = nr["candidate_b3"]["object"]
        ba = nr["branch_a_timely_0x10_cancel_restores_b1"]
        ob_a = {**origin_bundle, "recovery_bindings": [b2_obj]}
        t2_step_n += 1
        err_b2 = len(errors)
        st_a, err_a = v.verify_origin_and_status(ob_a, sv.ChainView(ba["chain_state"]))
        verdict_a = "REFUSE" if err_a else ("ADMIT_WARD" if (st_a and st_a.get("capacity") == "ward") else "ADMIT_AUTONOMOUS")
        if err_a is not None or st_a is None or sl.object_id(st_a["binding"]) != ba["expected_active_binding_id"]:
            errors.append(f"trace-02 recovery branch A restore B1 failed: got {(st_a, err_a)}")
        elif "expected_verdict" in ba and verdict_a != ba["expected_verdict"]:
            errors.append(f"trace-02 recovery branch A verdict mismatch: expected {ba['expected_verdict']}, got {verdict_a}")
        elif st_a["active_recovery_seal"]["txid"] != ba["expected_active_recovery_seal"]["txid"] or st_a["active_recovery_seal"]["vout"] != ba["expected_active_recovery_seal"]["vout"]:
            errors.append(f"trace-02 recovery branch A next_recovery_seal mismatch: {st_a['active_recovery_seal']}")
        _emit_ndjson_row(ndjson_rows, "trace-02-guardian-succession-assent.json", f"trace-02#step-{t2_step_n}", len(errors) == err_b2, verdict_a, err_a)
        t2_step_n += 1
        err_b2 = len(errors)
        _, err_a_b2 = v.verify_origin_and_status(ob_a, sv.ChainView(ba["chain_state"]), assert_binding_id=sl.object_id(b2_obj))
        if err_a_b2 != ba["expected_cancelled_b2_refusal"]:
            errors.append(f"trace-02 recovery branch A cancelled B2 check failed: got {err_a_b2}")
        _emit_ndjson_row(ndjson_rows, "trace-02-guardian-succession-assent.json", f"trace-02#step-{t2_step_n}", len(errors) == err_b2, "REFUSE" if err_a_b2 else "ADMIT", err_a_b2)
        exec_checks += 2

        bb = nr["branch_b_post_delay_recovery_promotes_b3"]
        ob_b = {**origin_bundle, "recovery_bindings": [b2_obj, b3_obj]}
        t2_step_n += 1
        err_b2 = len(errors)
        st_b, err_b = v.verify_origin_and_status(ob_b, sv.ChainView(bb["chain_state"]))
        verdict_b = "REFUSE" if err_b else ("ADMIT_WARD" if (st_b and st_b.get("capacity") == "ward") else "ADMIT_AUTONOMOUS")
        if err_b is not None or st_b is None or sl.object_id(st_b["binding"]) != bb["expected_active_binding_id"]:
            errors.append(f"trace-02 recovery branch B promote B3 failed: got {(st_b, err_b)}")
        elif "expected_verdict" in bb and verdict_b != bb["expected_verdict"]:
            errors.append(f"trace-02 recovery branch B verdict mismatch: expected {bb['expected_verdict']}, got {verdict_b}")
        elif st_b["active_recovery_seal"]["txid"] != bb["expected_active_recovery_seal"]["txid"] or st_b["active_recovery_seal"]["vout"] != bb["expected_active_recovery_seal"]["vout"]:
            errors.append(f"trace-02 recovery branch B next_recovery_seal mismatch: {st_b['active_recovery_seal']}")
        _emit_ndjson_row(ndjson_rows, "trace-02-guardian-succession-assent.json", f"trace-02#step-{t2_step_n}", len(errors) == err_b2, verdict_b, err_b)
        t2_step_n += 1
        err_b2 = len(errors)
        _, err_b_old = v.verify_origin_and_status(ob_b, sv.ChainView(bb["chain_state"]), assert_binding_id=sl.object_id(t2["name_binding"]["object"]))
        if err_b_old != bb["expected_superseded_b1_refusal"]:
            errors.append(f"trace-02 recovery branch B superseded B1 check failed: got {err_b_old}")
        _emit_ndjson_row(ndjson_rows, "trace-02-guardian-succession-assent.json", f"trace-02#step-{t2_step_n}", len(errors) == err_b2, "REFUSE" if err_b_old else "ADMIT", err_b_old)
        exec_checks += 2

    # --- Execute trace-03-delegation-pool-single-use.json ---
    if "trace-03-delegation-pool-single-use.json" in vectors:
        t3 = vectors["trace-03-delegation-pool-single-use.json"]
        v = sv.Tier1Verifier(require_jsonschema=require_jsonschema)
        ch_a = sv.ChainView(t3["initial_chain_state"])
        jr_a = sv.FencedJournal.from_dict({"journal_id": t3["station_a_journal_id"]}, default_chain_scope=(v.pinned_network, v.pinned_genesis))
        exec_a = t3["station_a_config"]
        c1t = t3["child_1_trace"]
        bundle_c1 = {"grants": [t3["parent_grant"]["object"], t3["child_1_single_use"]["object"]]}
        use_txid = c1t["use_txid_wrapper"]
        inv1 = c1t["invocation"]["object"]
        actual_usage = c1t.get("actual_quota_usage")
        raw_inp_c1 = bytes.fromhex(c1t["raw_input_hex"]) if "raw_input_hex" in c1t else None

        # Step A: mempool unconfirmed
        err_b3 = len(errors)
        ra = v.verify_invocation(inv1, bundle_c1, ch_a, jr_a, exec_a, use_txid=use_txid, actual_quota_usage=actual_usage, raw_input_bytes=raw_inp_c1)
        if ra.verdict != c1t["step_a_mempool_unconfirmed"]["expected_verdict"] or ra.refusal_code != c1t["step_a_mempool_unconfirmed"]["expected_refusal"]:
            errors.append(f"trace-03 step_a failed: got {(ra.verdict, ra.refusal_code)}")
        _emit_ndjson_row(ndjson_rows, "trace-03-delegation-pool-single-use.json", "trace-03#step-1", len(errors) == err_b3, ra.verdict, ra.refusal_code)
        exec_checks += 1

        ch_a.apply_patch(t3["confirm_use_tx_patch"])

        # Step B: crash-in-effect-window (4 dual-account reservations) + witness-verified replay_persisted_entries restart!
        err_b3 = len(errors)
        jr_crash = sv.FencedJournal.from_dict({"journal_id": t3["station_a_crash_journal_id"]}, default_chain_scope=(v.pinned_network, v.pinned_genesis))
        rb1 = v.verify_invocation(inv1, bundle_c1, ch_a, jr_crash, exec_a, use_txid=use_txid, simulate_crash_before_settlement=True, actual_quota_usage=actual_usage, raw_input_bytes=raw_inp_c1)
        jr_restarted = sv.FencedJournal.replay_persisted_entries(
            t3["station_a_crash_journal_id"],
            [w["entry"] for w in rb1.journal_writes],
            chain_scope=(t3["initial_chain_state"]["network"], t3["initial_chain_state"]["genesis"]),
            witness_pos=jr_crash.pos,
            witness_commitment=jr_crash.commitment,
        )
        rb2 = v.verify_invocation(inv1, bundle_c1, ch_a, jr_restarted, exec_a, use_txid=use_txid, actual_quota_usage=actual_usage, raw_input_bytes=raw_inp_c1)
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
        _emit_ndjson_row(ndjson_rows, "trace-03-delegation-pool-single-use.json", "trace-03#step-2", len(errors) == err_b3, rb2.verdict, rb2.refusal_code)
        exec_checks += 2

        # Step C: confirmed execution -> ADMIT + exact 10-entry dual-account multi-quota journal chain + exact settled balances!
        err_b3 = len(errors)
        exp_c = c1t["step_c_confirmed_execute"]
        rc = v.verify_invocation(inv1, bundle_c1, ch_a, jr_a, exec_a, use_txid=use_txid, receipt_env_for_cache=exp_c["receipt"]["object"], actual_quota_usage=actual_usage, raw_input_bytes=raw_inp_c1)
        if rc.verdict != exp_c["expected_verdict"] or len(rc.journal_writes) != len(exp_c["journal_chain"]) or jr_a.unsettled_reservations:
            errors.append(f"trace-03 step_c failed: got {(rc.verdict, rc.refusal_code, len(rc.journal_writes), len(jr_a.unsettled_reservations))}")
        else:
            for idx, (got_jw, exp_jw) in enumerate(zip(rc.journal_writes, exp_c["journal_chain"])):
                _assert_journal_write(got_jw, exp_jw, f"trace-03/step_c[{idx}]", errors)
            exp_bals = exp_c["expected_settled_balances"]
            exp_bal_keys: set[Any] = set()
            if isinstance(exp_bals, list):
                for b_item in exp_bals:
                    qk_norm = sv._normalize_qkey(b_item["quota_key"])
                    exp_bal_keys.add((b_item["account"], qk_norm, b_item["bucket_id"]))
                    got_bal = jr_a.quotas_used.get((b_item["account"], qk_norm, b_item["bucket_id"]))
                    if got_bal != b_item["used"]:
                        errors.append(f"trace-03 step_c balance {b_item['account']}|{qk_norm}: expected {b_item['used']}, got {got_bal}")
            else:
                for bal_k, exp_bal in exp_bals.items():
                    sc, qk = bal_k.split("|", 1)
                    exp_bal_keys.add((sc, sv._normalize_qkey(qk), "term"))
                    got_bal = jr_a.quotas_used.get((sc, sv._normalize_qkey(qk), "term"))
                    if got_bal != exp_bal:
                        errors.append(f"trace-03 step_c balance {bal_k}: expected {exp_bal}, got {got_bal}")
            # The expected balances are the complete set: no other quota bucket may be debited.
            extra_bal_keys = set(jr_a.quotas_used) - exp_bal_keys
            if extra_bal_keys:
                errors.append(f"trace-03 step_c unexpected quota buckets: {sorted(map(str, extra_bal_keys))}")
        _emit_ndjson_row(ndjson_rows, "trace-03-delegation-pool-single-use.json", "trace-03#step-3", len(errors) == err_b3, rc.verdict, rc.refusal_code)
        exec_checks += 1

        # Step D: unauthenticated forged replay -> WIRE_SIGNATURE
        err_b3 = len(errors)
        exp_d = c1t["step_d_unauthenticated_replay_rejected"]
        rd = v.verify_invocation(exp_d["invocation"]["object"], bundle_c1, ch_a, jr_a, exec_a, use_txid=use_txid, raw_input_bytes=raw_inp_c1)
        if rd.verdict != exp_d["expected_verdict"] or rd.refusal_code != exp_d["expected_refusal"]:
            errors.append(f"trace-03 step_d forged replay failed: got {(rd.verdict, rd.refusal_code)}")
        _emit_ndjson_row(ndjson_rows, "trace-03-delegation-pool-single-use.json", "trace-03#step-4", len(errors) == err_b3, rd.verdict, rd.refusal_code)
        exec_checks += 1

        # Step E: authenticated replay same invocation_id -> cached receipt
        err_b3 = len(errors)
        exp_e = c1t["step_e_authenticated_replay_same_invocation_id"]
        re_res = v.verify_invocation(inv1, bundle_c1, ch_a, jr_a, exec_a, use_txid=use_txid, raw_input_bytes=raw_inp_c1)
        if re_res.verdict != exp_e["expected_verdict"] or re_res.cached_receipt_content_addr != exp_e["cached_receipt_content_addr"] or re_res.journal_writes:
            errors.append(f"trace-03 step_e cached replay failed: got {(re_res.verdict, re_res.cached_receipt_content_addr)}")
        _emit_ndjson_row(ndjson_rows, "trace-03-delegation-pool-single-use.json", "trace-03#step-5", len(errors) == err_b3, re_res.verdict, re_res.refusal_code)
        exec_checks += 1

        # Step F: new nonce replay -> INVOKE_REPLAY
        err_b3 = len(errors)
        exp_f = c1t["step_f_new_nonce_replay"]
        if "chain_patch" in exp_f:
            ch_a.apply_patch(exp_f["chain_patch"])
        rf = v.verify_invocation(exp_f["invocation"]["object"], bundle_c1, ch_a, jr_a, exec_a, use_txid=use_txid, raw_input_bytes=raw_inp_c1)
        if rf.verdict != exp_f["expected_verdict"] or rf.refusal_code != exp_f["expected_refusal"]:
            errors.append(f"trace-03 step_f new nonce replay failed: got {(rf.verdict, rf.refusal_code)}")
        _emit_ndjson_row(ndjson_rows, "trace-03-delegation-pool-single-use.json", "trace-03#step-6", len(errors) == err_b3, rf.verdict, rf.refusal_code)
        exec_checks += 1

        # Atomic multi-quota rollback check
        err_b3 = len(errors)
        rb_case = t3["atomic_quota_rollback"]
        raw_inp_rb = bytes.fromhex(rb_case["raw_input_hex"]) if "raw_input_hex" in rb_case else None
        jr_rb = sv.FencedJournal.from_dict({"journal_id": t3["station_a_rollback_journal_id"]}, default_chain_scope=(v.pinned_network, v.pinned_genesis))
        r_rb = v.verify_invocation(
            rb_case["invocation"]["object"],
            {"grants": [t3["parent_grant"]["object"], rb_case["grant"]["object"]]},
            sv.ChainView(t3["initial_chain_state"]),
            jr_rb,
            exec_a,
            raw_input_bytes=raw_inp_rb,
        )
        if (
            r_rb.verdict != rb_case["expected_verdict"]
            or r_rb.refusal_code != rb_case["expected_refusal"]
            or len(r_rb.journal_writes) != rb_case["expected_journal_writes"]
            or bool(jr_rb.quotas_used)
        ):
            errors.append(f"trace-03 atomic_quota_rollback failed: got {(r_rb.verdict, r_rb.refusal_code, len(r_rb.journal_writes), jr_rb.quotas_used)}")
        _emit_ndjson_row(ndjson_rows, "trace-03-delegation-pool-single-use.json", "trace-03#step-7", len(errors) == err_b3, r_rb.verdict, r_rb.refusal_code)
        exec_checks += 1

        # Child 2 issuer branch-1 revocation -> SEAL_SPENT then GRANT_CLOSED
        c2 = t3["child_2_issuer_revocation"]
        raw_inp_c2 = bytes.fromhex(c2["raw_input_hex"]) if "raw_input_hex" in c2 else None
        ch_b = sv.ChainView(t3["initial_chain_state"])
        jr_b = sv.FencedJournal.from_dict({"journal_id": t3["station_b_journal_id"]}, default_chain_scope=(v.pinned_network, v.pinned_genesis))
        bundle_c2 = {"grants": [t3["parent_grant"]["object"], c2["grant"]["object"]]}
        err_b3a = len(errors)
        r2a = v.verify_invocation(c2["first_invocation"]["object"], bundle_c2, ch_b, jr_b, t3["station_b_config"], raw_input_bytes=raw_inp_c2)
        if r2a.refusal_code != c2["first_observation_refusal"]:
            errors.append(f"trace-03 child_2 first revocation failed: got {r2a.refusal_code}")
        else:
            _assert_journal_write(r2a.journal_writes[0], c2["closure_journal_write"], "trace-03/child_2_closure", errors)
        _emit_ndjson_row(ndjson_rows, "trace-03-delegation-pool-single-use.json", "trace-03#step-8", len(errors) == err_b3a, r2a.verdict, r2a.refusal_code)
        err_b3b = len(errors)
        r2b = v.verify_invocation(c2["subsequent_invocation"]["object"], bundle_c2, ch_b, jr_b, t3["station_b_config"], raw_input_bytes=raw_inp_c2)
        if r2b.refusal_code != c2["subsequent_request_refusal"]:
            errors.append(f"trace-03 child_2 subsequent revocation failed: got {r2b.refusal_code}")
        _emit_ndjson_row(ndjson_rows, "trace-03-delegation-pool-single-use.json", "trace-03#step-9", len(errors) == err_b3b, r2b.verdict, r2b.refusal_code)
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
        jr = sv.FencedJournal.from_dict(t4["initial_journal_state"], default_chain_scope=(v.pinned_network, v.pinned_genesis))
        exec_cfg = t4["executor_config"]
        raw_msg = t4["raw_message_utf8"].encode("utf-8")
        origin_bundle = {
            "origin": t4["origin"]["object"],
            "origin_anchor_txid": t4["origin_anchor_txid"],
            "name_binding": t4["name_binding"]["object"],
            "name_binding_txid": t4["name_binding_txid"],
            "guardian_records": [g["object"] for g in t4["guardian_records"]],
            "guardian_assents": [ga["object"] for ga in t4["guardian_assents"]],
            **(
                {"guardian_assent_anchors": t4["guardian_assent_anchors"]}
                if isinstance(t4.get("guardian_assent_anchors"), dict)
                else {}
            ),
            "roster_records": [],
            "initial_guardian_disclosures": t4["initial_guardian_disclosures"],
        }
        for st_idx_4, st in enumerate(t4["steps"], 1):
            err_b4 = len(errors)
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
            _emit_ndjson_row(ndjson_rows, "trace-04-agent-guardian-intake.json", f"trace-04#step-{st_idx_4}", len(errors) == err_b4, res.verdict, res.refusal_code)
            exec_checks += 1

    # --- Execute refusal-coverage-matrix.json (MUST cover 100% = 95/95 refusal codes, all tagged with module!) ---
    valid_modules = {"core", "bearer-sessions", "service-migration", "federated-screening", "artifact-notarization", "webauthn-fido2"}
    if fail_fast and errors:
        return exec_checks, len(covered_refusals), 0
    if "refusal-coverage-matrix.json" not in vectors:
        if not single_suite_mode:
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
            ok_m = got == case["expected_refusal"]
            _emit_ndjson_row(ndjson_rows, "refusal-coverage-matrix.json", case["code"], ok_m, "REFUSE" if got else "ADMIT", got)
            if not ok_m:
                errors.append(f"refusal-coverage-matrix '{case['code']}': expected {case['expected_refusal']}, verifier computed {got!r}")
                if fail_fast:
                    return exec_checks, len(covered_refusals), 0
            else:
                covered_refusals.add(got)
            exec_checks += 1

    # --- Execute all S=3 sharded security-conformance-*.json suites (all adversarial false-admit & interop cases, all tagged with module!) ---
    mutations_killed = 0
    seen_sec_ids: set[str] = set()
    all_sec_cases_merged: list[dict[str, Any]] = []
    for sh_name in sec.SECURITY_SHARD_NAMES:
        if sh_name not in vectors:
            if not single_suite_mode:
                errors.append(f"Missing vectors/{sh_name}")
            continue
        ss = vectors[sh_name]
        sh_cases = ss.get("cases", [])
        all_sec_cases_merged.extend(sh_cases)
        for case in sh_cases:
            cid = case["id"]
            if case.get("module") not in valid_modules:
                errors.append(f"{sh_name} '{cid}': missing or invalid module tag {case.get('module')!r}")
            if cid in seen_sec_ids:
                errors.append(f"Duplicate security-conformance case id across shards: '{cid}'")
            seen_sec_ids.add(cid)
            if "trusted_origin_issuers" in case.get("inputs", {}):
                errors.append(f"{sh_name} '{cid}': legacy bare trusted_origin_issuers MUST NOT be published")
            run_case = case
            if case.get("module") == "core" and "enabled_modules" not in case.get("inputs", {}):
                run_case = {**case, "inputs": {**case["inputs"], "enabled_modules": ["core"]}}
            got_v, got_c = sec.execute_security_case(run_case, require_jsonschema=require_jsonschema)
            ok_s = (got_v, got_c) == (case["expected_verdict"], case.get("expected_refusal"))
            _emit_ndjson_row(ndjson_rows, sh_name, cid, ok_s, got_v, got_c)
            if not ok_s:
                errors.append(f"{sh_name} '{cid}': expected {(case['expected_verdict'], case.get('expected_refusal'))}, got {(got_v, got_c)}")
                if fail_fast:
                    return exec_checks, len(covered_refusals), 0
            exec_checks += 1
    # D20-DEC-10: Skip Python-only monkeypatch run_verifier_mutation_tests under --vectors-only!
    if include_mutation_tests and all_sec_cases_merged and "refusal-coverage-matrix.json" in vectors:
        mutations_killed, mut_errs = sec.run_verifier_mutation_tests(
            {"cases": all_sec_cases_merged}, vectors["refusal-coverage-matrix.json"], require_jsonschema=require_jsonschema
        )
        errors.extend(mut_errs)

    if not single_suite_mode:
        missing_exec = sorted(registered_codes - covered_refusals)
        if missing_exec:
            errors.append(f"Incomplete executable refusal coverage ({len(covered_refusals)}/{len(registered_codes)}): missing {', '.join(missing_exec)}")

    return exec_checks, len(covered_refusals), mutations_killed


def _compile_predicate_rule(expr: str) -> Any:
    """Compile the restricted expression grammar of the seven registry predicates."""
    tree = ast.parse(expr, mode="eval")
    for node in ast.walk(tree):
        if not isinstance(node, (
            ast.Expression, ast.Name, ast.Load, ast.Store, ast.Constant, ast.Tuple, ast.BoolOp,
            ast.And, ast.Or, ast.Not, ast.UnaryOp, ast.Compare, ast.Eq, ast.LtE, ast.In,
            ast.NotIn, ast.Call, ast.Attribute, ast.GeneratorExp, ast.comprehension,
        )):
            raise ValueError(f"unsupported rule syntax {type(node).__name__}")
        if isinstance(node, ast.Attribute) and node.attr not in {
            "op", "operand", "min", "max", "isdisjoint", "startswith", "endswith", "encode", "hex"
        }:
            raise ValueError("unsupported registry attribute")
        if isinstance(node, ast.Name) and node.id not in {
            "operand", "arg", "child", "parent", "arg_type", "v", "min", "max", "SHA256",
            "is_canonical_uint64_str", "isinstance", "type", "int", "bool", "str", "set", "all", "any",
        }:
            raise ValueError("unsupported registry name")
    return compile(tree, "constraints.json", "eval")


def audit_predicate_rules(suite: dict[str, Any], errors: list[str]) -> None:
    """D28-FIX-01. Evaluate registry expressions independently of the reference matchers."""
    def record(pred: dict[str, Any]) -> SimpleNamespace:
        op, operand = next(iter(pred.items()))
        r = SimpleNamespace(op=op, operand=operand)
        if op == "range":
            r.min, r.max = operand
        return r

    def uint64(s: Any) -> bool:
        return isinstance(s, str) and bool(re.fullmatch(r"0|[1-9][0-9]{0,19}", s)) and int(s) < 2**64

    safe = dict(isinstance=isinstance, type=type, int=int, str=str, bool=bool, set=set, all=all, any=any,
                SHA256=lambda b: hashlib.sha256(b).digest(), is_canonical_uint64_str=uint64)
    try:
        reg = json.loads((ROOT / "registry/constraints.json").read_text())
        for suite_key, rule in (("predicate_matches", "match_rule"), ("predicate_narrowing", "narrowing_rule")):
            rules = {p["op"]: _compile_predicate_rule(p[rule]) for p in reg["predicates"]}
            for row in suite[suite_key]:
                if rule == "match_rule":
                    parent = record(row["pred"])
                    args = dict(vars(parent), arg=row["arg"])
                else:
                    parent = record(row["parent"])
                    args = dict(child=record(row["child"]), parent=parent, arg_type=row.get("arg_type"))
                if eval(rules[parent.op], {"__builtins__": safe, **args}) is not row["expected"]:
                    errors.append(f"D28-FIX-01 {rule} disagrees with {row['id']}")
    except (SyntaxError, ValueError, TypeError, KeyError, AttributeError, NameError, IndexError) as exc:
        errors.append(f"D28-FIX-01 invalid predicate rule or input: {exc}")


def verify_pqc_wire_v2_vectors(vectors, errors, ndjson_rows=None, *, fail_fast=False):
    """Run the same public PQ cases in full, vectors-only and mutation modes."""
    suite = vectors.get(pqv.SUITE_NAME)
    if suite is None:
        return 0
    if not isinstance(suite, dict) or set(suite) != {"suite", "version", "description", *pqv.SECTIONS} or any(not isinstance(suite.get(section), list) for section in pqv.SECTIONS):
        errors.append("pqc-wire-v2.json: closed six-section suite structure is required")
        return 0
    if suite.get("suite") != "pqc-wire-v2" or suite.get("version") != pqv.VERSION or not isinstance(suite.get("description"), str) or not suite["description"]:
        errors.append("pqc-wire-v2.json: suite identity, release version and description are required")
    cases = list(pqv.iter_cases(suite))
    ids = [case.get("id") for case in cases]
    if any(not isinstance(cid, str) or not re.fullmatch(r"[A-H]-[A-Za-z0-9+_-]+", cid) for cid in ids) or len(set(ids)) != len(ids):
        errors.append("pqc-wire-v2.json: malformed or duplicate stable case IDs")
        return 0
    expected_algs = {"ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128s", "slh-dsa-sha2-192s"}
    if {case.get("alg") for case in suite["primitive_kats"]} != expected_algs:
        errors.append("pqc-wire-v2.json: exact five official primitive KAT algorithms required")
    families = {"controller-genesis", "controller-rotation", "invocation", "receipt", "release", "notary", "grant", "credential-break"}
    if {(case.get("alg"), case.get("family")) for case in suite["golden_envelopes"]} != {(alg, family) for alg in pqv.MANDATORY for family in families}:
        errors.append("pqc-wire-v2.json: both mandatory algorithms and all signed families required")
    checked = 0
    for case in cases:
        expected = case.get("expected_verdict"), case.get("expected_refusal")
        if expected[0] not in {"PASS", "REFUSE"} or not isinstance(expected[1], str) or (expected[0] == "PASS") != (expected[1] == ""):
            errors.append(f"pqc-wire-v2.json {case['id']}: invalid expected result")
            if fail_fast:
                return checked
            continue
        try:
            actual = pqv.execute_case(case, suite)
            metadata_ok = pqv.check_case_metadata(case, suite)
        except (ValueError, KeyError, TypeError, IndexError, AssertionError) as exc:
            errors.append(f"pqc-wire-v2.json {case['id']}: public runner raised {type(exc).__name__}: {exc}")
            if fail_fast:
                return checked
            continue
        ok = actual == expected and metadata_ok
        _emit_ndjson_row(ndjson_rows, pqv.SUITE_NAME, "pqc_wire_v2#" + case["id"], ok, actual[0], actual[1])
        checked += 1
        if not ok:
            errors.append(f"pqc-wire-v2.json {case['id']}: expected {expected}, observed {actual}, metadata_ok={metadata_ok}")
            if fail_fast:
                return checked
    return checked


def verify_controller_vectors(vectors, errors, ndjson_rows=None, *, fail_fast=False):
    """Replay each declared authority request and its exact durable postcondition."""
    suite = vectors.get(cv2.SUITE_NAME)
    if suite is None:
        return 0
    if (set(suite) != {"suite", "version", "objects", "cases"} or suite["version"] != cv2.VERSION
            or suite["suite"] != "controller-continuity-v2" or not isinstance(suite["cases"], list)
            or not isinstance(suite["objects"], dict)):
        errors.append("controller-continuity-v2.json: invalid suite shape or identity")
        return 0
    for address, obj in suite["objects"].items():
        if sl.content_addr(obj) != address:
            errors.append(f"controller-continuity-v2.json: incorrect content address {address}")
            return 0
    ids = [case.get("id") for case in suite["cases"]]
    if any(not isinstance(cid, str) or not re.fullmatch(r"[ABC]-[A-Za-z0-9_-]+", cid) for cid in ids) or len(set(ids)) != len(ids):
        errors.append("controller-continuity-v2.json: duplicate or malformed case ID")
        return 0
    for alg in pqv.MANDATORY:
        for row in ("1a", "1b", "2", "3", "4", "5", "6", "7a", "7b", "8", "9", "10"):
            if not any(cid.startswith(f"B-{alg}-{row}-") or cid == f"B-{alg}-{row}" for cid in ids):
                errors.append(f"controller-continuity-v2.json: missing {alg} row {row}")
    checked = 0
    for case in suite["cases"]:
        cid = case["id"]
        expected = case.get("expected_verdict"), case.get("expected_refusal")
        if expected != ("PASS", "") and not (expected[0] == "REFUSE" and expected[1] in sv.REGISTERED_REFUSAL_CODES):
            errors.append(f"controller-continuity-v2.json {cid}: missing exact verdict or refusal")
            continue
        try:
            actual = cv2.execute_case(case, suite)
        except (AssertionError, KeyError, TypeError, ValueError) as exc:
            errors.append(f"controller-continuity-v2.json {cid}: {type(exc).__name__}: {str(exc)[:300]}")
            if fail_fast:
                break
            continue
        _emit_ndjson_row(ndjson_rows, cv2.SUITE_NAME, "controller_v2#" + cid, actual == expected, *actual)
        checked += 1
        if actual != expected:
            errors.append(f"controller-continuity-v2.json {cid}: expected {expected}, observed {actual}")
            if fail_fast:
                break
    return checked



def verify_core_vectors(vectors, errors, ndjson_rows=None, *, fail_fast=False):
    """Authenticate object addresses and execute every Core operation, including prior writes."""
    suite = vectors.get(core.SUITE_NAME)
    if suite is None:
        return 0
    if (set(suite) != {"suite", "version", "older_grant_schema", "older_manifest_schema", "objects", "cases"}
            or suite.get("suite") != "core-authority-v2" or suite.get("version") != cv2.VERSION
            or not isinstance(suite["objects"], dict) or not isinstance(suite["cases"], list)
            or suite["older_grant_schema"] != core.FROZEN_GRANT or suite["older_manifest_schema"] != core.FROZEN_MANIFEST):
        errors.append("core-authority-v2.json: invalid identity, corpus or PR 2 reader")
        return 0
    ids = [case.get("id") for case in suite["cases"]]
    if (any(not isinstance(cid, str) or not re.fullmatch(r"[A-E]-[A-Za-z0-9_-]+", cid) for cid in ids)
            or len(set(ids)) != len(ids) or {cid[0] for cid in ids} != set("ABCDE")):
        errors.append("core-authority-v2.json: invalid or duplicate ID or missing section")
        return 0
    required = {f"D-{alg}-{mode}" for alg in pqv.MANDATORY for mode in ("direct", "auth-set")}
    required.update(f"A-{alg}-{kind}-valid" for alg in pqv.MANDATORY for kind in ("auth", "members"))
    required.update(f"B-pair-{i:02}-{j:02}" for i in range(12) for j in range(12))
    required.update(f"B-opening-{proof}-{body}" for proof in ("current", "missing", "stale")
                    for body in ("exact", "different"))
    required.update({"E-signed-bytes", "D-cert-stale", "B-uri-alias-conflict", "B-uri-distinct-query-case"})
    if required - set(ids):
        errors.append(f"core-authority-v2.json: missing mandatory cases {sorted(required - set(ids))}")
    for address, obj in suite["objects"].items():
        if core.digest(obj) != address:
            errors.append(f"core-authority-v2.json: incorrect object address {address}")
            return 0
    used = set()
    # execute_case projects every public call and response after dispatch.
    contracts = set()
    checked = 0
    for case in suite["cases"]:
        cid = case["id"]
        expected = case.get("expected_verdict"), case.get("expected_refusal")
        try:
            steps = case["steps"]
            if not steps or any(s["code"] and s["code"] not in sv.REGISTERED_REFUSAL_CODES for s in steps):
                raise ValueError("missing steps or unknown refusal code")
            final = steps[-1]["code"]
            if expected != ("REFUSE" if final else "PASS", final):
                raise ValueError("expected result does not match final operation")
            for s in steps:
                core.unpack(s, suite, used)
            actual = core.execute_case(case, suite, contracts=contracts)
        except (AssertionError, KeyError, TypeError, ValueError, IndexError) as exc:
            errors.append(f"core-authority-v2.json {cid}: {type(exc).__name__}: {str(exc)[:300]}")
            if fail_fast:
                break
            continue
        _emit_ndjson_row(ndjson_rows, core.SUITE_NAME, "core_v2#" + cid, actual == expected, *actual)
        checked += 1
        if actual != expected:
            errors.append(f"core-authority-v2.json {cid}: expected {expected}, observed {actual}")
            if fail_fast:
                break
    if contracts != set(core.OPERATIONS) - {"role"}:
        errors.append("core-authority-v2.json: all eight public Core method contracts require a positive control")
    if used != set(suite["objects"]):
        errors.append("core-authority-v2.json: missing or unused input objects")
    return checked



def verify_product_vectors(vectors, errors, ndjson_rows=None, *, fail_fast=False):
    """Score each ordered public operation and independently recompute every evidence address."""
    suite = vectors.get(products.SUITE_NAME)
    if suite is None:
        return 0
    try:
        if (set(suite) != {"suite", "version", "objects", "cases"} or suite["version"] != products.VERSION
                or suite["suite"] != "product-modules-v2" or not isinstance(suite["objects"], dict)):
            raise ValueError("invalid product corpus")
        ids = [c["id"] for c in suite["cases"]]
        if (len(ids) != len(set(ids)) or any(not re.fullmatch(r"[A-E]-[a-zA-Z0-9_-]+", cid) for cid in ids)
                or set("ABCDE") != {cid[0] for cid in ids}):
            raise ValueError("invalid or duplicate product case ID or missing section")
        required = {"A-all-constructor-subsets", "B-05-append-only-cause", "C-finance-six-observations",
                    "C-subject-transfer-115", "D-descendant-frozen", "D-TEA-unseen", "E-two-row-reconcile",
                    "E-migration-source-crash", "E-product-budget-fit", "E-product-budget-overflow",
                    "C-retry-cause", "C-retry-plain", "C-retry-attribution", "C-retry-withheld-cause",
                    "E-journal-extension-at-expiry", "E-journal-extension-last-second",
                    "E-journal-extension-unchanged", "E-journal-extension-preserves-nonces"}
        required.update("E-disabled-append-" + kind for kind in
                        ("log-head", "item-withdrawal", "auth-nonce", "session-state"))
        if not required.issubset(ids):
            raise ValueError(f"missing mandatory controls {sorted(required - set(ids))}")
        used = set()
        missing_slots = {(op, path) for op, paths in products.signed_slots().items() for path in paths}
        for c in suite["cases"]:
            for call in c["steps"]:
                products.unpack(call["request"], suite["objects"], used)
            missing_slots.difference_update(products.paired_byte_slots(c, suite))
        if missing_slots:
            raise ValueError(f"missing byte/object pairs for {sorted(missing_slots)}")
        if used != set(suite["objects"]):
            raise ValueError("unused object or missing reference")
        for addr, obj in suite["objects"].items():
            if products.digest(products.unpack(obj, suite["objects"])) != addr:
                raise ValueError(f"wrong product object address {addr}")
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        errors.append(f"product-modules-v2.json: {str(exc)[:220]}")
        return 0
    contracts = set()
    checked = 0
    for case in suite["cases"]:
        cid = case["id"]
        expected = case.get("expected_verdict"), case.get("expected_refusal")
        try:
            final = case["steps"][-1]["code"]
            if expected != ("REFUSE" if final else "PASS", final):
                raise ValueError("terminal expectation mismatch")
            if any(s["code"] and s["code"] not in sv.REGISTERED_REFUSAL_CODES for s in case["steps"]):
                raise ValueError("unknown refusal")
            actual = products.execute_case(case, suite, contracts=contracts)
        except (AssertionError, AttributeError, IndexError, KeyError, TypeError, ValueError) as exc:
            errors.append(f"product-modules-v2.json {cid}: {type(exc).__name__}: {str(exc)[:220]}")
            if fail_fast:
                break
            continue
        _emit_ndjson_row(ndjson_rows, products.SUITE_NAME, "modules_v2#" + cid, actual == expected, *actual)
        checked += 1
        if actual != expected:
            errors.append(f"product-modules-v2.json {cid}: expected {expected}, observed {actual}")
            if fail_fast:
                break
    contract = json.loads((ROOT / "schemas/runner-contract.schema.json").read_text())["$defs"]["ProductV2Request"]
    methods = {branch["properties"]["operation"]["const"] for branch in contract["oneOf"]}
    if methods != products.PRODUCT_METHODS or methods - contracts:
        errors.append(f"product-modules-v2.json: unexpected or untested methods "
                      f"{sorted((methods ^ products.PRODUCT_METHODS) | (methods - contracts))}")
    return checked


def verify_curator_vectors(vectors, errors, ndjson_rows=None, *, fail_fast=False, check_export=True):
    suite = vectors.get(curator.SUITE_NAME)
    if suite is None:
        return 0
    recorded = {}
    contracts = set()
    count = 0
    try:
        curator.validate_table(suite)
        required = {
            "A1-ml-dsa-65-package", "A1-slh-dsa-sha2-192s-package", "A1-sha512-local",
            "A1-domain-seallink-v1", "A1-domain-curator-v2", "A2-no-acts", "A2-legacy-act",
            "A3-closure-subsets", "A3-conflicting-subsets", "A3-linked-after-closure",
            "A4-duplicates", "A4-required-limit",
            "B1-batch-2-to-0", "B1-zero-sequence", "B1-hardened", "B1-omitted", "B1-stale",
            "B2-distinct-status", "B2-absent-veto", "B2-veto-before-gap", "B2-required-nonreviewer",
            "B3-tea", "B3-handover", "B3-no-batch", "B3-proven-fraud", "B3-act-status-gap",
            "C1-notice", "C1-not-a-review", "C1-tracked-prior", "C2-wrong-cause", "C2-upgrade",
            "C3-reinstatement", "C3-permanent-independent", "C3-secondary-records",
            "D1-many-affected", "D1-scoped-horizon", "D1-checkpoint", "D2-log-freeze", "D2-descendant",
            "D3-gap-first", "D3-cutoff-first", "D3-missing-break", "D3-notary-gap",
        }
        required.update(f"A4-{n}-{kind}" for kind in ("acts", "authorities") for n in (96, 97))
        missing = required.difference(c["id"] for c in suite["cases"])
        if missing:
            raise ValueError(f"missing mandatory controls {sorted(missing)}")
        for case in suite["cases"]:
            cid = case["id"]
            try:
                result = curator.execute_case(case, suite, contracts=contracts, recorded=recorded)
                for call in case["steps"]:
                    code = recorded[cid, call["id"]].get("refusal_code")
                    if code is not None and code not in sv.REGISTERED_REFUSAL_CODES:
                        raise ValueError(f"unregistered refusal {code!r}")
                if result != (case["expected_verdict"], case["expected_refusal"]):
                    raise ValueError(f"terminal verdict {result!r} disagrees with case")
            except (AssertionError, AttributeError, IndexError, KeyError, TypeError, ValueError) as exc:
                errors.append(f"{curator.SUITE_NAME} {cid}: {type(exc).__name__}: {str(exc)[:220]}")
                if fail_fast:
                    return count
                continue
            _emit_ndjson_row(ndjson_rows, curator.SUITE_NAME, "curator_v2#" + cid, True, *result)
            count += 1
        if count == len(suite["cases"]) and check_export:
            raw = (ROOT / "vectors" / curator.SUITE_NAME).read_bytes()
            if products.serialize(suite).encode("utf-8") != raw:
                raise ValueError("suite serialization")
            projection = curator.checked_export(suite, raw, contracts, recorded)
            curator.require_bytes((ROOT / curator.HANDOFF).read_bytes(), projection)
    except (AssertionError, AttributeError, IndexError, KeyError, TypeError, ValueError, RecursionError, OSError) as exc:
        errors.append(f"{curator.SUITE_NAME} checker: {type(exc).__name__}: {str(exc)[:220]}")
    return count


def verify_all_vectors(
    vectors: dict[str, dict[str, Any]],
    registered_codes: set[str],
    require_jsonschema: bool,
    errors: list[str],
    *,
    fail_fast: bool = False,
    include_mutation_tests: bool = True,
    ndjson_rows: list[dict[str, Any]] | None = None,
    single_suite_mode: bool = False,
) -> tuple[int, int, int, int]:
    try:
        checked = verify_joint_prerequisite_vectors(vectors, errors, ndjson_rows, fail_fast=fail_fast)
    except _JointPrerequisiteFailure:
        return 0, 0, 0, 0
    checked += verify_pqc_wire_v2_vectors(vectors, errors, ndjson_rows, fail_fast=fail_fast)
    checked += verify_controller_vectors(vectors, errors, ndjson_rows, fail_fast=fail_fast)
    checked += verify_core_vectors(vectors, errors, ndjson_rows, fail_fast=fail_fast)
    checked += verify_curator_vectors(vectors, errors, ndjson_rows, fail_fast=fail_fast,
                                      check_export=include_mutation_tests and not single_suite_mode)
    checked += verify_product_vectors(vectors, errors, ndjson_rows, fail_fast=fail_fast)
    if fail_fast and errors:
        return checked, 0, 0, 0
    # 1. wire-jcs-and-hashes.json
    if "wire-jcs-and-hashes.json" in vectors:
        v = vectors["wire-jcs-and-hashes.json"]
        for c in v["jcs_positive"]:
            ok, res = sl.jcs_validate(c["input_utf8"].encode("utf-8"))
            if not ok:
                errors.append(f"wire positive JCS '{c['id']}' failed: {res}")
            _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"jcs_positive#{c['id']}", ok, "PASS" if ok else "REFUSE", None if ok else str(res))
            checked += 1
        for c in v["jcs_negative"]:
            ok, code = sl.jcs_validate(bytes.fromhex(c["input_hex"]))
            ok_neg = (not ok) and code == c["expected_refusal"]
            if not ok_neg:
                errors.append(f"wire negative JCS '{c['id']}' expected {c['expected_refusal']}, got {(ok, code)}")
            _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"jcs_negative#{c['id']}", ok_neg, "PASS" if ok else "REFUSE", None if ok else str(code))
            checked += 1
        cc = v["clause_commitment"]
        got_cc = sl.clause_commit(cc["salt_hex"], cc["clause_obj"])
        ok_cc = got_cc == cc["commitment_hex"]
        if not ok_cc:
            errors.append(f"clause_commitment mismatch: {got_cc} != {cc['commitment_hex']}")
        _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "clause_commitment#0", ok_cc, "PASS" if ok_cc else "REFUSE")
        checked += 1
        th = v["three_hashes_and_signatureset"]
        err_ab = len(errors)
        verify_envelope_record(th["envelope_2of3_subset_ab"], "wire/2of3_ab", errors)
        _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "three_hashes_and_signatureset#2of3_ab", len(errors) == err_ab, "PASS" if len(errors) == err_ab else "REFUSE")
        err_ac = len(errors)
        verify_envelope_record(th["envelope_2of3_subset_ac"], "wire/2of3_ac", errors)
        if th["envelope_2of3_subset_ab"]["object_id"] != th["envelope_2of3_subset_ac"]["object_id"]:
            errors.append("wire/2of3 object_id invariance failed")
        _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "three_hashes_and_signatureset#2of3_ac", len(errors) == err_ac, "PASS" if len(errors) == err_ac else "REFUSE")
        t1v_w = sv.Tier1Verifier(require_jsonschema=require_jsonschema, enabled_modules=sv.ALL_OPTIONAL_MODULES)
        for neg in th["negative_signaturesets"]:
            ok, code = sl.verify_envelope_signatures(neg["object"])
            if ok or code != neg["expected_refusal"]:
                errors.append(f"wire negative sigset '{neg['id']}' expected {neg['expected_refusal']}, got {(ok, code)}")
            ok_w, code_w = t1v_w.verify_wire_bytes(sl.jcs_encode(neg["object"]))
            if ok_w or code_w != neg["expected_refusal"]:
                errors.append(f"wire negative sigset '{neg['id']}' verify_wire_bytes expected {neg['expected_refusal']}, got {(ok_w, code_w)}")
            ok_ns = (not ok) and code == neg["expected_refusal"] and (not ok_w) and code_w == neg["expected_refusal"]
            _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"negative_signaturesets#{neg['id']}", ok_ns, "PASS" if ok_w else "REFUSE", None if ok_w else str(code_w))
            checked += 2
        if "device_signature_algorithms" in v:
            dsa = v["device_signature_algorithms"]
            # D22-FIX-13 (FORK #3 Option A): Emit sorted member keys matching RUNNERS.md §5.1/§7.2 and Go/Rust!
            for k_hw in sorted(k for k in dsa if k != "rule"):
                err_hw = len(errors)
                verify_envelope_record(dsa[k_hw], f"wire/{k_hw}", errors)
                _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"device_signature_algorithms#{k_hw}", len(errors) == err_hw, "PASS" if len(errors) == err_hw else "REFUSE")
                checked += 1
        if "ed25519_speccheck" in v:
            for ec in v["ed25519_speccheck"]:
                got_ok = sl.ed25519_verify(bytes.fromhex(ec["msg_hex"]), ec["pubkey_hex"], ec["sig_hex"])
                ok_ec = got_ok is bool(ec["expected_valid"])
                if not ok_ec:
                    errors.append(f"wire ed25519_speccheck '{ec['id']}' expected {ec['expected_valid']}, got {got_ok}")
                _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"ed25519_speccheck#{ec['id']}", ok_ec, "PASS" if got_ok else "REFUSE", "" if got_ok else "WIRE_SIGNATURE")
                checked += 1
        if "fido2_wire_checks" in v:
            for fc in v["fido2_wire_checks"]:
                f_ok, _ = sl.fido2_verify_entry(
                    fc["alg"],
                    bytes.fromhex(fc["digest_hex"]),
                    fc["pubkey_hex"],
                    fc["sig_hex"],
                    fc["authenticator_data_hex"],
                    fc["client_data_hex"],
                    fc["rp_id"],
                    allowed_origins=fc.get("allowed_origins"),
                    expected_hosts=fc.get("expected_hosts"),
                    allow_http_localhost=bool(fc.get("allow_localhost_fido2", False)),
                )
                ok_fc = f_ok is bool(fc["expected_valid"])
                if not ok_fc:
                    errors.append(f"wire fido2_wire_checks '{fc['id']}' expected {fc['expected_valid']}, got {f_ok}")
                _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"fido2_wire_checks#{fc['id']}", ok_fc, "PASS" if f_ok else "REFUSE", "" if f_ok else "WIRE_SIGNATURE")
                checked += 1
        if "jcs_html_escaping_goldens" in v:
            for hg in v["jcs_html_escaping_goldens"]:
                raw_hg = sl.jcs_encode(hg["object"]).decode("utf-8")
                oid_hg = sl.object_id(hg["object"])
                ca_hg = sl.content_addr(hg["object"])
                ok_hg = raw_hg == hg["canonical_jcs"] and oid_hg == hg["object_id"] and ca_hg == hg["content_addr"]
                if not ok_hg:
                    errors.append(f"wire jcs_html_escaping_goldens '{hg['id']}' mismatch")
                _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"jcs_html_escaping_goldens#{hg['id']}", ok_hg, "PASS" if ok_hg else "REFUSE")
                checked += 1
        if "journal_commit_vectors" in v:
            jcv = v["journal_commit_vectors"]
            c0 = sl.journal_commit_init(jcv["journal_id"], jcv["network"], jcv["genesis"])
            ok_c0 = c0 == jcv["c0"]
            if not ok_c0:
                errors.append(f"wire journal_commit_init mismatch: {c0} != {jcv['c0']}")
            _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "journal_commit_vectors#init", ok_c0, "PASS" if ok_c0 else "REFUSE")
            cur_c = c0
            for st in jcv["steps"]:
                cur_c = sl.journal_commit_step(cur_c, st["entry"])
                ok_js = cur_c == st["c_after"]
                if not ok_js:
                    errors.append(f"wire journal_commit_step '{st['id']}' mismatch: {cur_c} != {st['c_after']}")
                _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"journal_commit_vectors#{st['id']}", ok_js, "PASS" if ok_js else "REFUSE")
                checked += 1
            checked += 1
        if "claim_obj_golden" in v:
            cg = v["claim_obj_golden"]
            got_cg_jcs = sl.jcs_encode(cg["claim_obj"]).decode("utf-8")
            got_cg_oid = sl.object_id(cg["claim_obj"])
            ok_cg = got_cg_jcs == cg["canonical_jcs"] and got_cg_oid == cg["object_id"]
            if not ok_cg:
                errors.append("wire claim_obj_golden mismatch")
            _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "claim_obj_golden#0", ok_cg, "PASS" if ok_cg else "REFUSE")
            checked += 1
        if "rfc9162_consistency_proofs" in v:
            for rcp in v["rfc9162_consistency_proofs"]:
                got_rcp = sl.rfc9162_verify_consistency(
                    rcp["first"],
                    rcp["second"],
                    rcp["first_root"],
                    rcp["second_root"],
                    rcp["hashes"],
                )
                want_rcp = bool(rcp["expected_valid"])
                ok_rcp = got_rcp is want_rcp
                if not ok_rcp:
                    errors.append(f"wire rfc9162_consistency_proofs '{rcp['id']}': expected {want_rcp}, got {got_rcp}")
                _emit_ndjson_row(
                    ndjson_rows,
                    "wire-jcs-and-hashes.json",
                    f"rfc9162_consistency_proofs#{rcp['id']}",
                    ok_rcp,
                    "PASS" if got_rcp else "REFUSE",
                    "" if got_rcp else rcp.get("expected_refusal", "CHAIN_FRAME_INVALID"),
                )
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
                ok_fv = sl.fsverity_sha256_digest(raw_b) == fv["digest"]
                if not ok_fv:
                    errors.append(f"wire fsverity '{fv['id']}' digest mismatch")
                _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"artifact_and_log_primitives.fsverity_sha256_linux#{fv['id']}", ok_fv, "PASS" if ok_fv else "REFUSE")
                checked += 1
            for tv in alp["artifact_target_ids"]:
                ok_tv = sl.artifact_target_id(tv["artifact_identity"]) == tv["target_id"]
                if not ok_tv:
                    errors.append(f"wire artifact_target_id '{tv['id']}' mismatch")
                _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"artifact_and_log_primitives.artifact_target_ids#{tv['id']}", ok_tv, "PASS" if ok_tv else "REFUSE")
                checked += 1
            lg = alp["log_id_golden"]
            lg_name = lg.get("issuer_name", lg.get("name"))
            lg_reg = lg.get("issuer_registration", lg.get("registration"))
            ok_lg = sl.compute_log_id(lg["network"], lg["genesis"], lg["role"], lg_name, lg_reg, lg["genesis_seal_outpoint"]) == lg["log_id"]
            if not ok_lg:
                errors.append("wire log_id_golden mismatch")
            _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "artifact_and_log_primitives.log_id_golden#0", ok_lg, "PASS" if ok_lg else "REFUSE")
            checked += 1
            if "log_id_with_predecessor" in alp:
                lgp = alp["log_id_with_predecessor"]
                lgp_name = lgp.get("issuer_name", lgp.get("name"))
                lgp_reg = lgp.get("issuer_registration", lgp.get("registration"))
                ok_lgp = bool(lgp.get("predecessor_terminal_denials_root")) and sl.compute_log_id(
                    lgp["network"],
                    lgp["genesis"],
                    lgp["role"],
                    lgp_name,
                    lgp_reg,
                    lgp["genesis_seal_outpoint"],
                    predecessor_log_id=lgp["predecessor_log_id"],
                    predecessor_terminal_denials_root=lgp["predecessor_terminal_denials_root"],
                ) == lgp["log_id"]
                if not ok_lgp:
                    errors.append("wire log_id_with_predecessor mismatch")
                _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "artifact_and_log_primitives.log_id_with_predecessor#0", ok_lgp, "PASS" if ok_lgp else "REFUSE")
                checked += 1
            if "salted_set_merkle_construction" in alp:
                for smc in alp["salted_set_merkle_construction"]:
                    seed_b = bytes.fromhex(smc["mask_seed_hex"])
                    d_val = int(smc["depth"])
                    got_root, got_proofs = sl.build_salted_set_merkle(smc["entries"], depth=d_val, mask_seed=seed_b)
                    ok_smc = got_root == smc["root"]
                    if not ok_smc:
                        errors.append(f"wire salted_set_merkle_construction '{smc['id']}' root mismatch")
                    if smc["entries"]:
                        if len(got_proofs) != len(smc["proofs"]):
                            ok_smc = False
                            errors.append(f"wire salted_set_merkle_construction '{smc['id']}' proof count mismatch")
                        for ep_i in smc["proofs"]:
                            gp_i = got_proofs.get(ep_i.get("leaf_digest"))
                            if gp_i != ep_i or len(gp_i.get("steps", [])) != d_val or not sl.verify_merkle_proof(gp_i, max_steps=d_val):
                                ok_smc = False
                                errors.append(f"wire salted_set_merkle_construction '{smc['id']}' proof verification mismatch")
                            checked += 1
                    else:
                        exp_empty = sl.salted_set_empty_mask(seed_b, d_val, 0).hex()
                        if got_root != exp_empty:
                            ok_smc = False
                            errors.append(f"wire salted_set_merkle_construction '{smc['id']}' empty root != M(D, 0)")
                    _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"artifact_and_log_primitives.salted_set_merkle_construction#{smc['id']}", ok_smc, "PASS" if ok_smc else "REFUSE")
                    checked += 2
            if "sshsig_real_keygen" in alp:
                skg = alp["sshsig_real_keygen"]
                got_pre = sl.sshsig_preimage(bytes.fromhex(skg["digest_hex"]))
                ok_skg = (got_pre.hex() == skg["preimage_hex"] and len(got_pre) == 103) and sl.ssh_ed25519_verify(bytes.fromhex(skg["digest_hex"]), skg["pubkey_hex"], skg["sig_hex"])
                if not ok_skg:
                    errors.append("wire sshsig_real_keygen 103-byte preimage or signature mismatch")
                _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "artifact_and_log_primitives.sshsig_real_keygen#0", ok_skg, "PASS" if ok_skg else "REFUSE")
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
                    ok_ltf = (
                        enc_f.hex() == ltf["script_pubkey_hex"]
                        and dec_f["action"] == ltf["action"]
                        and dec_f["commitment"] == ltf["commitment"]
                        and dec_f["loc_type"] == f"0x{lt_int:02x}"
                        and dec_f.get("pointer", "") == ltf["locator_hex"]
                    )
                    if not ok_ltf:
                        errors.append(f"wire loc_type_frames '{ltf['id']}' mismatch")
                    _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"artifact_and_log_primitives.loc_type_frames#{ltf['id']}", ok_ltf, "PASS" if ok_ltf else "REFUSE")
                    checked += 1
            if "x25519_low_order_rejects" in alp:
                for idx_x, xlo in enumerate(alp["x25519_low_order_rejects"]):
                    ok_xlo = not sl.is_valid_x25519_pubkey(xlo)
                    if not ok_xlo:
                        errors.append(f"wire x25519_low_order_rejects accepted invalid/low-order key {xlo}")
                    _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"artifact_and_log_primitives.x25519_low_order_rejects#{idx_x}", ok_xlo, "REFUSE" if ok_xlo else "PASS", "WIRE_KEY" if ok_xlo else "")
                    checked += 1
            if "ed25519_mixed_order_R_reject" in alp:
                em = alp["ed25519_mixed_order_R_reject"]
                ok_em = not sl.ed25519_verify(bytes.fromhex(em["msg_hex"]), em["pk_hex"], em["sig_hex"])
                if not ok_em:
                    errors.append("wire ed25519_mixed_order_R_reject unexpectedly verified mixed-order R!")
                _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "artifact_and_log_primitives.ed25519_mixed_order_R_reject#0", ok_em, "REFUSE" if ok_em else "PASS", "WIRE_SIGNATURE" if ok_em else "")
                checked += 1
            if "auxpow_parent_is_auxpow_reject" in alp:
                ab8 = alp["auxpow_parent_is_auxpow_reject"]
                ok_ab8 = not sl.verify_namecoin_auxpow(ab8["header_hex"], ab8["auxpow"], network=ab8["network"], height=int(ab8["height"]))
                if not ok_ab8:
                    errors.append("wire auxpow_parent_is_auxpow_reject unexpectedly accepted parent block with auxpow bit 0x100!")
                _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "artifact_and_log_primitives.auxpow_parent_is_auxpow_reject#0", ok_ab8, "REFUSE" if ok_ab8 else "PASS", "TICKET_PROOF_INVALID" if ok_ab8 else "")
                checked += 1
            led = alp.get("log_entry_digests")
            if isinstance(led, dict) and isinstance(led.get("input_content_addr"), str):
                ica = led["input_content_addr"]
                for k_le, b_le in (("entry_0x01", 0x01), ("entry_0x02", 0x02), ("entry_0x03", 0x03), ("entry_0x04", 0x04)):
                    if k_le in led:
                        got_le = sl.log_entry_digest(b_le, ica)
                        ok_le = got_le == led[k_le]
                        if not ok_le:
                            errors.append(f"wire log_entry_digests.{k_le} mismatch: {got_le} != {led[k_le]}")
                        _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"artifact_and_log_primitives.log_entry_digests#{k_le}", ok_le, "PASS" if ok_le else "REFUSE")
                        checked += 1
            rt = alp["rfc9162_checkpoints_tree"]
            ck_leaves = [sl.ckpt_leaf(i + 1, ca) for i, ca in enumerate(rt.get("checkpoint_state_ids", rt.get("checkpoint_object_ids", rt.get("checkpoint_content_addrs", []))))]
            ok_rt_ck = (
                sl.rfc9162_mth(ck_leaves[:3]).hex() == rt["mth_3"]
                and sl.rfc9162_peaks(ck_leaves[:3]) == rt["peaks_3"]
                and sl.rfc9162_append_leaf_to_peaks(rt["peaks_3"], 3, ck_leaves[3]) == rt["mth_4"]
                and sl.rfc9162_mth(ck_leaves).hex() == rt["mth_5"]
                and sl.rfc9162_verify_inclusion(ck_leaves[2], 2, 5, rt["inclusion_idx2_in_5"]["hashes"], rt["mth_5"])
            )
            if "consistency_3_in_5" in rt:
                c35 = rt["consistency_3_in_5"]
                c35_h = c35["hashes"]
                ok_c35 = (
                    sl.rfc9162_consistency_proof(ck_leaves, 3, 5) == c35
                    and sl.rfc9162_verify_consistency(3, 5, rt["mth_3"], rt["mth_5"], c35_h)
                    and (not sl.rfc9162_verify_consistency(3, 5, rt["mth_3"], rt["mth_5"], [sl.sha256(b"tamper-c35").hex()] + c35_h[1:]))
                )
                ok_rt_ck = ok_rt_ck and ok_c35
                checked += 2
            if not ok_rt_ck:
                errors.append("wire rfc9162_checkpoints_tree mismatch")
            _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "artifact_and_log_primitives.rfc9162_checkpoints_tree#0", ok_rt_ck, "PASS" if ok_rt_ck else "FAIL")
            checked += 5
            sm = alp["smt256_fixed_depth"]
            ok_sm = (
                sl.SMT_DEFAULTS[0].hex() == sm["D0"]
                and sl.SMT_DEFAULTS[1].hex() == sm["D1"]
                and sl.SMT_EMPTY_ROOT == sm["D256_empty_root"]
                and sl.smt_root(sm["kv"]) == sm["root"]
                and sl.smt_verify_proof(sm["inclusion_proof"])
                and sm["inclusion_proof"]["root"] == sm["root"]
                and sl.smt_verify_proof(sm["absence_proof"])
                and sm["absence_proof"]["root"] == sm["root"]
            )
            if not ok_sm:
                errors.append("wire smt256_fixed_depth mismatch")
            _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "artifact_and_log_primitives.smt256_fixed_depth#0", ok_sm, "PASS" if ok_sm else "REFUSE")
            checked += 4
            if "smt256_multi_leaf" in alp:
                sm2 = alp["smt256_multi_leaf"]
                ok_sm2 = sl.smt_root(sm2["kv"]) == sm2["root"]
                if not ok_sm2:
                    errors.append("wire smt256_multi_leaf root mismatch")
                for pf_m in sm2["proofs"]:
                    if not sl.smt_verify_proof(pf_m) or pf_m["root"] != sm2["root"]:
                        ok_sm2 = False
                        errors.append(f"wire smt256_multi_leaf proof failed for key {pf_m.get('key')}")
                    checked += 1
                _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "artifact_and_log_primitives.smt256_multi_leaf#0", ok_sm2, "PASS" if ok_sm2 else "REFUSE")
                checked += 1
            if "auxpow_expected_index_goldens" in alp:
                for aeg in alp["auxpow_expected_index_goldens"]:
                    got_idx = sl.auxpow_expected_index(int(aeg["nonce"]), int(aeg["chain_id"]), int(aeg["merkle_size"]))
                    ok_aeg = got_idx == int(aeg["expected_index"])
                    if not ok_aeg:
                        errors.append(f"wire auxpow_expected_index_goldens '{aeg['id']}': expected {aeg['expected_index']}, got {got_idx}")
                    _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", f"artifact_and_log_primitives.auxpow_expected_index_goldens#{aeg['id']}", ok_aeg, "PASS" if ok_aeg else "REFUSE")
                    checked += 1
            if "pii_disclosure_golden" in alp:
                pdg = alp["pii_disclosure_golden"]
                got_pd = sl.pii_disclosure_digest(
                    pdg["holder"],
                    pdg["recipient"],
                    pdg["vault"],
                    pdg["fields"],
                )
                ok_pd = got_pd == pdg["expected_fields_sha256"]
                if not ok_pd:
                    errors.append(f"wire pii_disclosure_golden mismatch: {got_pd} != {pdg['expected_fields_sha256']}")
                _emit_ndjson_row(ndjson_rows, "wire-jcs-and-hashes.json", "artifact_and_log_primitives.pii_disclosure_golden#0", ok_pd, "PASS" if ok_pd else "REFUSE")
                checked += 1

    if fail_fast and errors:
        return checked, 0, 0, 0

    # 2. ledger-scripts-and-opreturn.json
    if "ledger-scripts-and-opreturn.json" in vectors:
        v = vectors["ledger-scripts-and-opreturn.json"]
        # cpfp_anchor is a constant fixture: assert it as suite integrity without an NDJSON row (RUNNERS.md).
        cpfp_want = {
            "forbidden_bare_op_true_hex": "51", "p2a_bytes": len(sl.P2A_SCRIPTPUBKEY), "p2a_dust_floor_base_units": 240,
            "p2a_script_pubkey_hex": sl.P2A_SCRIPTPUBKEY.hex(), "rule": "SL-LDGR-013", "truc_version": 3,
        }
        cpfp = v.get("cpfp_anchor")
        if not isinstance(cpfp, dict) or any(cpfp.get(k) != want for k, want in cpfp_want.items()):
            errors.append("ledger cpfp_anchor differs from SL-LDGR-013 (P2A 51024e73, 240 base units, TRUC v3)")
        checked += 1
        for item in v["script_policies"]:
            spk, ws = sl.compile_script_policy(item["policy"])
            ok_sp = spk.hex() == item["script_pubkey_hex"] and (ws.hex() if ws else "") == item["witness_script_hex"]
            if not ok_sp:
                errors.append(f"ledger script_policy '{item['id']}' mismatch")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"script_policies#{item['id']}", ok_sp, "PASS" if ok_sp else "REFUSE")
            checked += 1
        for item in v.get("script_policies_negative", []):
            got_spn: str | None = None
            try:
                sl.compile_script_policy(item["policy"])
                errors.append(f"ledger script_policy negative '{item['id']}' unexpectedly compiled")
            except ValueError as exc:
                got_spn = str(exc)
                if got_spn != item["expected_refusal"]:
                    errors.append(f"ledger script_policy negative '{item['id']}' wrong refusal: {exc}")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"script_policies_negative#{item['id']}", got_spn == item["expected_refusal"], "REFUSE" if got_spn else "PASS", got_spn)
            checked += 1
        for item in v.get("bip68_csv_golden", []):
            got_enc = sl.encode_script_int(int(item["delay_blocks"])).hex()
            spk_c, ws_c = sl.compile_script_policy(item["policy"])
            ok_csv = got_enc == item["script_int_hex"] and spk_c.hex() == item["script_pubkey_hex"] and (ws_c.hex() if ws_c else "") == item["witness_script_hex"]
            if not ok_csv:
                errors.append(f"ledger bip68_csv_golden '{item['id']}' mismatch")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"bip68_csv_golden#{item['id']}", ok_csv, "PASS" if ok_csv else "REFUSE")
            checked += 1
        for item in v["namecoin_prefix_scripts"]["positive"]:
            parsed = sl.parse_name_output(bytes.fromhex(item["script_hex"]))
            ok_np = parsed == item["parsed"]
            if not ok_np:
                errors.append(f"ledger namecoin positive '{item['id']}' parse mismatch")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"namecoin_prefix_scripts.positive#{item['id']}", ok_np, "PASS" if ok_np else "REFUSE")
            checked += 1
        for item in v["namecoin_prefix_scripts"]["negative"]:
            got_nn: str | None = None
            try:
                sl.parse_name_output(bytes.fromhex(item["script_hex"]))
                errors.append(f"ledger namecoin negative '{item['id']}' unexpectedly parsed")
            except ValueError as exc:
                got_nn = str(exc)
                if got_nn != item["expected_refusal"]:
                    errors.append(f"ledger namecoin negative '{item['id']}' wrong refusal: {exc}")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"namecoin_prefix_scripts.negative#{item['id']}", got_nn == item["expected_refusal"], "REFUSE" if got_nn else "PASS", got_nn)
            checked += 1
        for item in v["namecoin_prefix_scripts"].get("consensus_raw_positive", []):
            raw_p = sl.parse_name_output_raw(bytes.fromhex(item["script_hex"]))
            ok_crp = (
                isinstance(raw_p, dict)
                and raw_p.get("op") == item["expected_op"]
                and raw_p.get("name_bytes", b"").hex() == item["expected_name_hex"]
                and raw_p.get("value_bytes", b"").hex() == item["expected_value_hex"]
                and raw_p.get("trailing_script_pubkey") == item["expected_trailing_spk_hex"]
            )
            if not ok_crp:
                errors.append(f"ledger namecoin consensus_raw_positive '{item['id']}' parse mismatch: got {raw_p!r}")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"namecoin_prefix_scripts.consensus_raw_positive#{item['id']}", ok_crp, "PASS" if ok_crp else "FAIL")
            checked += 1
        for item in v["opreturn_frames"]:
            dec = sl.decode_opreturn(bytes.fromhex(item["script_hex"]))
            ok_op = dec == item["decoded"]
            if not ok_op:
                errors.append(f"ledger opreturn '{item['id']}' decode mismatch")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"opreturn_frames#{item['id']}", ok_op, "PASS" if ok_op else "REFUSE")
            checked += 1
        for item in v["opreturn_negative"]:
            got_opn: str | None = None
            try:
                sl.decode_opreturn(bytes.fromhex(item["script_hex"]))
                errors.append(f"ledger opreturn negative '{item['id']}' unexpectedly decoded")
            except ValueError as exc:
                got_opn = str(exc)
                if got_opn != item["expected_refusal"]:
                    errors.append(f"ledger opreturn negative '{item['id']}' wrong refusal: {exc}")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"opreturn_negative#{item['id']}", got_opn == item["expected_refusal"], "REFUSE" if got_opn else "PASS", got_opn)
            checked += 1
        for item in v.get("opreturn_criticality", []):
            dec_c = sl.decode_opreturn_with_criticality(bytes.fromhex(item["script_hex"]))
            ok_oc = dec_c == item["decoded"]
            if not ok_oc:
                errors.append(f"ledger opreturn_criticality '{item['id']}' mismatch")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"opreturn_criticality#{item['id']}", ok_oc, "PASS" if ok_oc else "REFUSE")
            checked += 1
        for item in v.get("opreturn_ignored", []):
            is_slnk_i = sl.is_slnk_opreturn(bytes.fromhex(item["script_hex"]))
            if is_slnk_i:
                errors.append(f"ledger opreturn_ignored '{item['id']}' unexpectedly matched SLNK")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"opreturn_ignored#{item['id']}", not is_slnk_i, "PASS" if not is_slnk_i else "REFUSE")
            checked += 1
        for item in v.get("namecoin_consensus_retargets", {}).get("mainnet_archival", []):
            h_rt = int(item["height"])
            ok_rt1 = sl.namecoin_retarget_ancestor_height(h_rt, network="main") == int(item["ancestor_height"])
            if not ok_rt1:
                errors.append(f"ledger retarget {h_rt} ancestor height mismatch")
            got_nb = sl.compute_namecoin_next_bits(int(item["prev_bits_hex"], 16), int(item["epoch_start_time"]), int(item["prev_block_time"]), network="main")
            ok_rt2 = f"{got_nb:08x}" == item["expected_next_bits_hex"]
            if not ok_rt2:
                errors.append(f"ledger retarget {h_rt} next bits mismatch: {got_nb:08x} != {item['expected_next_bits_hex']}")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"namecoin_consensus_retargets#{h_rt}", ok_rt1 and ok_rt2, "PASS" if (ok_rt1 and ok_rt2) else "REFUSE")
            checked += 2
        for item in v.get("mainnet_auxpow_archival", []):
            ok_ap = sl.verify_namecoin_auxpow(
                item["header_hex"],
                item["auxpow_hex"],
                network=item.get("network", "main"),
                height=int(item["height"]),
            )
            ok_ap_match = ok_ap is bool(item["expected_valid"])
            if not ok_ap_match:
                errors.append(f"ledger mainnet_auxpow_archival '{item['id']}' expected {item['expected_valid']}, got {ok_ap}")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"mainnet_auxpow_archival#{item['id']}", ok_ap_match, "PASS" if ok_ap else "REFUSE", "" if ok_ap else "TICKET_PROOF_INVALID")
            checked += 1
        for item in v.get("cast_to_bool_checks", []):
            got_cb = sl.parse_selector_bool(item["item_hex"])
            ok_cb = got_cb is bool(item["expected_bool"])
            if not ok_cb:
                errors.append(f"ledger cast_to_bool_checks '{item['id']}' expected {item['expected_bool']}, got {got_cb}")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"cast_to_bool_checks#{item['id']}", ok_cb, "PASS" if ok_cb else "REFUSE")
            checked += 1
        mb = v["merkle_batch_0x02"]
        root, _ = sl.build_merkle_tree(mb["unsorted_input_digests"])
        ok_mbr = root == mb["merkle_root"]
        if not ok_mbr:
            errors.append("ledger merkle_batch_0x02 root mismatch")
        _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", "merkle_batch_0x02#root", ok_mbr, "PASS" if ok_mbr else "REFUSE")
        for idx_mb, pf in enumerate(mb["proofs"]):
            ok_pf = sl.verify_merkle_proof(pf)
            if not ok_pf:
                errors.append("ledger merkle_batch_0x02 valid proof failed verification")
            _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", f"merkle_batch_0x02#proof-{idx_mb}", ok_pf, "PASS" if ok_pf else "REFUSE")
            checked += 1
        ok_tamp = not sl.verify_merkle_proof(mb["negative_tampered_proof"])
        if not ok_tamp:
            errors.append("ledger merkle_batch_0x02 tampered proof unexpectedly verified")
        _emit_ndjson_row(ndjson_rows, "ledger-scripts-and-opreturn.json", "merkle_batch_0x02#negative_tampered_proof", ok_tamp, "REFUSE" if ok_tamp else "PASS", "CHAIN_FRAME_INVALID" if ok_tamp else "")
        checked += 1

    if fail_fast and errors:
        return checked, 0, 0, 0

    # 3. constraints-and-schemas.json (including LIVE semantic & SL-ORIG-016 checks!)
    if "constraints-and-schemas.json" in vectors:
        v = vectors["constraints-and-schemas.json"]
        audit_predicate_rules(v, errors)
        for c in v["predicate_matches"]:
            got_pm = sl.match_predicate(c["pred"], c["arg"])
            ok_pm = got_pm is c["expected"]
            if not ok_pm:
                errors.append(f"constraint match '{c['id']}' failed")
            _emit_ndjson_row(ndjson_rows, "constraints-and-schemas.json", f"predicate_matches#{c['id']}", ok_pm, "PASS" if got_pm else "FAIL")
            checked += 1
        for c in v["predicate_narrowing"]:
            got_pn = sl.narrows_predicate(c["child"], c["parent"], arg_type=c.get("arg_type"))
            ok_pn = got_pn is c["expected"]
            if not ok_pn:
                errors.append(f"constraint narrowing '{c['id']}' failed")
            _emit_ndjson_row(ndjson_rows, "constraints-and-schemas.json", f"predicate_narrowing#{c['id']}", ok_pn, "PASS" if got_pn else "REFUSE", "" if got_pn else "GRANT_CHILD_WIDER")
            checked += 1
        t1v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
        for neg in v.get("negative_semantic_fixtures", []):
            ok_w, code_w = t1v.verify_wire_bytes(sl.jcs_encode(neg["object"]))
            if neg.get("stage") == "post_wire_mechanical_check" or neg["expected_refusal"] == "GRANT_TEXT_FORBIDDEN":
                # Wire-valid; execute genuine SPEC-06 §4 Step 11c mechanical-action terms_text ban check!
                if ok_w:
                    gp_ns = neg["object"]["payload"]
                    # Run the verifier's own Step 11c predicate rather than restating it here.
                    mech_violated = sv.mechanical_terms_text_forbidden(
                        [sv.ACTION_PROFILES.get(cap.get("action")) for cap in gp_ns.get("capabilities", []) if isinstance(cap, dict)],
                        [gp_ns],
                    )
                    if mech_violated:
                        ok_w, code_w = False, "GRANT_TEXT_FORBIDDEN"
                ok_ns = (not ok_w) and code_w == neg["expected_refusal"]
                if not ok_ns:
                    errors.append(f"semantic fixture '{neg['id']}' expected {neg['expected_refusal']}, got {(ok_w, code_w)}")
                _emit_ndjson_row(ndjson_rows, "constraints-and-schemas.json", f"negative_semantic_fixtures#{neg['id']}", ok_ns, "PASS" if ok_w else "REFUSE", None if ok_w else str(code_w))
            else:
                ok_ns = (not ok_w) and code_w == neg["expected_refusal"]
                if not ok_ns:
                    errors.append(f"semantic fixture '{neg['id']}' expected {neg['expected_refusal']}, got {(ok_w, code_w)}")
                _emit_ndjson_row(ndjson_rows, "constraints-and-schemas.json", f"negative_semantic_fixtures#{neg['id']}", ok_ns, "PASS" if ok_w else "REFUSE", None if ok_w else str(code_w))
            checked += 1
        for gc in v.get("negative_guardian_consistency_fixtures", []):
            ok_gc, code_gc = sl.check_guardian_policy_consistency(gc["guardian_policy"], prev_roster=gc.get("prev_roster"))
            ok_g_m = (not ok_gc) and code_gc == gc["expected_refusal"]
            if not ok_g_m:
                errors.append(f"guardian consistency fixture '{gc['id']}' expected {gc['expected_refusal']}, got {(ok_gc, code_gc)}")
            _emit_ndjson_row(ndjson_rows, "constraints-and-schemas.json", f"negative_guardian_consistency_fixtures#{gc['id']}", ok_g_m, "PASS" if ok_gc else "REFUSE", None if ok_gc else str(code_gc))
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
        vectors,
        registered_codes,
        require_jsonschema,
        errors,
        fail_fast=fail_fast,
        include_mutation_tests=include_mutation_tests,
        ndjson_rows=ndjson_rows,
        single_suite_mode=single_suite_mode,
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
    *,
    ndjson_rows: list[dict[str, Any]] | None = None,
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
    for cp in sorted((ROOT / "conformance" / "schemas").glob("*.schema.json")):
        cdoc = load_json(cp, errors)
        if cdoc is not None:
            all_schemas[cp.name] = cdoc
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
        if vname in (products.SUITE_NAME, curator.SUITE_NAME):
            # Count complete wire instances in successful calls. The journal and
            # auxiliary proofs are checked separately at execution time.
            seen_products = set()

            def inspect_product(value: Any) -> None:
                nonlocal validated
                if isinstance(value, list):
                    for child in value:
                        inspect_product(child)
                elif isinstance(value, dict):
                    signed = set(value) == {"payload", "policy", "sigs"}
                    body = value["payload"] if signed else value
                    typ = body.get("type") if isinstance(body, dict) else None
                    meta = reg_types.get(typ, {}) if isinstance(typ, str) else {}
                    if meta.get("profile") == "seallink_v2" and meta.get("signed") == signed:
                        addr = products.digest(value)
                        if addr in seen_products:
                            return
                        seen_products.add(addr)
                        ref = "schemas/wire-v2.schema.json" if signed else meta["schema_ref"]
                        error = next(get_validator(ref).iter_errors(value), None)
                        if error:
                            errors.append(f"{vname} {case['id']} {typ}: {error.message[:160]}")
                        else:
                            _record_type(value)
                        validated += 1
                    for child in value.values():
                        inspect_product(child)

            for case in vdoc["cases"]:
                for call in case["steps"]:
                    if vname == curator.SUITE_NAME:
                        expected = products.unpack(call["expect"], vdoc["objects"])
                        if expected["result"]["verdict"] == "ADMIT":
                            request = products.unpack(call["request"], vdoc["objects"])
                            inspect_product(curator.dispatch(request["inputs"], unwrap=True))
                    elif not call["code"]:
                        inspect_product(products.unpack(call["request"], vdoc["objects"]))
            continue
        if vname == core.SUITE_NAME:
            # Count successful wire instances and active-chain presentations
            # once per distinct object, including positive prefixes of refusals.
            checked_objects = set()
            for case in vdoc["cases"]:
                for call in case["steps"]:
                    if call["code"]:
                        continue
                    for field, addr in call["inputs"].items():
                        ref = {"obj": "schemas/core-v2.schema.json", "env": "schemas/wire-v2.schema.json",
                               "grant": "schemas/wire-v2.schema.json", "invocation": "schemas/wire-v2.schema.json",
                               "receipt": "schemas/wire-v2.schema.json", "chain": "conformance/schemas/chainview.schema.json",
                               "presentation": "schemas/core-v2.schema.json#/$defs/CorePresentationV2",
                               "executor_cfg": "schemas/core-v2.schema.json#/$defs/ExecutorConfigurationV2"}.get(field)
                        if not ref or (ref, addr) in checked_objects:
                            continue
                        checked_objects.add((ref, addr))
                        value = core.unpack(call, vdoc)[field]
                        reason = next(get_validator(ref).iter_errors(value), None)
                        if reason is not None:
                            errors.append(f"{vname} {case['id']} failed {ref}: {reason.message[:200]}")
                        else:
                            _record_type(value)
                        validated += 1
            continue
        if vname == cv2.SUITE_NAME:
            # Count actual positive instances for both schemas and the new signed family.
            for case in vdoc["cases"]:
                if case["expected_verdict"] != "PASS" or "chain" not in case["inputs"]:
                    continue
                inp = cv2.unpack(case, vdoc)
                for ref, value in (("conformance/schemas/chainview.schema.json", inp["chain"]),
                                   ("schemas/wire-v2.schema.json#/$defs/ControllerProofBundleV2", inp["proof_bundle"])):
                    reason = next(get_validator(ref).iter_errors(value), None)
                    if reason is not None:
                        errors.append(f"{vname} {case['id']} failed {ref}: {reason.message}")
                    validated += 1
                # A role request also carries an independent signed envelope outside the bundle.
                if "envelope" in inp:
                    reason = next(get_validator("schemas/wire-v2.schema.json").iter_errors(inp["envelope"]), None)
                    if reason is not None:
                        errors.append(f"{vname} {case['id']} invalid role envelope: {reason.message}")
                    else:
                        _record_type(inp["envelope"])
                    validated += 1
                for manifest in inp["proof_bundle"]["manifests"].values():
                    _record_type(manifest)
                for update in inp["chain"]["names"][inp["name"]]["updates"]:
                    raw = sl.parse_name_output_raw(bytes.fromhex(update["output_script_hex"]))["value_bytes"]
                    value = json.loads(raw or b"{}")
                    if value.get("link", {}).get("v") == 2:
                        reason = next(get_validator("schemas/name-value-v2.schema.json").iter_errors(value), None)
                        if reason is not None:
                            errors.append(f"{vname} {case['id']} failed nested v2 schema: {reason.message}")
                        validated += 1
        if vname == pqv.SUITE_NAME:
            # Positive signed-wire fixtures cover registered /2 object schemas;
            # negative edits retain their expected structural/semantic refusal.
            for case in pqv.iter_cases(vdoc):
                if "envelope" not in case:
                    continue
                inst = case["envelope"]
                kind = inst["payload"]["type"]
                schema_ref = reg_types[kind]["schema"]
                failures = list(get_validator(schema_ref).iter_errors(inst))
                if failures:
                    errors.append(f"pqc-wire-v2.json {case['id']} failed {schema_ref}: {failures[0].message}")
                else:
                    _record_type(inst)
                validated += 1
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
            ok_neg_s = bool(errs)
            if not errs:
                errors.append(f"Negative schema fixture '{neg['id']}' in {vname} unexpectedly PASSED {neg['schema']}")
            got_rc_nf: str | None = "WIRE_MEMBER" if errs else ""
            if "expected_refusal" in neg and isinstance(neg.get("object"), dict) and "type" in neg["object"]:
                ok_nw, code_nw = t1v_neg.verify_wire_bytes(sl.jcs_encode(neg["object"]))
                got_rc_nf = "" if ok_nw else str(code_nw)
                if ok_nw or code_nw != neg["expected_refusal"]:
                    ok_neg_s = False
                    errors.append(f"Negative schema fixture '{neg['id']}' in {vname}: expected refusal {neg['expected_refusal']}, verifier computed {(ok_nw, code_nw)}")
            _emit_ndjson_row(ndjson_rows, vname, f"negative_schema_fixtures#{neg['id']}", ok_neg_s, "REFUSE" if got_rc_nf else "PASS", got_rc_nf)
            validated += 1
        for neg_cv in vdoc.get("negative_chainview_schema_fixtures", []):
            val_ncv = get_validator(neg_cv.get("schema", "conformance/schemas/chainview.schema.json#/$defs/ChainViewSnapshot"))
            errs_ncv = list(val_ncv.iter_errors(neg_cv["object"]))
            exp_ncv = neg_cv.get("expected_refusal")
            ok_ncv = bool(errs_ncv) and (exp_ncv == "CHAIN_UNHEALTHY")
            if not errs_ncv:
                errors.append(f"Negative ChainView schema fixture '{neg_cv['id']}' in {vname} unexpectedly PASSED schema")
            elif exp_ncv != "CHAIN_UNHEALTHY":
                errors.append(f"Negative ChainView schema fixture '{neg_cv['id']}' in {vname} must declare expected_refusal='CHAIN_UNHEALTHY' (got {exp_ncv!r})")
            _emit_ndjson_row(ndjson_rows, vname, f"negative_chainview_schema_fixtures#{neg_cv['id']}", ok_ncv, "REFUSE" if errs_ncv else "PASS", "CHAIN_UNHEALTHY" if errs_ncv else "")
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
        if vname in sec.SECURITY_SHARD_NAMES:
            if "runner-contract.schema.json" in id_by_name:
                val_rc_s = get_validator("schemas/runner-contract.schema.json#/$defs/SecurityConformanceDocument")
                errs_rc_s = list(val_rc_s.iter_errors(vdoc))
                if errs_rc_s:
                    errors.append(f"{vname} FAILED runner-contract.schema.json: {errs_rc_s[0].message} at {list(errs_rc_s[0].path)}")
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
                if case.get("runner") == "replay_journal_tamper" and exp_r == "JOURNAL_LOST":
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


def audit_d27_fix01_chain_txs(
    ch_d: dict[str, Any],
    ctx: str,
    *,
    allow_malformed: bool = False,
) -> list[str]:
    """D27-FIX-01(1),(2),(5): Permanent ChainView tx physical-strictness invariants (zero-value opreturn_hex, no opreturn_hex/outputs conflict, spent_by_txid input reciprocity)."""
    out_errs: list[str] = []
    if allow_malformed or not isinstance(ch_d, dict):
        return out_errs
    txs = ch_d.get("txs")
    if not isinstance(txs, dict):
        return out_errs
    for txid_k, tx_v in txs.items():
        if not isinstance(tx_v, dict):
            continue
        outs_m = tx_v.get("outputs") if isinstance(tx_v.get("outputs"), dict) else {}
        opret_tx = tx_v.get("opreturn_hex")
        if isinstance(opret_tx, str) and opret_tx:
            has_match_zero = any(
                isinstance(ov_m, dict)
                and ov_m.get("script_pubkey_hex") == opret_tx
                and type(ov_m.get("value_sat")) is int and ov_m["value_sat"] == 0
                for ov_m in outs_m.values()
            )
            if not has_match_zero or any(
                isinstance(out, dict) and out.get("script_pubkey_hex") == opret_tx
                and (type(out.get("value_sat")) is not int or out["value_sat"] != 0)
                for out in outs_m.values()
            ):
                out_errs.append(
                    f"D27-FIX-01(1) physical consistency ({ctx} tx {txid_k[:12]}): non-empty opreturn_hex lacks matching value_sat=0 entry in outputs{{}}"
                )
            if outs_m and not any(
                isinstance(ov_m, dict) and ov_m.get("script_pubkey_hex") == opret_tx
                for ov_m in outs_m.values()
            ):
                out_errs.append(
                    f"D27-FIX-01(2) physical consistency ({ctx} tx {txid_k[:12]}): opreturn_hex conflicts with non-empty outputs{{}}"
                )
        for vk_o, ov_o in outs_m.items():
            if not isinstance(ov_o, dict):
                continue
            sp_ref = ov_o.get("spent_by_txid")
            if isinstance(sp_ref, str) and sp_ref in txs and isinstance(txs[sp_ref], dict):
                sp_inps = txs[sp_ref].get("inputs")
                if not isinstance(sp_inps, list):
                    out_errs.append(f"D27-FIX-01(5) physical consistency ({ctx}): materialized spender lacks inputs")
                else:
                    try:
                        vk_int = int(vk_o)
                    except ValueError:
                        vk_int = -1
                    if not any(
                        isinstance(si, dict) and si.get("prev_txid") == txid_k and type(si.get("prev_vout")) is int and si["prev_vout"] == vk_int
                        for si in sp_inps
                    ):
                        out_errs.append(
                            f"D27-FIX-01(5) physical consistency ({ctx} {txid_k[:12]}:{vk_o}): spent_by_txid={sp_ref[:12]} has no matching input"
                        )
    return out_errs


def audit_d27_fix01_journal(
    jr_d: dict[str, Any] | None,
    ch_d: dict[str, Any] | None,
    ctx: str,
    *,
    allow_malformed: bool = False,
    case_inp: dict[str, Any] | None = None,
) -> list[str]:
    """D27-FIX-01(3),(4),(6): Persisted journal & seeded session/settlement/log-head invariants across all 11 suites."""
    out_errs: list[str] = []
    if allow_malformed:
        return out_errs
    root_gp_j: dict[str, Any] | None = None
    if isinstance(case_inp, dict):
        for _gk in ("parent_grant_env", "parent_grant", "grant_env", "grant"):
            _g = case_inp.get(_gk)
            if isinstance(_g, dict):
                _gp = _g.get("payload") if isinstance(_g.get("payload"), dict) else _g
                if isinstance(_gp, dict) and "issuer" in _gp and "recent_block" in _gp:
                    root_gp_j = _gp
                    break
        if root_gp_j is None and isinstance(case_inp.get("bundle"), dict):
            _gs = case_inp["bundle"].get("grants")
            _glist = list(_gs.values()) if isinstance(_gs, dict) else (_gs if isinstance(_gs, list) else [])
            for _g in _glist:
                if isinstance(_g, dict):
                    _gp = _g.get("payload") if isinstance(_g.get("payload"), dict) else _g
                    if isinstance(_gp, dict) and "issuer" in _gp and "recent_block" in _gp:
                        root_gp_j = _gp
                        break
    blks_j = ch_d.get("blocks") if (isinstance(ch_d, dict) and isinstance(ch_d.get("blocks"), dict)) else {}
    txs_j = ch_d.get("txs") if (isinstance(ch_d, dict) and isinstance(ch_d.get("txs"), dict)) else {}
    root_rb_h: int | None = None
    if root_gp_j is not None and isinstance(root_gp_j.get("recent_block"), str):
        _rb_val = blks_j.get(root_gp_j["recent_block"])
        if isinstance(_rb_val, int) and not isinstance(_rb_val, bool):
            root_rb_h = _rb_val

    def _audit_entry_list(entries_l: list[Any], src_lbl: str) -> None:
        res_by_inv: dict[str, list[dict[str, Any]]] = {}
        for _ei, _e in enumerate(entries_l):
            if not isinstance(_e, dict):
                continue
            _ek = _e.get("kind")
            _eb = _e.get("body") if isinstance(_e.get("body"), dict) else _e
            if _ek == "session-state" and "root_recent_height" in _eb and root_rb_h is not None:
                _rrh = _eb.get("root_recent_height")
                if isinstance(_rrh, int) and not isinstance(_rrh, bool) and _rrh != root_rb_h:
                    out_errs.append(
                        f"D27-FIX-01(3) journal consistency ({ctx} {src_lbl}[{_ei}]): session-state.root_recent_height={_rrh} != chain.blocks[root_grant.recent_block]={root_rb_h}"
                    )
            if _ek == "recovery":
                res_by_inv.clear()
            if _ek == "reservation" and isinstance(_eb.get("invocation_id"), str):
                _rl = _eb.get("reservations") if "reservations" in _eb else [_eb]
                if isinstance(_rl, list):
                    res_by_inv[_eb["invocation_id"]] = [x for x in _rl if isinstance(x, dict)]
            elif _ek == "settlement" and isinstance(_eb.get("invocation_id"), str):
                _iid = _eb["invocation_id"]
                if _iid not in res_by_inv:
                    out_errs.append(f"D27-FIX-01(4) journal consistency ({ctx} {src_lbl}[{_ei}]): no unsettled reservation")
                else:
                    _rlines = res_by_inv.pop(_iid)
                    _slines = _eb.get("settlements") if "settlements" in _eb else ([_eb] if "quota_kind" in _eb else [])
                    if not isinstance(_slines, list):
                        _slines = []

                    def _rkey(ln: dict[str, Any]) -> tuple[Any, ...]:
                        acct = ln.get("account")
                        return (
                            acct,
                            ln.get("grant_id"),
                            ln.get("row_ordinal") if acct == "row" else None,
                            ln.get("quota_kind"),
                            ln.get("resource"),
                            ln.get("unit"),
                            ln.get("window"),
                            ln.get("bucket_id"),
                        )

                    try:
                        _rmap = {_rkey(x): int(x["amount"]) for x in _rlines}
                        _smap = {_rkey(x): int(x["settled"]) + int(x["released"]) for x in _slines if isinstance(x, dict)}
                        _ok_rec = len(_slines) == len(_rlines) and len(_rmap) == len(_rlines) and _smap == _rmap
                    except (KeyError, TypeError, ValueError):
                        _ok_rec = False
                    if not _ok_rec:
                        out_errs.append(
                            f"D27-FIX-01(4) journal consistency ({ctx} {src_lbl}[{_ei}]): settlement does not reconcile 1-to-1 with prior reservation for {_iid[:12]}"
                        )
            if _ek == "log-head":
                _cptx = _eb.get("checkpoint_txid")
                _lh_h = _eb.get("confirmed_height")
                _lh_bh = _eb.get("block_hash")
                if isinstance(_lh_bh, str) and _lh_bh in blks_j and _lh_h != blks_j[_lh_bh]:
                    out_errs.append(f"D27-FIX-01(6) {ctx} {src_lbl}[{_ei}]: active cached height mismatch")
                if isinstance(_cptx, str) and _cptx in txs_j and isinstance(txs_j[_cptx], dict):
                    _txo = txs_j[_cptx]
                    _tx_h = _txo.get("confirmed_height")
                    _tx_bh = _txo.get("block_hash")
                    _tx_active = (
                        isinstance(_tx_h, int)
                        and not isinstance(_tx_h, bool)
                        and isinstance(_tx_bh, str)
                        and blks_j.get(_tx_bh) == _tx_h
                    )
                    # An orphaned cached head can be re-anchored. An active cached
                    # block must agree with the materialized transaction and its height.
                    if isinstance(_lh_bh, str) and _lh_bh in blks_j:
                        if not _tx_active or type(_lh_h) is not int or _lh_h != _tx_h or _lh_bh != _tx_bh:
                            out_errs.append(
                                f"D27-FIX-01(6) journal consistency ({ctx} {src_lbl}[{_ei}]): cached log-head ({_lh_h},{_lh_bh[:12]}) disagrees with active chain tx {_cptx[:12]} ({_tx_h},{_tx_bh[:12]})"
                            )

    if isinstance(jr_d, dict):
        if isinstance(jr_d.get("initial_entries"), list):
            _audit_entry_list(jr_d["initial_entries"], "initial_entries")
        if isinstance(jr_d.get("sessions"), dict) and root_rb_h is not None:
            for _sk, _sv in jr_d["sessions"].items():
                if isinstance(_sv, dict) and "root_recent_height" in _sv:
                    _rrh_s = _sv["root_recent_height"]
                    if isinstance(_rrh_s, int) and not isinstance(_rrh_s, bool) and _rrh_s != root_rb_h:
                        out_errs.append(
                            f"D27-FIX-01(3) journal consistency ({ctx} sessions[{str(_sk)[:12]}]): root_recent_height={_rrh_s} != chain.blocks[root_grant.recent_block]={root_rb_h}"
                        )
        if isinstance(jr_d.get("log_heads"), dict):
            for _lhk, _lhv in jr_d["log_heads"].items():
                if not isinstance(_lhv, dict):
                    continue
                _cptx = _lhv.get("checkpoint_txid")
                _lh_h = _lhv.get("confirmed_height")
                _lh_bh = _lhv.get("block_hash")
                if isinstance(_lh_bh, str) and _lh_bh in blks_j and _lh_h != blks_j[_lh_bh]:
                    out_errs.append(f"D27-FIX-01(6) {ctx} log_heads[{_lhk}]: active cached height mismatch")
                if isinstance(_cptx, str) and _cptx in txs_j and isinstance(txs_j[_cptx], dict):
                    _txo = txs_j[_cptx]
                    _tx_h = _txo.get("confirmed_height")
                    _tx_bh = _txo.get("block_hash")
                    _tx_active = (
                        isinstance(_tx_h, int)
                        and not isinstance(_tx_h, bool)
                        and isinstance(_tx_bh, str)
                        and blks_j.get(_tx_bh) == _tx_h
                    )
                    # An orphaned cached head can be re-anchored. An active cached
                    # block must agree with the materialized transaction and its height.
                    if isinstance(_lh_bh, str) and _lh_bh in blks_j:
                        if not _tx_active or type(_lh_h) is not int or _lh_h != _tx_h or _lh_bh != _tx_bh:
                            out_errs.append(
                                f"D27-FIX-01(6) journal consistency ({ctx} log_heads[{str(_lhk)[:12]}]): cached log-head ({_lh_h},{_lh_bh[:12]}) disagrees with active chain tx {_cptx[:12]} ({_tx_h},{_tx_bh[:12]})"
                            )
    if isinstance(case_inp, dict):
        for _ek_top in ("entries", "persisted_entries", "initial_entries"):
            if isinstance(case_inp.get(_ek_top), list):
                _audit_entry_list(case_inp[_ek_top], _ek_top)
    return out_errs


# The signed release and deploy workflows stage a fixed list of trusted scripts.
# The fourth report and harness are data here. Never import or execute tagged code.
QUALIFICATION_SHA256 = "a0fe863adf441637372c476203b145e38717b171e6ee7dd27659fe1d4fa96403"


def check_joint_qualification(root: Path) -> None:
    """Verify the reviewed informative snapshot independently of the live program."""
    import copy

    def require(condition, reason):
        if not condition:
            raise ValueError(reason)

    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate JSON key")
        return obj

    def canonical(value):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()

    def digest(raw):
        return hashlib.sha256(raw).hexdigest()

    def file_bytes(rel):
        p = root / rel
        require(p.is_file() and not p.is_symlink(), f"missing regular input {rel}")
        return p.read_bytes()

    raw = file_bytes("conformance/joint-interop-v2-qualification.json")
    report = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    required = set("format status inputs scope decision subject_mapping_version coverage captures capture_sha256 families".split())
    counts = {"P1": 92, "P2": 35, "F1": 11, "F2": 61, "F3": 93, "F4": 414, "F5": 28, "F6": 23, "F7": 112}
    files = [root / "tools/run_joint_interop_qualification.py", *sorted((root / "tools").glob("joint_*"))]
    hashes = {p.relative_to(root).as_posix(): digest(file_bytes(p.relative_to(root))) for p in files}
    records = json.loads(file_bytes("conformance/joint-interop-v2-evidence.json"))["observations"]
    suite = {"suite16/" + r["case_id"] + "/" + r["step_id"]: digest(canonical(r["result"])) for r in records}
    traces = json.loads(file_bytes("conformance/traces-regtest/observed-traces.json"))
    ordered = [("trace11/" + s["id"], digest(canonical(s["result"])))
               for s in traces["trace_11_draft29_v2_curator_artifact_live_mined"]["steps"]]
    prior = "4ca0e67c65b5df75052db061d96f003fcc83240e"
    approved = "ed0834c6c58d6f140b2baac771c4b03b79fa947f"
    component = b"COMPSIG-MLDSA44-Ed25519-SHA512".hex()

    # Independent digests of the three empty-store requests at the fixed Suite 16 clock.
    bindings = {
        "ml-dsa-65": "sha256:255a3162cdc508b347bdb7244c7a6db12e8aa273fd3d563cfd9ec006128a27b4",
        "slh-dsa-sha2-192s": "sha256:d9e918f3657f56c95ba8ece403d35e1176745055319180a44aa7ca011f62e412",
        "ml-dsa-65-2-of-3": "sha256:26f4dfc97f584e64a71c99aa1a8b34143aeaab1ce0913fbd25f907fe3ebfac5f",
    }

    def verify_trust(doc, rows):
        policies = doc["inputs"]["release_issuer_policies"]
        admitted = dict.fromkeys(bindings, 0)
        for source in records:
            case = source["case_id"]
            kind = ("ml-dsa-65-2-of-3" if case.startswith("A3-") else
                    "slh-dsa-sha2-192s" if case.startswith("A1-slh-dsa-sha2-192s-") else "ml-dsa-65")
            data = rows["suite16/" + case + "/" + source["step_id"]]
            require(data["context"]["request_digest"] == bindings[kind], "issuer request binding")
            if source["result"]["verdict"] == "ADMIT":
                issuer = source["result"]["evidence"]["issuer"]
                require(policies[kind] == issuer["role_policy_sha256"], "issuer policy pin")
                admitted[kind] += 1
        require(admitted == doc["coverage"]["suite16_admitted_issuers"] ==
                {"ml-dsa-65": 157, "slh-dsa-sha2-192s": 3, "ml-dsa-65-2-of-3": 6}, "issuer coverage")

    def verify_controls(rows):
        hard = rows["F3", "suite16/B1-hardened/three-heads"]["evidence"]
        mismatch = rows["F2", "issuer/policy-mismatch"]["evidence"]
        require(mismatch["context"]["request_digest"] == bindings["slh-dsa-sha2-192s"]
                and mismatch["configured_policy_sha256"] != mismatch["issuer_policy_sha256"]
                and mismatch["host_rejection"] == "release issuer policy mismatch"
                and mismatch["response_sha256"] == hard["response_sha256"]
                and mismatch["proposed_delta"] == hard["consumer_delta"] and len(mismatch["proposed_delta"]) == 3
                and mismatch["consumer_before"] == mismatch["consumer_after"] == hard["consumer_before"]
                and mismatch["consumer_delta"] == [], "issuer mismatch control")
        single = rows["F3", "suite16/B1-batch-2-to-0/two"]["evidence"]
        strict = rows["F3", "ordered/B1-hardened/three-heads"]["evidence"]["policy"]
        extra = strict["veto_authorities"] + [digest(b"Independent review extra required notary")]
        policies = {"publication": {}, "complete-veto": dict(require_complete_veto=True), "two-notaries": strict,
                    "extra-veto": dict(strict, veto_authorities=extra), "quorum-three": dict(strict, notary_quorum=3)}
        unavailable = "TRUST_VERIFICATION_UNAVAILABLE"
        for name, original, code in (("publication", single, None), ("complete-veto", single, unavailable),
                                     ("two-notaries", hard, None), ("extra-veto", hard, unavailable),
                                     ("quorum-three", hard, "ARTIFACT_POLICY_DENIED")):
            row = rows["F3", "local/" + name]
            e, pair = row["evidence"], row["measured"]
            require(e["policy"] == policies[name]
                    and all(e[k] == original[k] for k in ("source", "result_sha256", "frame_sha256", "consumer_before"))
                    and pair["A"]["verdict"] == "ADMIT" and pair["B"]["refusal_code"] == code
                    and pair["B"]["verdict"] == ("refuse" if code else "admit")
                    and pair["B"]["writes"] == len(e["consumer_delta"])
                    and e["consumer_delta"] == ([] if code else original["consumer_delta"])
                    and e["consumer_after"] == original["consumer_before" if code else "consumer_after"],
                    "local veto controls")

        # Every reported Curator write spans exactly one state change after the witnessed settlement.
        steps = ("executor-settlement", "settle-without-effect", "record_effect", "settled")
        require(tuple(name for family, name in rows if family == "F6" and name in steps) == steps,
                "settlement order")
        state = "curator/seallink-invocations.json"
        executor = rows["F6", "executor-settlement"]
        start = executor["evidence"]["before"]
        previous = executor["evidence"]["after"]
        require(start == rows["F7", "L2/inspect"]["evidence"]["before"]
                and previous == rows["F7", "ack/inspect"]["evidence"]["before"]
                and start[state] == previous[state] and executor["measured"] ==
                {"A": dict(verdict="ADMIT", refusal_code=None, writes=1)}, "executor settlement")
        denied = dict(verdict="refuse", refusal_code="DELEGATION_VERIFICATION_FAILED",
                      reason="f7_recovery_incomplete", writes=0)
        success = dict(verdict="admit", refusal_code=None, writes=1)
        for name, decision, counters in (("settle-without-effect", denied, [1, 0, 0]),
                                         ("record_effect", success, [1, 1, 0]), ("settled", success, [1, 1, 1])):
            row = rows["F6", name]
            e = row["evidence"]
            op, = e["state"]["operations"]
            current = e["after"]
            delta = {k for k in previous.keys() | current.keys() if previous.get(k) != current.get(k)}
            require(e["before"] == previous and digest(canonical(e["state"])) == current[state]
                    and delta == ({state} if decision["writes"] else set()) and e["dispatch"] is False
                    and e["phase"] == ("record_effect" if name == "record_effect" else "settle_invocation_v2")
                    and e["reservation_sha256"] == digest(canonical(executor["evidence"]["hold"]))
                    and canonical(row["measured"]) == canonical({"B": decision})
                    and [op[k] for k in ("dispatch_count", "effect_count", "settlement_count")] == counters,
                    "ordered Curator settlement")
            previous = current
        require(previous == rows["F7", "L2/settled-images"]["evidence"]["go"]
                and previous == rows["F7", "ack/repair"]["evidence"]["after"], "settled image")

        hold = rows["F7", "session-60s/reopened"]["evidence"]["hold"]
        debit = hold["buckets"][1]
        post = rows["F7", "session-60s/post-close"]
        credit, = [x for x in post["measured"]["C"]["quota_buckets_delta"] if x["account"] == "session"]
        retry = rows["F7", "session-60s/retry"]
        images = rows["F7", "session-60s/post-close-images"]["evidence"]
        require(rows["F7", "session-60s/signed-close"]["measured"]["A"]["writes"] == 1
                and debit["account"] == "session" and debit["window"] == credit["window"] == "seconds:60"
                and debit["bucket_id"] == credit["bucket_id"] == "sec:1765756800"
                and debit["session_id"] == credit["session_id"] and credit["released"] == debit["amount"] == "1"
                and post["evidence"]["now_unix"] == 1765756920
                and post["evidence"]["after"] == images["python_and_curator"] == images["go"]
                and post["evidence"]["after"] == retry["evidence"]["before"] == retry["evidence"]["after"]
                and retry["measured"]["C"]["idempotent_replay"] is True
                and retry["measured"]["C"]["quota_buckets_delta"] == [] and retry["measured"]["C"]["writes"] == 0,
                "session rollover")

    def verify(doc):
        require(set(doc) == required and doc["format"] == "seallink-joint-interop-v2-qualification/1",
                "unknown qualification contract")
        require(doc["subject_mapping_version"] == "seallink-payload-sha256", "wrong subject mapping")
        pins = doc["inputs"]
        require(pins["seallink"]["commit"] == "a51546424ccb0d9b9d6c476742d6df0501b51e75"
                and pins["f7"]["commit"] == "e24802dc33a8ea5ca949970b7af77946a3a62b2e"
                and pins["f7"]["binary_sha256"] == "8e54d4928c8e1a29a810fd0267247f21db461601d3d0bd89000493b63667a92f"
                and pins["toolchain"]["tlc_sha256"] == "660e7b331afbf57249801377f8352d12d953c838bf94e1dedd6b4c42bc6766c8"
                and pins["toolchain_sha256"] == digest(canonical(pins["toolchain"])), "input identity")
        require(pins["harness_sha256"] == hashes, "stale harness")
        require(doc["scope"]["independent"] == "F7 recovery only" and doc["scope"]["rc1_dual_impl"] is False
                and doc["scope"]["fresh_mining"] is False, "invalid qualification scope")
        require(doc["decision"]["option"] == 1 and doc["decision"]["prior_pin"]["commit"] == prior
                and doc["decision"]["prior_matches"] == 17, "unresolved SSH decision")
        groups = doc["families"]
        require(set(groups) == set(counts) and doc["coverage"]["cases"] == counts, "missing qualification family")
        observations, steps, identities = {}, [], {}
        for family, cases in groups.items():
            require(len(cases) == counts[family], "missing qualification case")
            for item in cases:
                require(set(item) == {"id", "expected", "measured", "evidence", "evidence_sha256"}, "open row")
                key = family, item["id"]
                require(key not in identities, "duplicate qualification case")
                identities[key] = item
                actual = item["measured"]
                require(bool(actual) and set(actual) == set(item["expected"]), "missing paired outcome")
                require(canonical(actual) == canonical(item["expected"]), "contradictory qualification outcome")
                evidence = item["evidence"]
                require(bool(evidence) and digest(canonical(evidence)) == item["evidence_sha256"], "stale evidence")
                if item["id"].startswith("suite16/"):
                    require(set(actual) == {"A", "B"}, "missing consumer")
                    observations[item["id"]] = evidence["result_sha256"]
                if item["id"].startswith("trace11/"):
                    steps.append((item["id"], evidence["result_sha256"]))
                if family == "F7" and "C" in actual:
                    require(actual["C"]["allow_resubmit"] is False, "unapproved resubmission")
                    start, end = evidence["before"], evidence["after"]
                    changed = sorted(k for k in start.keys() | end.keys() if start.get(k) != end.get(k))
                    require(changed == evidence["changed"] and "executor/effects.json" not in changed, "file delta")
        require(len(suite) == 470 and suite == observations and len(ordered) == 15 and ordered == steps,
                "missing or stale producer observation")
        verify_trust(doc, {name: item["evidence"] for (_, name), item in identities.items() if name in suite})
        verify_controls(identities)
        require(doc["coverage"]["go_recovery"] == sum("C" in row["measured"] for row in groups["F7"]) == 96
                and doc["coverage"]["recovery_images"] ==
                sum("comparison" in row["measured"] for row in groups["F7"]) == 9, "recovery coverage")
        blobs = doc["captures"]
        require(set(blobs) == {"grant", "invocation", "uncertain", "admit", "refuse"} and
                {k: digest(canonical(v)) for k, v in blobs.items()} == doc["capture_sha256"], "signed capture digest")
        goldens = [r["evidence"] for r in groups["P2"] if "curator_id" in r["evidence"]]
        ssh = identities["P2", "D-ssh-mldsa44-ed25519-valid"]["evidence"]
        require(pins["curator"]["commit"] == doc["decision"]["approved_successor"] == approved
                and pins["curator"]["tree"] == "92a21a6fcd763cec5f422923f4d815d8de5c1072"
                and pins["curator"]["ci"] == [52936484723, 52939551254], "unapproved Curator input")
        require(len(goldens) == 18 and all(row["seal"]["ctx_hex"] == row["curator"]["ctx_hex"] for row in goldens)
                and ssh["seal"]["ctx_hex"] == component and doc["coverage"]["context_matches"] == 18,
                "raw SSH observations")
        require(doc["status"] == "draft29_python_and_f7_qualified_not_rc1_full_dual_impl",
                "unresolved P2 or provisional status")
        for row in goldens:
            for field in ("content_addr", "object_id", "role_policy_sha256", "signing_digest_hex", "profile"):
                require(row["seal"][field] == row["curator"][field], "signed identity mismatch")

    verify(report)
    # Check complete bytes after the semantic checks. The linter does not enter
    # the harness manifest, so pinning the handoff here introduces no hash cycle.
    require(digest(raw) == QUALIFICATION_SHA256, "unreviewed qualification bytes")
    for rel, expected in report["inputs"]["protected_sha256"].items():
        require(digest(file_bytes(rel)) == expected, f"stale joint input {rel}")

    def reject(reason, plant):
        changed = copy.deepcopy(report)
        plant(changed)
        try:
            verify(changed)
        except ValueError as exc:
            require(str(exc) == reason, "wrong rejection for " + reason)
        else:
            raise ValueError("accepted invalid report: " + reason)

    def edit(family, name, mutate):
        def plant(doc):
            row = next(r for r in doc["families"][family] if r["id"] == name)
            mutate(row["evidence"])
            row["evidence_sha256"] = digest(canonical(row["evidence"]))
        return plant

    def reverse_settlement(doc):
        rows = doc["families"]["F6"]
        i = next(i for i, row in enumerate(rows) if row["id"] == "record_effect")
        rows[i], rows[i + 1] = rows[i + 1], rows[i]

    # The checked-in bytes are the positive control. Every mutation must fail for the specified reason.
    reject("unknown qualification contract", lambda d: d.update(candidate_commit="0" * 40))
    reject("missing qualification family", lambda d: d["families"].pop("F7"))
    reject("missing qualification case", lambda d: d["families"]["F4"].pop())
    reject("duplicate qualification case", lambda d: d["families"]["P1"][1].update(id="A-name-98"))
    reject("missing paired outcome", lambda d: d["families"]["P1"][0]["measured"].pop("B"))
    reject("contradictory qualification outcome",
           lambda d: d["families"]["P1"][0]["measured"]["A"].update(writes=1))
    reject("stale harness", lambda d: d["inputs"]["harness_sha256"].clear())
    reject("invalid qualification scope", lambda d: d["scope"].update(rc1_dual_impl=True))
    reject("signed capture digest", lambda d: d["captures"]["admit"]["sigs"][0].update(sig="AA"))
    reject("unresolved SSH decision", lambda d: d["decision"].update(option=2))
    reject("raw SSH observations", lambda d: d["coverage"].update(context_matches=0))
    reject("unapproved Curator input", lambda d: d["inputs"]["curator"].update(commit=prior))
    reject("unresolved P2 or provisional status",
           lambda d: d.update(status="provisional_pending_curator_ssh_context_repin"))
    # Rehash each changed row so only a semantic check can reject these regressions.
    reject("issuer request binding", edit("F2", "suite16/A1-slh-dsa-sha2-192s-package/published",
           lambda e: e["context"].update(request_digest=bindings["ml-dsa-65"])))
    reject("issuer policy pin", lambda d: d["inputs"]["release_issuer_policies"].update({"ml-dsa-65-2-of-3": "0" * 64}))
    reject("issuer mismatch control", edit("F2", "issuer/policy-mismatch",
           lambda e: e.update(consumer_delta=e["proposed_delta"])))
    reject("local veto controls", edit("F3", "local/extra-veto", lambda e: e.update(policy={})))
    pending = next(r for r in report["families"]["F6"] if r["id"] == "record_effect")["evidence"]["before"]
    reject("settlement order", reverse_settlement)
    reject("ordered Curator settlement", edit("F6", "settled", lambda e: e.update(before=pending)))
    reject("session rollover", edit("F7", "session-60s/post-close", lambda e: e.update(now_unix=1765756800)))


def main() -> int:
    parser = argparse.ArgumentParser(description="SealLink specification consistency, schema, and executable verifier linter.")
    parser.add_argument("--strict", action="store_true", help="Treat all warnings (e.g., uncited refusal codes or object types) as errors.")
    parser.add_argument("--require-jsonschema", action="store_true", help="Fail if 'jsonschema' package is unavailable.")
    parser.add_argument("--fail-fast", action="store_true", help="Stop immediately on first error (used by mutation_audit.py; surviving mutants still run all checks).")
    parser.add_argument("--vectors-only", action="store_true", help="Skip Python self_test() and Python monkeypatch mutation suites; validate strictly against published vectors/*.json + schemas/ (D20-DEC-10).")
    parser.add_argument("--emit-ndjson", default=None, metavar="PATH", help="Write canonical Restricted-JCS LF-terminated NDJSON conformance results across all 16 suites to PATH (vectors/RUNNERS.md §7).")
    parser.add_argument("--check-qualification", action="store_true",
                        help="Only validate the informative joint report and its offline rejection controls.")
    args = parser.parse_args()
    if args.check_qualification and (args.vectors_only or args.emit_ndjson or args.strict or args.fail_fast):
        parser.error("--check-qualification is a standalone structural check")

    errors: list[str] = []
    warnings: list[str] = []

    # Keep portable scoring confined to the published suites and schemas.
    if args.check_qualification or (args.strict and not args.vectors_only):
        try:
            check_joint_qualification(ROOT)
        except (ValueError, OSError, KeyError, IndexError, TypeError, ImportError, AttributeError) as exc:
            print(f"Joint qualification failed: {exc}", file=sys.stderr)
            return 1
        if args.check_qualification:
            print("PASS: offline joint report structure and negative controls")
            return 0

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

    # 1. Load registries & enforce exact 11-registry normative allowlist (Q7d: zero exploratory-draft leakage!)
    registries: dict[str, Any] = {}
    actual_reg_files = sorted((ROOT / "registry").glob("*.json"))
    actual_reg_names = [p.name for p in actual_reg_files]
    if actual_reg_names != sorted(NORMATIVE_REGISTRIES):
        errors.append(
            f"registry/ allowlist violation: found {actual_reg_names}, expected exact 11 normative registries {sorted(NORMATIVE_REGISTRIES)}"
        )
    for p in actual_reg_files:
        data = load_json(p, errors)
        if data is not None:
            if isinstance(data, dict) and data.get("status") == "exploratory-draft":
                errors.append(f"Exploratory draft registry forbidden inside normative registry/: {p.name}")
            registries[p.name] = data

    module_document = registries.get("modules.json", {})
    check_module_graph(module_document, errors)
    if not isinstance(module_document, dict) or not isinstance(module_document.get("modules"), list) or any(not isinstance(n, dict) or not isinstance(n.get("id"), str) for n in module_document["modules"]) or {n["id"] for n in module_document["modules"]} != PR1_MODULE_IDS:
        errors.append("modules: expected exact 11 target module IDs")
    if not args.vectors_only:
        try:
            module_graph_self_test(module_document)
        except AssertionError as exc:
            errors.append(f"module_graph_self_test failed: {exc}")

    # Build NON_REFUSAL_IDENTIFIERS dynamically from opreturn-actions.json
    non_refusal_ids = set(BASE_NON_REFUSAL_IDENTIFIERS)
    if "opreturn-actions.json" in registries:
        for act in registries["opreturn-actions.json"].get("actions", []):
            non_refusal_ids.add(act["name"])

    # 2. Load schemas & conformance/schemas/*.schema.json and validate all $refs (D20-DEC-10)
    schemas: dict[str, dict[str, Any]] = {}
    for p in sorted((ROOT / "schemas").glob("*.schema.json")):
        data = load_json(p, errors)
        if data is not None:
            schemas[p.name] = data
    conformance_schemas: dict[str, dict[str, Any]] = {}
    for p in sorted((ROOT / "conformance" / "schemas").glob("*.schema.json")):
        data = load_json(p, errors)
        if data is not None:
            conformance_schemas[p.name] = data
    all_audit_schemas: list[tuple[str, str, dict[str, Any]]] = (
        [(f"schemas/{k}", k, v) for k, v in sorted(schemas.items())]
        + [(f"conformance/schemas/{k}", k, v) for k, v in sorted(conformance_schemas.items())]
    )

    # 2b. Portable regex audit across all schemas & conformance/schemas (B5 + D20-DEC-10: forbid {m,n}/{n} quantifiers > 1000 incompatible with Go RE2 / Rust regex)
    def _audit_portable_regex(node: Any, srel: str, path: str = "#") -> None:
        if isinstance(node, dict):
            pat = node.get("pattern")
            if isinstance(pat, str):
                for m_q in re.finditer(r"\{(\d+)(?:,(\d*))?\}", pat):
                    hi_s = m_q.group(2) if m_q.group(2) is not None else m_q.group(1)
                    if hi_s and int(hi_s) > 1000:
                        errors.append(f"Non-portable regex quantifier '{m_q.group(0)}' (> 1000, breaks Go RE2) in {srel}{path}: {pat!r}")
            for k_s, v_s in node.items():
                if k_s == "patternProperties" and isinstance(v_s, dict):
                    for pk_s, pv_s in v_s.items():
                        for m_q in re.finditer(r"\{(\d+)(?:,(\d*))?\}", pk_s):
                            hi_s = m_q.group(2) if m_q.group(2) is not None else m_q.group(1)
                            if hi_s and int(hi_s) > 1000:
                                errors.append(f"Non-portable patternProperties regex quantifier in {srel}{path}: {pk_s!r}")
                        _audit_portable_regex(pv_s, srel, f"{path}/patternProperties/{pk_s}")
                else:
                    _audit_portable_regex(v_s, srel, f"{path}/{k_s}")
        elif isinstance(node, list):
            for idx_s, it_s in enumerate(node):
                _audit_portable_regex(it_s, srel, f"{path}/{idx_s}")

    all_schema_by_name = dict(schemas)
    all_schema_by_name.update(conformance_schemas)
    for srel, name, schema in all_audit_schemas:
        _audit_portable_regex(schema, srel)
        refs: list[str] = []
        walk_refs(schema, refs)
        for ref in refs:
            if "#" in ref:
                file_part, ptr = ref.split("#", 1)
                ptr = "#" + ptr
            else:
                file_part, ptr = ref, "#"
            if file_part.startswith("https://"):
                target_name = file_part.rsplit("/", 1)[-1]
            else:
                target_name = file_part.rsplit("/", 1)[-1] if file_part else name
            if target_name not in all_schema_by_name:
                errors.append(f"Unresolved schema $ref '{ref}' in {srel}")
                continue
            if not resolve_pointer(all_schema_by_name[target_name], ptr):
                errors.append(f"Unresolved JSON pointer '{ref}' in {srel}")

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
                consts = find_type_consts(target_node, schemas[sname], documents=schemas)
                v2_groups = {
                    "#/$defs/StatementEnvelopeV2": {"seallink-statement/2"},
                    "#/$defs/SessionOpenEnvelopeV2": {"seallink-session-open/2"},
                    "#/$defs/RoleIssuedEnvelopeV2": {"seallink-manifest/2", "seallink-statement/2",
                                                    "seallink-transport-binding/2", "seallink-grant/2", "seallink-release/2", "seallink-notary/2",
                                                    "seallink-credential/2", "seallink-credential-withdrawal/2",
                                                    "seallink-log-checkpoint/2", "seallink-log-revocation/2", "seallink-log-reinstatement/2",
                                                    "seallink-assent/2", "seallink-termination/2", "seallink-session-open/2"},
                    "#/$defs/ControllerSignedEnvelopeV2": {"seallink-controller-record/2", "seallink-credential-break/2"},
                    "#/$defs/DirectKeyEnvelopeV2": {"seallink-invocation/2", "seallink-receipt/2", "seallink-owner-command/2",
                                                   "seallink-auth-challenge/2", "seallink-auth-upgrade/2", "seallink-statement/2",
                                                   "seallink-session-open/2", "seallink-migration/2"},
                }
                expected_consts = v2_groups.get(ptr) if sname == "wire-v2.schema.json" and entry.get("profile") == "seallink_v2" else {t}
                if consts != expected_consts or t not in consts:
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
        expected_pq = {
            "ml-dsa-44": (1312, 2420, 16, 2, "lattice", "optional_v2"),
            "ml-dsa-65": (1952, 3309, 16, 3, "lattice", "mti_v2"),
            "ml-dsa-87": (2592, 4627, 12, 5, "lattice", "optional_v2"),
            "slh-dsa-sha2-128s": (32, 7856, 8, 1, "hash", "optional_v2"),
            "slh-dsa-sha2-192s": (48, 16224, 4, 3, "hash", "mti_v2"),
            "p256+ml-dsa-65": (1985, 3373, 16, 3, "hybrid", "optional_v2"),
            "ssh-mldsa44-ed25519": (1344, 2484, 16, 2, "hybrid", "optional_v2"),
        }
        v2_entries = [a for a in ca_algs if a.get("profile") == "seallink_v2"]
        pq_entries = [a for a in v2_entries if a.get("family") == "signature"]
        kems = [a for a in v2_entries if a.get("family") == "kem"]
        expected_kem = {
            "ml-kem-768": ("lattice", 1184, 1088, 32),
            "x25519+ml-kem-768": ("hybrid", 1216, 1120, None),
        }
        if len(v2_entries) != 9 or len(kems) != 2 or {a.get("id") for a in kems} != set(expected_kem):
            errors.append("crypto-algorithms.json: exact seven signatures and two transport KEMs required")
        for kem in kems:
            actual = tuple(kem.get(k) for k in ("crypto_family", "pubkey_bytes", "ciphertext_bytes", "shared_secret_bytes"))
            if (actual != expected_kem.get(kem["id"]) or kem.get("pq_category") != 3
                    or kem.get("encoding") != "base64url" or kem.get("usage") != ["transport_binding"]
                    or kem.get("status") != "optional_v2" or kem.get("module") != "core"
                    or (kem["id"] == "x25519+ml-kem-768" and "shared_secret_bytes" in kem)):
                errors.append(f"crypto-algorithms.json: wrong public transport pin parameters for {kem['id']}")
        if len(pq_entries) != 7 or {a.get("id") for a in pq_entries} != set(expected_pq):
            errors.append("crypto-algorithms.json: exact seven active PQ/hybrid v2 algorithm entries required")
        for entry in pq_entries:
            actual = tuple(entry.get(field) for field in ("pubkey_bytes", "sig_bytes", "max_n", "pq_category", "crypto_family", "status"))
            if actual != expected_pq.get(entry.get("id")) or entry.get("encoding") != "base64url":
                errors.append(f"crypto-algorithms.json: frozen v2 sizes/category/family/status/encoding mismatch for {entry.get('id')}")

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
            if t in DOMAIN_ONLY_TAGS or (path.name == "SPEC-00-architecture.md" and t in PROPOSED_V2_TYPES | PROPOSED_V2_DOMAINS and t not in registered_types):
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

    # 5c. M-7 / F-12a / D20-DEC-10: Scan ALL quoted REFUSAL_PREFIXES literals across Python verifier/ref/adapter against registry/refusal-codes.json!
    py_non_refusal = set(non_refusal_ids) | {
        "OK", "ADMIT", "REFUSE", "UNCERTAIN", "ADMIT_WARD", "ADMIT_AUTONOMOUS",
        "NAME_NEW", "NAME_FIRSTUPDATE", "NAME_UPDATE", "SINGLE_USE_CONSUMED",
        "ALL_OPTIONAL_MODULES", "ACTION_PROFILES", "EMPTY_BATCH_ROOT", "EMPTY_CHECKPOINTS_ROOT",
        "SMT_EMPTY_ROOT", "P2A_SCRIPTPUBKEY", "CLAUSE_LF_PATHS", "ALLOW_LF_BY_TYPE",
    }
    py_ref_re = re.compile(r"""['"]((?:""" + "|".join(REFUSAL_PREFIXES) + r""")[A-Z0-9_]+)['"]""")
    for py_path in (
        ROOT / "tools" / "seallink_verifier.py",
        ROOT / "tools" / "seallink_ref.py",
        ROOT / "tools" / "nc_rpc_adapter.py",
    ):
        if py_path.exists():
            py_txt = py_path.read_text(encoding="utf-8")
            for ln_no, line in enumerate(py_txt.splitlines(), 1):
                for m_pr in py_ref_re.finditer(line):
                    cand_c = m_pr.group(1)
                    if cand_c in py_non_refusal or cand_c.endswith("_"):
                        continue
                    if cand_c not in registered_codes:
                        errors.append(f"{py_path.relative_to(ROOT)}:{ln_no}: unregistered refusal code '{cand_c}'")

    # 5c2. D20-FIX-25: Audit decisions/ADR-*.md and decisions/README.md for unregistered refusal codes, undeclared rule IDs, and broken ADR links!
    decisions_dir = ROOT / "decisions"
    if decisions_dir.is_dir():
        adr_non_refusal = set(non_refusal_ids) | {
            "NAME_NEW", "NAME_FIRSTUPDATE", "NAME_UPDATE", "NAME_ANYUPDATE", "NAME_EXPIRATION",
            "SEAL_SPEND_EVIDENCE",  # ADR-004 explicitly documents rejected external proposal name
        }
        for adr_p in sorted(decisions_dir.glob("*.md")):
            adr_rel = str(adr_p.relative_to(ROOT))
            adr_txt = adr_p.read_text(encoding="utf-8")
            for ln_no, line in enumerate(adr_txt.splitlines(), 1):
                for c in CODE_RE.findall(line):
                    if c.endswith("_") or c in adr_non_refusal:
                        continue
                    if c not in registered_codes:
                        errors.append(f"{adr_rel}:{ln_no}: unregistered refusal code '{c}'")
                for rid_a in VECTOR_RULE_ID_RE.findall(line):
                    if rid_a not in rule_locations:
                        errors.append(f"{adr_rel}:{ln_no}: undeclared rule ID '{rid_a}'")
            if adr_p.name == "README.md":
                for m_lk in re.finditer(r"\[ADR-\d+\]\(([^)]+)\)", adr_txt):
                    tgt_adr = (decisions_dir / m_lk.group(1)).resolve()
                    if not tgt_adr.is_file() or not tgt_adr.is_relative_to(decisions_dir.resolve()):
                        errors.append(f"decisions/README.md: broken ADR link '{m_lk.group(1)}'")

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

    for _srel_c, sname_c, sdoc_c in all_audit_schemas:
        _audit_closed_objects(sdoc_c, sname_c)

    # (c2) D18-B12 / D19-DEC-10A: Inspect every runner schema in MatrixCase/SecurityCase allOf -> then.properties.inputs
    #      to verify ZERO empty {} or open runner input stubs exist, AND verify object-types.json parity!
    rc_sch = schemas.get("runner-contract.schema.json", {})
    if isinstance(rc_sch, dict):
        rc_defs = rc_sch.get("$defs", {})
        checked_runners = 0
        for case_def_k, expected_cnt in (("MatrixCase", 18), ("SecurityCase", 43)):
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
        if checked_runners < 61:
            errors.append(f"D18-B12: checked only {checked_runners} runner input schemas in runner-contract.schema.json (expected >= 61)")
    if "object-types.json" in registries:
        reg_internal = set(registries["object-types.json"].get("reserved_internal_domains", []))
        overlap = DOMAIN_ONLY_TAGS & registered_types
        if overlap:
            errors.append(f"SL-ARCH-010: domain-only tags collide with registered object types: {sorted(overlap)}")
        if reg_internal != set(DOMAIN_ONLY_TAGS):
            errors.append(f"SL-ARCH-010: registry/object-types.json reserved_internal_domains mismatch with DOMAIN_ONLY_TAGS: diff={sorted(reg_internal ^ set(DOMAIN_ONLY_TAGS))}")
        ot_by_name: dict[str, dict[str, Any]] = {}
        for ot_e in registries["object-types.json"].get("types", []):
            ot_n = ot_e.get("type")
            if isinstance(ot_n, str):
                ot_by_name[ot_n] = ot_e
            mb = ot_e.get("max_bytes")
            if not isinstance(mb, int) or mb <= 0 or mb > 4194304:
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
        for srel_v, sname, sdoc in all_audit_schemas:
            sid = sdoc.get("$id", "")
            expected_sub = f"/releases/v{cur_ver}/{srel_v}"
            if expected_sub not in sid:
                errors.append(f"{srel_v}: $id '{sid}' does not match current version v{cur_ver} (expected '{expected_sub}')")
            ext_refs: list[str] = []
            walk_refs(sdoc, ext_refs)
            for er_ref in ext_refs:
                if er_ref.startswith("https://seallink.org/releases/v") and f"/releases/v{cur_ver}/" not in er_ref:
                    errors.append(f"{srel_v}: stale $ref version '{er_ref}' (expected v{cur_ver})")
        ver_check_files = list(normative_files) + [ROOT / "CONFORMANCE.md", ROOT / "vectors" / "RUNNERS.md"] + sorted((ROOT / "guides").glob("*.md"))
        for vpath in ver_check_files:
            if not vpath.exists():
                continue
            vtxt = vpath.read_text(encoding="utf-8")
            for m in re.finditer(r"\b1\.0\.0-(?:draft\.\d+|rc\.?\d+)\b", vtxt):
                if m.group(0) != cur_ver:
                    errors.append(f"{vpath.relative_to(ROOT)}: stale protocol version '{m.group(0)}' (expected '{cur_ver}')")
                    break

    # 7. Load, cryptographically verify, and LIVE-EXECUTE all vectors/
    vectors: dict[str, dict[str, Any]] = {}
    for p in sorted((ROOT / "vectors").glob("*.json")):
        try:
            check_vector_size(p.name, p.stat().st_size)
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
            continue
        if p.name == curator.SUITE_NAME:
            # Reject cyclic, conflicting or excessive expansion before any consumer follows a reference.
            try:
                data = curator.strict_load(p.read_bytes())
                curator.validate_table(data)
                vectors[p.name] = data
            except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError) as exc:
                errors.append(f"{p.name}: {str(exc)[:220]}")
            continue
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
                if rk == "expected_refusal" and rv == "" and ctx.startswith((pqv.SUITE_NAME, cv2.SUITE_NAME, core.SUITE_NAME, products.SUITE_NAME, curator.SUITE_NAME)) and node.get("expected_verdict") == "PASS":
                    continue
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

    # 7c. D18-DEC-4 / D19-DEC-10A / D20-FIX-19 / D22-FIX-18: Global ChainView Physical-Coherence & Witness Profile W Gate!
    def _audit_chainview_integrity(
        ch_d: dict[str, Any],
        ctx: str,
        *,
        is_positive: bool,
        allow_malformed: bool = False,
        bundle_ctx: dict[str, Any] | None = None,
        extra_contract_assents: list[tuple[str, dict[str, Any], list[dict[str, Any]]]] | None = None,
    ) -> None:
        if is_positive and allow_malformed:
            errors.append(f"D23-FIX-10 physical consistency ({ctx}): allow_malformed_chain=true is strictly forbidden on positive cases")
        blocks = ch_d.get("blocks")
        th = ch_d.get("tip_hash")
        th_h = ch_d.get("tip_height")
        valid_tip_h = isinstance(th_h, int) and not isinstance(th_h, bool)
        if not allow_malformed and isinstance(blocks, dict):
            vals = list(blocks.values())
            if len(set(vals)) != len(vals):
                errors.append(f"D22-FIX-18 physical consistency ({ctx}): blocks maps two distinct hashes to the same height")
            if isinstance(th, str) and valid_tip_h and th in blocks and blocks[th] != th_h:
                errors.append(f"D22-FIX-18 physical consistency ({ctx}): blocks[tip_hash]={blocks[th]} != tip_height={th_h}")
            if valid_tip_h:
                for b_hk, b_hv in blocks.items():
                    if isinstance(b_hv, int) and not isinstance(b_hv, bool) and b_hv > th_h:
                        errors.append(f"D22-FIX-18 physical consistency ({ctx}): future active block {str(b_hk)[:12]} at h={b_hv} > tip_height={th_h}")
        if not allow_malformed and valid_tip_h and isinstance(th, str):
            ob = ch_d.get("observation_bracket")
            if isinstance(ob, dict):
                if ob.get("consistent") is False:
                    errors.append(f"D23-FIX-10 physical consistency ({ctx}): observation_bracket.consistent=false without allow_malformed_chain=true")
                for bk_k in ("start", "end"):
                    ep_b = ob.get(bk_k)
                    if isinstance(ep_b, dict):
                        if ep_b.get("height") != th_h or ep_b.get("hash") != th:
                            errors.append(
                                f"D22-FIX-18 physical consistency ({ctx}): observation_bracket.{bk_k}="
                                f"({ep_b.get('height')},{str(ep_b.get('hash'))[:12]}) != tip=({th_h},{th[:12]})"
                            )
            rbt = ch_d.get("rebracket_tip")
            if isinstance(rbt, dict):
                if rbt.get("height") != th_h or rbt.get("hash") != th:
                    errors.append(
                        f"D23-FIX-10 physical consistency ({ctx}): rebracket_tip="
                        f"({rbt.get('height')},{str(rbt.get('hash'))[:12]}) != tip=({th_h},{th[:12]})"
                    )
        txs = ch_d.get("txs")
        if not isinstance(txs, dict):
            return
        errors.extend(audit_d27_fix01_chain_txs(ch_d, ctx, allow_malformed=allow_malformed))
        # Track physical-chain invariants across ALL positive AND non-exempt negative fixtures (D23-FIX-10):
        #   (1) <=1 confirmed spender per (txid, vout) across txs AND names/name_registrations
        #   (2) funding_h <= spend_h on every confirmed spend (acyclic if equal) & no confirmed spend of mempool parent
        #   (3) single monotonic MTP(11) per height across tip_median_time_past, block_times, txs, names, name_registrations (positives)
        #   (4) single confirming block (height, hash) per txid, confirmed_height <= tip_height (positives)
        #   (5) single scriptPubKey per outpoint between txs, opreturns[], and names/name_registrations + zero duplicate registrations
        #   (6) materialized indexed zero-value outputs[] (no bare opreturn_hex shortcuts on positives)
        #   (7) bidirectional spent_by_txid <-> inputs[] parity + temporal h_spender >= h_output
        #   (8) name_history <-> txs parity (opreturn_hex, prev_input, linearity, concrete owner_policy, firstupdate_self_funded OP_NAME_NEW)
        confirmed_spenders: dict[tuple[str, int], str] = {}
        same_h_deps: dict[str, set[str]] = {}
        mtp_by_height: dict[int, int] = {}
        tx_block_loc: dict[str, tuple[int, str]] = {}
        raw_btimes = ch_d.get("block_times")
        if (is_positive or not allow_malformed) and isinstance(raw_btimes, dict):
            for hk_bt, hv_bt in raw_btimes.items():
                if isinstance(hv_bt, int) and not isinstance(hv_bt, bool):
                    try:
                        h_bt_int = int(hk_bt)
                        if is_positive and not allow_malformed and valid_tip_h and h_bt_int > th_h:
                            errors.append(f"D21-FIX-20 physical consistency ({ctx}): block_times height {h_bt_int} > tip_height={th_h}")
                        prev_bt_m = mtp_by_height.get(h_bt_int)
                        if prev_bt_m is not None and prev_bt_m != hv_bt:
                            errors.append(f"D20-FIX-19 physical consistency ({ctx}): conflicting block_times MTP at h={h_bt_int} ({hv_bt} != {prev_bt_m})")
                        else:
                            mtp_by_height[h_bt_int] = hv_bt
                    except ValueError:
                        pass
        tip_mtp = ch_d.get("tip_median_time_past")
        tip_ht = ch_d.get("tip_header_time")
        bhh_v = ch_d.get("best_header_height")
        if is_positive and not allow_malformed and valid_tip_h:
            if isinstance(bhh_v, int) and not isinstance(bhh_v, bool) and bhh_v < th_h:
                errors.append(f"D21-FIX-20 physical consistency ({ctx}): best_header_height={bhh_v} < tip_height={th_h}")
            if (
                isinstance(tip_mtp, int) and not isinstance(tip_mtp, bool)
                and isinstance(tip_ht, int) and not isinstance(tip_ht, bool)
                and tip_mtp > tip_ht
            ):
                errors.append(f"D21-FIX-20 physical consistency ({ctx}): tip_median_time_past={tip_mtp} > tip_header_time={tip_ht}")
        if (is_positive or not allow_malformed) and valid_tip_h and isinstance(tip_mtp, int) and not isinstance(tip_mtp, bool):
            prev_tmtp = mtp_by_height.get(th_h)
            if prev_tmtp is not None and prev_tmtp != tip_mtp:
                errors.append(f"D20-FIX-19 physical consistency ({ctx}): conflicting tip_median_time_past at h={th_h} ({tip_mtp} != {prev_tmtp})")
            else:
                mtp_by_height[th_h] = tip_mtp
        for txid_k, tx_v in txs.items():
            if not isinstance(tx_v, dict):
                continue
            tx_h = tx_v.get("confirmed_height")
            tx_confirmed = isinstance(tx_h, int) and not isinstance(tx_h, bool)
            tx_bh = tx_v.get("block_hash")
            if is_positive and "opreturn_hex" in tx_v:
                errors.append(f"D20-FIX-19 physical consistency ({ctx} tx {txid_k[:12]}): positive fixture MUST use indexed outputs[] instead of bare opreturn_hex")
            if tx_confirmed and (is_positive or not allow_malformed):
                if is_positive:
                    if not allow_malformed and valid_tip_h and tx_h > th_h:
                        errors.append(f"D20-FIX-19 physical consistency ({ctx} tx {txid_k[:12]}): confirmed_height={tx_h} > tip_height={th_h}")
                    if isinstance(tx_bh, str):
                        tx_block_loc[txid_k] = (tx_h, tx_bh)
                        if not allow_malformed and isinstance(blocks, dict) and blocks.get(tx_bh) != tx_h:
                            errors.append(f"D20-FIX-19 physical consistency ({ctx} tx {txid_k[:12]}): block_hash not bound to confirmed_height={tx_h} in blocks")
                tx_bt = tx_v.get("block_time")
                if isinstance(tx_bt, int) and not isinstance(tx_bt, bool):
                    prev_bt = mtp_by_height.get(tx_h)
                    if prev_bt is not None and prev_bt != tx_bt:
                        errors.append(f"D20-FIX-19 physical consistency ({ctx} tx {txid_k[:12]}): conflicting MTP at h={tx_h} ({tx_bt} != {prev_bt})")
                    else:
                        mtp_by_height[tx_h] = tx_bt
            outs_m = tx_v.get("outputs") if isinstance(tx_v.get("outputs"), dict) else {}
            if is_positive and isinstance(tx_v.get("opreturns"), list):
                for frame in tx_v["opreturns"]:
                    spk = frame.get("script_pubkey_hex", "") if isinstance(frame, dict) else ""
                    try:
                        is_frame = sl.is_slnk_opreturn(bytes.fromhex(spk))
                    except (ValueError, TypeError):
                        is_frame = False
                    if is_frame and not any(
                        isinstance(out, dict) and out.get("script_pubkey_hex") == spk
                        and type(out.get("value_sat")) is int and out["value_sat"] == 0
                        and frame.get("value_sat") == 0
                        and (frame.get("vout") is None or str(frame["vout"]) == index)
                        for index, out in outs_m.items()
                    ):
                        errors.append(f"D27-FIX-01(1) physical consistency ({ctx}): unbacked SLNK opreturns[] entry")
            if not allow_malformed and isinstance(tx_v.get("opreturns"), list) and outs_m:
                for op_it in tx_v["opreturns"]:
                    if isinstance(op_it, dict) and isinstance(op_it.get("vout"), int) and not isinstance(op_it.get("vout"), bool):
                        op_vk = str(op_it["vout"])
                        if op_vk in outs_m and isinstance(outs_m[op_vk], dict):
                            o_spk = outs_m[op_vk].get("script_pubkey_hex")
                            i_spk = op_it.get("script_pubkey_hex")
                            if isinstance(o_spk, str) and isinstance(i_spk, str) and o_spk != i_spk:
                                errors.append(
                                    f"D23-FIX-10 physical consistency ({ctx} tx {txid_k[:12]}:{op_vk}): opreturns[] script disagrees with outputs[{op_vk}]"
                                )
            for vk_o, ov_o in outs_m.items():
                if not isinstance(ov_o, dict):
                    continue
                if is_positive:
                    spk_o = ov_o.get("script_pubkey_hex")
                    if isinstance(spk_o, str) and spk_o.startswith("6a"):
                        try:
                            if sl.is_slnk_opreturn(bytes.fromhex(spk_o)) and ov_o.get("value_sat") != 0:
                                errors.append(f"D20-FIX-19 physical consistency ({ctx} tx {txid_k[:12]}:{vk_o}): SLNK OP_RETURN must have value_sat == 0")
                        except ValueError:
                            pass
                sp_ref = ov_o.get("spent_by_txid")
                if not allow_malformed and isinstance(sp_ref, str) and sp_ref in txs and isinstance(txs[sp_ref], dict):
                    sp_tx = txs[sp_ref]
                    sp_h = sp_tx.get("confirmed_height")
                    if tx_confirmed and isinstance(sp_h, int) and not isinstance(sp_h, bool) and sp_h < tx_h:
                        errors.append(
                            f"D20-FIX-19 physical consistency ({ctx} {txid_k[:12]}:{vk_o}): temporal ORPHAN_SPENT_BY h_spender={sp_h} < h_output={tx_h}"
                        )
            if not allow_malformed:
                for inp_i, inp_v in enumerate(tx_v.get("inputs") or []):
                    if not isinstance(inp_v, dict):
                        continue
                    ptx_id = inp_v.get("prev_txid")
                    pv_i = inp_v.get("prev_vout")
                    in_spk = inp_v.get("prevout_script_pubkey_hex")
                    if isinstance(ptx_id, str) and ptx_id in txs and isinstance(txs[ptx_id], dict):
                        ptx_obj = txs[ptx_id]
                        p_outs = ptx_obj.get("outputs")
                        if isinstance(p_outs, dict) and str(pv_i) in p_outs and isinstance(p_outs[str(pv_i)], dict):
                            p_out_obj = p_outs[str(pv_i)]
                            out_spk = p_out_obj.get("script_pubkey_hex")
                            if isinstance(in_spk, str) and isinstance(out_spk, str) and out_spk != in_spk:
                                errors.append(f"D20-FIX-19 physical consistency ({ctx} tx {txid_k[:12]} in[{inp_i}]): prevout_script_pubkey_hex disagrees with funding tx output")
                            if tx_confirmed and p_out_obj.get("spent_by_txid") != txid_k:
                                if is_positive or p_out_obj.get("spent_by_txid") is not None:
                                    errors.append(
                                        f"D22-FIX-18 physical consistency ({ctx} tx {txid_k[:12]} in[{inp_i}]): consumed output {ptx_id[:12]}:{pv_i} has spent_by_txid={p_out_obj.get('spent_by_txid')!r} != {txid_k[:12]}"
                                    )
                        if tx_confirmed:
                            ph = ptx_obj.get("confirmed_height")
                            if ptx_obj.get("in_mempool") is True and not (isinstance(ph, int) and not isinstance(ph, bool)):
                                errors.append(
                                    f"D22-FIX-18 physical consistency ({ctx} tx {txid_k[:12]} in[{inp_i}]): confirmed tx spends unconfirmed mempool parent {ptx_id[:12]}"
                                )
                            if isinstance(ph, int) and not isinstance(ph, bool):
                                if ph > tx_h:
                                    errors.append(f"D22-FIX-18 physical consistency ({ctx} tx {txid_k[:12]} in[{inp_i}]): future-funded prevout {ptx_id[:12]}:{pv_i} at h={ph} > spend h={tx_h}")
                                elif ph == tx_h:
                                    same_h_deps.setdefault(txid_k, set()).add(ptx_id)
                    if tx_confirmed and isinstance(ptx_id, str) and isinstance(pv_i, int) and not isinstance(pv_i, bool):
                        op_key = (ptx_id, pv_i)
                        prior_sp = confirmed_spenders.get(op_key)
                        if prior_sp is not None and prior_sp != txid_k:
                            errors.append(f"D22-FIX-18 physical consistency ({ctx}): confirmed double spend of {ptx_id[:12]}:{pv_i} by {prior_sp[:12]} and {txid_k[:12]}")
                        else:
                            confirmed_spenders[op_key] = txid_k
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
                    errors.append(f"D20-FIX-19 physical consistency ({ctx} tx {txid_k[:12]}): positive Profile-W SLNK tx missing non-empty inputs[]")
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
                    errors.append(f"D20-FIX-19 physical consistency ({ctx} tx {n_tx[:12]}): cyclic same-block input dependency")
        # D22-FIX-18 / D23-FIX-10: Enforce global name-history physical coherence on ALL non-exempt snapshots (positive AND negative)!
        if not allow_malformed:
            _nrecs_named: list[tuple[str, dict[str, Any]]] = []
            if isinstance(ch_d.get("names"), dict):
                _nrecs_named.extend((str(nk), nr) for nk, nr in ch_d["names"].items() if isinstance(nr, dict))
            if isinstance(ch_d.get("name_registrations"), dict):
                for _nk_r, _lins in ch_d["name_registrations"].items():
                    if isinstance(_lins, list):
                        _nrecs_named.extend((str(_nk_r), nr) for nr in _lins if isinstance(nr, dict))
            seen_name_outpoints: dict[tuple[str, int], str] = {}
            for _nm_key, _nr in _nrecs_named:
                _upds_all = _nr.get("updates", [])
                _prev_uh_all: int | None = None
                for _ui_a, _u in enumerate(_upds_all):
                    if not isinstance(_u, dict):
                        continue
                    _utx, _uv, _uspk = _u.get("txid"), _u.get("vout"), _u.get("output_script_hex")
                    _uh_a = _u.get("confirmed_height")
                    _uh_ok = isinstance(_uh_a, int) and not isinstance(_uh_a, bool)
                    # Duplicate distinct-name vout collision check
                    if _uh_ok and isinstance(_utx, str) and isinstance(_uv, int) and not isinstance(_uv, bool):
                        _nop = (_utx, _uv)
                        _prev_nm = seen_name_outpoints.get(_nop)
                        if _prev_nm is not None and _prev_nm != _nm_key:
                            errors.append(
                                f"D23-FIX-10 physical consistency ({ctx} tx {_utx[:12]}:{_uv}): vout collision between names {_prev_nm!r} and {_nm_key!r}"
                            )
                        else:
                            seen_name_outpoints[_nop] = _nm_key
                    # Name-history chronological parent height check (parent_h <= spender_h)
                    if _uh_ok:
                        if _prev_uh_all is not None and _uh_a < _prev_uh_all:
                            errors.append(
                                f"D23-FIX-10 physical consistency ({ctx} name {_nm_key} upd[{_ui_a}]): confirmed_height={_uh_a} < prior update height={_prev_uh_all}"
                            )
                        _prev_uh_all = _uh_a
                        _pi_a = _u.get("prev_input")
                        if isinstance(_pi_a, dict) and isinstance(_pi_a.get("txid"), str) and isinstance(_pi_a.get("vout"), int) and not isinstance(_pi_a.get("vout"), bool):
                            _pop_a = (_pi_a["txid"], _pi_a["vout"])
                            _prior_sp_a = confirmed_spenders.get(_pop_a)
                            if _prior_sp_a is not None and isinstance(_utx, str) and _prior_sp_a != _utx:
                                errors.append(
                                    f"D23-FIX-10 physical consistency ({ctx}): confirmed double spend of {_pi_a['txid'][:12]}:{_pi_a['vout']} by {_prior_sp_a[:12]} and {_utx[:12]}"
                                )
                            elif isinstance(_utx, str):
                                confirmed_spenders[_pop_a] = _utx
                            _ptx_a = txs.get(_pi_a["txid"])
                            if isinstance(_ptx_a, dict):
                                _ph_a = _ptx_a.get("confirmed_height")
                                if isinstance(_ph_a, int) and not isinstance(_ph_a, bool) and _ph_a > _uh_a:
                                    errors.append(
                                        f"D23-FIX-10 physical consistency ({ctx} name {_nm_key} upd[{_ui_a}]): prev_input {_pi_a['txid'][:12]} at h={_ph_a} > update h={_uh_a}"
                                    )
                    if isinstance(_utx, str) and _utx in txs and isinstance(txs[_utx], dict) and isinstance(_uv, int):
                        _t_outs = txs[_utx].get("outputs")
                        if isinstance(_t_outs, dict) and str(_uv) in _t_outs and isinstance(_t_outs[str(_uv)], dict):
                            _tspk = _t_outs[str(_uv)].get("script_pubkey_hex")
                            if isinstance(_tspk, str) and _tspk.startswith("6a"):
                                errors.append(f"D22-FIX-18 physical consistency ({ctx} tx {_utx[:12]}:{_uv}): name output vout collides with OP_RETURN in txs")
                    # D23-FIX-10: firstupdate_self_funded == true MUST have genuine OP_NAME_NEW prevout + exact trailing SPK on ALL positives AND materialized non-exempt negatives!
                    if _u.get("op") == "NAME_FIRSTUPDATE" and _u.get("firstupdate_self_funded") is True and (is_positive or (isinstance(_utx, str) and _utx in txs and isinstance(txs[_utx], dict))):
                        has_nn_inp = False
                        nn_spk_match = False
                        fu_trail_spk: str | None = None
                        if isinstance(_uspk, str):
                            try:
                                _p_fu = sl.parse_name_output_raw(bytes.fromhex(_uspk))
                                if _p_fu is not None:
                                    fu_trail_spk = _p_fu.get("trailing_script_pubkey")
                            except ValueError:
                                pass
                        if isinstance(_utx, str) and _utx in txs and isinstance(txs[_utx], dict):
                            for ti_fu in txs[_utx].get("inputs") or []:
                                if not isinstance(ti_fu, dict):
                                    continue
                                pspk_fu = ti_fu.get("prevout_script_pubkey_hex")
                                if not isinstance(pspk_fu, str):
                                    ptx_fu = ti_fu.get("prev_txid")
                                    pv_fu = ti_fu.get("prev_vout")
                                    if isinstance(ptx_fu, str) and ptx_fu in txs and isinstance(txs[ptx_fu], dict):
                                        pouts_fu = txs[ptx_fu].get("outputs")
                                        if isinstance(pouts_fu, dict) and str(pv_fu) in pouts_fu and isinstance(pouts_fu[str(pv_fu)], dict):
                                            pspk_fu = pouts_fu[str(pv_fu)].get("script_pubkey_hex")
                                if isinstance(pspk_fu, str):
                                    try:
                                        p_nn = sl.parse_name_output_raw(bytes.fromhex(pspk_fu))
                                        if p_nn is not None and p_nn.get("op") == "NAME_NEW":
                                            has_nn_inp = True
                                            if fu_trail_spk is None or p_nn.get("trailing_script_pubkey") == fu_trail_spk:
                                                nn_spk_match = True
                                            break
                                    except ValueError:
                                        pass
                        if not has_nn_inp:
                            errors.append(
                                f"D23-FIX-10 physical consistency ({ctx} name tx {str(_utx)[:12]}): firstupdate_self_funded=true missing spent OP_NAME_NEW input"
                            )
                        elif not nn_spk_match:
                            errors.append(
                                f"D23-FIX-10 physical consistency ({ctx} name tx {str(_utx)[:12]}): firstupdate_self_funded=true OP_NAME_NEW trailing SPK != NAME_FIRSTUPDATE trailing SPK"
                            )
        # D22-FIX-18 / D23-FIX-10: Contract & framework seal MTP <= assent issued_at chronology gate on ALL non-exempt fixtures (bundle AND top-level assent/contract_assents)!
        if not allow_malformed:
            _ca_pairs: list[tuple[str, dict[str, Any], list[dict[str, Any]]]] = []
            if isinstance(bundle_ctx, dict):
                for _ckey, _akey in (("contract", "contract_assents"), ("framework_contract", "framework_assents")):
                    _cobj = bundle_ctx.get(_ckey)
                    _aobjs = bundle_ctx.get(_akey)
                    if isinstance(_cobj, dict) and isinstance(_aobjs, list) and _aobjs:
                        _ca_pairs.append((_ckey, _cobj, _aobjs))
            if extra_contract_assents:
                _ca_pairs.extend(extra_contract_assents)
            for _ckey, _cobj, _aobjs in _ca_pairs:
                if isinstance(_cobj.get("seal"), dict):
                    _stxid = _cobj["seal"].get("txid")
                    _stx = txs.get(_stxid) if isinstance(_stxid, str) else None
                    if isinstance(_stx, dict) and isinstance(_stx.get("block_time"), int) and not isinstance(_stx.get("block_time"), bool):
                        _sbt = int(_stx["block_time"])
                        for _ae in _aobjs:
                            if isinstance(_ae, dict) and isinstance(_ae.get("payload"), dict):
                                _iat_a = _ae["payload"].get("issued_at")
                                if isinstance(_iat_a, int) and not isinstance(_iat_a, bool) and _sbt > _iat_a:
                                    errors.append(
                                        f"D23-FIX-10 physical consistency ({ctx} {_ckey}): seal MTP {_sbt} > assent issued_at {_iat_a}"
                                    )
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
                upds_nr = nr.get("updates", [])
                for u_idx, u in enumerate(upds_nr):
                    if not isinstance(u, dict):
                        continue
                    utx = u.get("txid")
                    uv = u.get("vout")
                    uh = u.get("confirmed_height")
                    ubh = u.get("block_hash")
                    ubt = u.get("block_time")
                    uspk = u.get("output_script_hex")
                    if isinstance(uh, int) and not isinstance(uh, bool):
                        if not allow_malformed and valid_tip_h and uh > th_h:
                            errors.append(f"D20-FIX-19 physical consistency ({ctx} name tx {str(utx)[:12]}): confirmed_height={uh} > tip_height={th_h}")
                        if isinstance(ubt, int) and not isinstance(ubt, bool):
                            prev_bt = mtp_by_height.get(uh)
                            if prev_bt is not None and prev_bt != ubt:
                                errors.append(f"D20-FIX-19 physical consistency ({ctx} name tx {str(utx)[:12]}): conflicting MTP at h={uh} ({ubt} != {prev_bt})")
                            else:
                                mtp_by_height[uh] = ubt
                        if isinstance(utx, str) and isinstance(ubh, str):
                            prior_loc = tx_block_loc.get(utx)
                            if prior_loc is not None and prior_loc != (uh, ubh):
                                errors.append(f"D20-FIX-19 physical consistency ({ctx} tx {utx[:12]}): conflicting block between txs and names ({prior_loc} != {(uh, ubh)})")
                            else:
                                tx_block_loc[utx] = (uh, ubh)
                    if isinstance(utx, str) and utx in txs and isinstance(txs[utx], dict):
                        t_obj = txs[utx]
                        t_outs = t_obj.get("outputs") if isinstance(t_obj.get("outputs"), dict) else {}
                        if isinstance(uv, int) and isinstance(uspk, str) and str(uv) in t_outs:
                            t_spk = t_outs[str(uv)].get("script_pubkey_hex")
                            if isinstance(t_spk, str) and t_spk != uspk:
                                errors.append(f"D20-FIX-19 physical consistency ({ctx} tx {utx[:12]}:{uv}): scriptPubKey mismatch between txs and name update")
                        u_opret = u.get("opreturn_hex")
                        if isinstance(u_opret, str) and u_opret:
                            has_matching_opret = any(
                                isinstance(ov, dict) and ov.get("script_pubkey_hex") == u_opret and ov.get("value_sat") == 0
                                for ov in t_outs.values()
                            )
                            if not has_matching_opret:
                                errors.append(
                                    f"D20-FIX-19 physical consistency ({ctx} name tx {utx[:12]}): name_history opreturn_hex missing indexed value_sat=0 output in txs"
                                )
                        u_pi = u.get("prev_input")
                        if not allow_malformed and isinstance(u_pi, dict) and isinstance(u_pi.get("txid"), str) and isinstance(u_pi.get("vout"), int):
                            t_inps = t_obj.get("inputs")
                            if isinstance(t_inps, list) and len(t_inps) > 0:
                                matched_ti = next(
                                    (
                                        ti for ti in t_inps
                                        if isinstance(ti, dict) and ti.get("prev_txid") == u_pi["txid"] and ti.get("prev_vout") == u_pi["vout"]
                                    ),
                                    None,
                                )
                                if matched_ti is None:
                                    errors.append(
                                        f"D20-FIX-19 physical consistency ({ctx} name tx {utx[:12]}): name_history prev_input {u_pi['txid'][:12]}:{u_pi['vout']} missing from txs.inputs"
                                    )
                                elif isinstance(matched_ti.get("witness"), list) and isinstance(u_pi.get("sighash_bytes"), list):
                                    # D24-FIX-15 (H-5 / D-01): Materialized witness sighash bytes MUST agree with prev_input.sighash_bytes!
                                    wit_m = matched_ti["witness"]
                                    pspk_m = matched_ti.get("prevout_script_pubkey_hex")
                                    if not isinstance(pspk_m, str):
                                        p_tx_m = txs.get(u_pi["txid"])
                                        if isinstance(p_tx_m, dict) and isinstance(p_tx_m.get("outputs"), dict):
                                            p_out_m = p_tx_m["outputs"].get(str(u_pi["vout"]))
                                            if isinstance(p_out_m, dict) and isinstance(p_out_m.get("script_pubkey_hex"), str):
                                                pspk_m = p_out_m["script_pubkey_hex"]
                                    if len(wit_m) == 0:
                                        if len(u_pi["sighash_bytes"]) != 0:
                                            errors.append(
                                                f"D24-FIX-15 H-5 witness parity ({ctx} name tx {utx[:12]}): empty witness contradicts prev_input.sighash_bytes={u_pi['sighash_bytes']}"
                                            )
                                    else:
                                        sig_items_m = sl.extract_witness_signature_items(wit_m, prevout_spk_hex=pspk_m)
                                        if sig_items_m is not None:
                                            wit_sh = sorted({sb[-1] for sb in sig_items_m if sb})
                                            pi_sh = sorted({int(x) for x in u_pi["sighash_bytes"] if isinstance(x, int) and not isinstance(x, bool)})
                                            if wit_sh != pi_sh:
                                                errors.append(
                                                    f"D24-FIX-15 H-5 witness parity ({ctx} name tx {utx[:12]}): witness sighash {wit_sh} != prev_input.sighash_bytes {pi_sh}"
                                                )
                    elif isinstance(u.get("opreturn_hex"), str) and u.get("opreturn_hex"):
                        errors.append(
                            f"D20-FIX-19 physical consistency ({ctx} name tx {str(utx)[:12]}): name_history opreturn_hex lacks materialized tx in txs"
                        )
                    # Name-coin linearity across consecutive confirmed NAME_UPDATE entries
                    if u_idx >= 1 and not allow_malformed and u.get("op") == "NAME_UPDATE":
                        u_prev = upds_nr[u_idx - 1]
                        u_pi_l = u.get("prev_input")
                        if isinstance(u_prev, dict) and isinstance(u_pi_l, dict):
                            if u_pi_l.get("txid") != u_prev.get("txid") or u_pi_l.get("vout") != u_prev.get("vout"):
                                errors.append(
                                    f"D20-FIX-19 physical consistency ({ctx} name tx {str(utx)[:12]}): broken name-coin linearity prev_input=({str(u_pi_l.get('txid'))[:12]}:{u_pi_l.get('vout')}) != prior=({str(u_prev.get('txid'))[:12]}:{u_prev.get('vout')})"
                                )
                    # Concrete owner_policy <-> trailing scriptPubKey parity
                    u_pol = u.get("owner_policy")
                    if isinstance(u_pol, dict) and u_pol.get("kind") not in (None, "unknown_unspent_spk", "unsupported_script") and isinstance(uspk, str):
                        try:
                            parsed_np = sl.parse_name_output_raw(bytes.fromhex(uspk))
                            exp_trail = sl.compile_script_policy(u_pol)[0].hex()
                            if parsed_np is not None and parsed_np["trailing_script_pubkey"] != exp_trail:
                                errors.append(
                                    f"D20-FIX-19 physical consistency ({ctx} name tx {str(utx)[:12]}): owner_policy compiles to {exp_trail[:16]} != trailing_script_pubkey {parsed_np['trailing_script_pubkey'][:16]}"
                                )
                        except ValueError:
                            pass
        elif not allow_malformed:
            # D26-FIX-18 (R25-3 L1): Collect name_history MTPs on non-exempt negative snapshots too.
            _neg_nrecs: list[dict[str, Any]] = []
            if isinstance(ch_d.get("names"), dict):
                _neg_nrecs.extend(nr for nr in ch_d["names"].values() if isinstance(nr, dict))
            if isinstance(ch_d.get("name_registrations"), dict):
                for _nlins in ch_d["name_registrations"].values():
                    if isinstance(_nlins, list):
                        _neg_nrecs.extend(nr for nr in _nlins if isinstance(nr, dict))
            for _nnr in _neg_nrecs:
                for _nu in _nnr.get("updates", []):
                    if not isinstance(_nu, dict):
                        continue
                    _nuh = _nu.get("confirmed_height")
                    _nubt = _nu.get("block_time")
                    if isinstance(_nuh, int) and not isinstance(_nuh, bool) and isinstance(_nubt, int) and not isinstance(_nubt, bool):
                        _prev_nbt = mtp_by_height.get(_nuh)
                        if _prev_nbt is not None and _prev_nbt != _nubt:
                            errors.append(
                                f"D20-FIX-19 physical consistency ({ctx} name tx {str(_nu.get('txid'))[:12]}): conflicting MTP at h={_nuh} ({_nubt} != {_prev_nbt})"
                            )
                        else:
                            mtp_by_height[_nuh] = _nubt
        # Monotonic & physically realizable BIP-113 MTP(11): mtp[h2] - mtp[h1] >= floor((h2 - h1) / 6)
        # across ALL non-exempt snapshots (positive AND non-exempt negative, D21-FIX-20 + D26-FIX-18 / R25-3 L1).
        if (is_positive or not allow_malformed) and len(mtp_by_height) >= 2:
            sorted_hs = sorted(mtp_by_height.keys())
            _mtp_err_hit = False
            for lo_idx in range(len(sorted_hs)):
                h_lo = sorted_hs[lo_idx]
                for hi_idx in range(lo_idx + 1, len(sorted_hs)):
                    h_hi = sorted_hs[hi_idx]
                    if mtp_by_height[h_lo] > mtp_by_height[h_hi]:
                        errors.append(
                            f"D20-FIX-19 physical consistency ({ctx}): non-monotonic MTP(11) at h={h_lo} ({mtp_by_height[h_lo]}) > h={h_hi} ({mtp_by_height[h_hi]})"
                        )
                        _mtp_err_hit = True
                        break
                    if not allow_malformed:
                        min_dt = (h_hi - h_lo) // 6
                        if mtp_by_height[h_hi] - mtp_by_height[h_lo] < min_dt:
                            errors.append(
                                f"D21-FIX-20 physical consistency ({ctx}): unrealizable MTP(11) stall h={h_lo}->{h_hi}: "
                                f"dt={mtp_by_height[h_hi] - mtp_by_height[h_lo]} < floor(({h_hi}-{h_lo})/6)={min_dt}"
                            )
                            _mtp_err_hit = True
                            break
                if _mtp_err_hit:
                    break

    # 7d. D27-FIX-01(3),(4),(6): Persisted Journal & Seeded Session/Settlement/Log-Head Invariants across ALL 11 suites!
    def _audit_journal_integrity(
        jr_d: dict[str, Any] | None,
        ch_d: dict[str, Any] | None,
        ctx: str,
        *,
        allow_malformed: bool = False,
        case_inp: dict[str, Any] | None = None,
    ) -> None:
        errors.extend(
            audit_d27_fix01_journal(jr_d, ch_d, ctx, allow_malformed=allow_malformed, case_inp=case_inp)
        )

    corpus = vectors.get(curator.SUITE_NAME, {})
    for case in corpus.get("cases", []):
        for call in case["steps"]:
            ch = products.unpack(call["request"], corpus["objects"])["inputs"]["chain"]
            outcome = products.unpack(call["expect"], corpus["objects"])["result"]
            _audit_chainview_integrity(ch, f"curator_v2[{case['id']}/{call['id']}]", is_positive=outcome["verdict"] == "ADMIT")
    corpus = vectors.get(products.SUITE_NAME, {})
    for case in corpus.get("cases", []):
        for call in case["steps"]:
            ch = products.unpack(call["request"], corpus["objects"]).get("chain")
            if ch:
                _audit_chainview_integrity(ch, f"modules_v2[{case['id']}]", is_positive=not call["code"])
    corpus = vectors.get(core.SUITE_NAME, {})
    for case in corpus.get("cases", []):
        for call in case["steps"]:
            if "chain" in call["inputs"]:
                ch = core.unpack(call, corpus)["chain"]
                _audit_chainview_integrity(ch, f"core_v2[{case['id']}]", is_positive=not call["code"])

    for case in vectors.get(cv2.SUITE_NAME, {}).get("cases", []):
        chain = case["inputs"].get("chain")
        if chain is not None:
            _audit_chainview_integrity(chain, f"controller[{case['id']}]", is_positive=case["expected_verdict"] == "PASS")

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
    for _sh_cv in sec.SECURITY_SHARD_NAMES:
        if _sh_cv not in vectors:
            continue
        for sc_i in vectors[_sh_cv].get("cases", []):
            cid_i = sc_i.get("id", "?")
            ev_i = str(sc_i.get("expected_verdict") or "")
            is_pos_i = ev_i.startswith("ADMIT") or ev_i == "UNCERTAIN"
            allow_mal_i = bool(sc_i.get("allow_malformed_chain", False))
            inp_i = sc_i.get("inputs", {})
            b_ctx_i = inp_i.get("bundle") if isinstance(inp_i.get("bundle"), dict) else None
            extra_ca_i: list[tuple[str, dict[str, Any], list[dict[str, Any]]]] = []
            if isinstance(inp_i.get("contract"), dict):
                if isinstance(inp_i.get("assent"), dict):
                    extra_ca_i.append(("contract", inp_i["contract"], [inp_i["assent"]]))
                elif isinstance(inp_i.get("assents"), list):
                    extra_ca_i.append(("contract", inp_i["contract"], [a for a in inp_i["assents"] if isinstance(a, dict)]))
            if isinstance(inp_i.get("chain"), dict):
                _audit_chainview_integrity(
                    inp_i["chain"],
                    f"sec[{cid_i}]",
                    is_positive=is_pos_i,
                    allow_malformed=allow_mal_i,
                    bundle_ctx=b_ctx_i,
                    extra_contract_assents=extra_ca_i or None,
                )
            # A replay corruption control must actually reach the expected journal failure.
            # Continue to check any chain and separately supplied seed for physical coherence.
            journal_inputs = inp_i
            if sc_i.get("runner") == "replay_journal_tamper" and sc_i.get("expected_refusal") == "JOURNAL_LOST":
                journal_inputs = {k: v for k, v in inp_i.items() if k != "entries"}
            _audit_journal_integrity(
                inp_i.get("journal") if isinstance(inp_i.get("journal"), dict) else None,
                inp_i.get("chain") if isinstance(inp_i.get("chain"), dict) else None,
                f"sec[{cid_i}]",
                allow_malformed=allow_mal_i,
                case_inp=journal_inputs,
            )
            for lk_i in ("steps", "pre_restart_steps", "post_restart_steps"):
                for st_idx_i, st_i in enumerate(inp_i.get(lk_i, []) if isinstance(inp_i.get(lk_i), list) else []):
                    if isinstance(st_i, dict) and isinstance(st_i.get("chain"), dict):
                        _stv_i = str(st_i.get("want_verdict") or "ADMIT")
                        st_pos = is_pos_i and (_stv_i.startswith("ADMIT") or _stv_i == "UNCERTAIN")
                        _audit_chainview_integrity(
                            st_i["chain"],
                            f"sec[{cid_i}].{lk_i}[{st_idx_i}]",
                            is_positive=st_pos,
                            allow_malformed=allow_mal_i,
                            bundle_ctx=(st_i.get("bundle") if isinstance(st_i.get("bundle"), dict) else b_ctx_i),
                        )
                    if isinstance(st_i, dict):
                        _audit_journal_integrity(
                            st_i.get("journal") if isinstance(st_i.get("journal"), dict) else (inp_i.get("journal") if isinstance(inp_i.get("journal"), dict) else None),
                            st_i.get("chain") if isinstance(st_i.get("chain"), dict) else (inp_i.get("chain") if isinstance(inp_i.get("chain"), dict) else None),
                            f"sec[{cid_i}].{lk_i}[{st_idx_i}]",
                            allow_malformed=allow_mal_i,
                            case_inp=st_i,
                        )
    if "refusal-coverage-matrix.json" in vectors:
        for mc_i in vectors["refusal-coverage-matrix.json"].get("cases", []):
            code_m = mc_i.get("code", "?")
            inp_m = mc_i.get("inputs", {})
            allow_mal_m = bool(mc_i.get("allow_malformed_chain", False))
            extra_ca_m: list[tuple[str, dict[str, Any], list[dict[str, Any]]]] = []
            if isinstance(inp_m.get("contract"), dict):
                if isinstance(inp_m.get("assent"), dict):
                    extra_ca_m.append(("contract", inp_m["contract"], [inp_m["assent"]]))
                elif isinstance(inp_m.get("assents"), list):
                    extra_ca_m.append(("contract", inp_m["contract"], [a for a in inp_m["assents"] if isinstance(a, dict)]))
            if isinstance(inp_m.get("chain"), dict):
                _audit_chainview_integrity(
                    inp_m["chain"],
                    f"matrix[{code_m}]",
                    is_positive=False,
                    allow_malformed=allow_mal_m,
                    bundle_ctx=(inp_m.get("bundle") if isinstance(inp_m.get("bundle"), dict) else None),
                    extra_contract_assents=extra_ca_m or None,
                )
            _audit_journal_integrity(
                inp_m.get("journal") if isinstance(inp_m.get("journal"), dict) else None,
                inp_m.get("chain") if isinstance(inp_m.get("chain"), dict) else None,
                f"matrix[{code_m}]",
                allow_malformed=allow_mal_m,
                case_inp=inp_m,
            )

    ndjson_rows: list[dict[str, Any]] | None = [] if not args.fail_fast or args.emit_ndjson else None
    vector_checks, exec_checks, covered_cnt, mutations_killed = verify_all_vectors(
        vectors,
        registered_codes,
        args.require_jsonschema,
        errors,
        fail_fast=args.fail_fast,
        include_mutation_tests=not args.vectors_only,
        ndjson_rows=ndjson_rows,
    )

    # 8. Draft 2020-12 metaschema & instance validation (including all semantic matrix/security fixtures!)
    if args.fail_fast and errors:
        js_ok, schema_checks = False, 0
    else:
        js_ok, schema_checks = verify_jsonschema(
            schemas, vectors, args.require_jsonschema, errors, warnings, ndjson_rows=ndjson_rows
        )

    # 8a. Canonical NDJSON conformance self-consistency check & emission (vectors/RUNNERS.md §7, D20-DEC-10, D21-FIX-01)
    ndjson_summary = ""
    nd_emit: tuple[Path, bytes, int] | None = None
    if ndjson_rows is not None and not (args.fail_fast and errors):
        _direct_suites = {
            cv2.SUITE_NAME,
            core.SUITE_NAME,
            curator.SUITE_NAME,
            products.SUITE_NAME,
            "pqc-wire-v2.json",
            "constraints-and-schemas.json",
            "ledger-scripts-and-opreturn.json",
            "wire-jcs-and-hashes.json",
        }
        _runner_verdicts = {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "UNCERTAIN", "REFUSE"}
        _direct_verdicts = {"PASS", "FAIL", "REFUSE"}
        _direct_prefixes = {
            cv2.SUITE_NAME: {"controller_v2"},
            core.SUITE_NAME: {"core_v2"},
            curator.SUITE_NAME: {"curator_v2"},
            products.SUITE_NAME: {"modules_v2"},
            "pqc-wire-v2.json": {"pqc_wire_v2"},
            "wire-jcs-and-hashes.json": {
                "joint_prerequisites", "jcs_positive", "jcs_negative", "jcs_html_escaping_goldens", "clause_commitment",
                "claim_obj_golden", "three_hashes_and_signatureset", "negative_signaturesets",
                "device_signature_algorithms", "ed25519_speccheck", "fido2_wire_checks",
                "journal_commit_vectors", "rfc9162_consistency_proofs",
                "artifact_and_log_primitives.artifact_target_ids",
                "artifact_and_log_primitives.auxpow_expected_index_goldens",
                "artifact_and_log_primitives.auxpow_parent_is_auxpow_reject",
                "artifact_and_log_primitives.ed25519_mixed_order_R_reject",
                "artifact_and_log_primitives.fsverity_sha256_linux",
                "artifact_and_log_primitives.loc_type_frames",
                "artifact_and_log_primitives.log_entry_digests",
                "artifact_and_log_primitives.log_id_golden",
                "artifact_and_log_primitives.log_id_with_predecessor",
                "artifact_and_log_primitives.pii_disclosure_golden",
                "artifact_and_log_primitives.rfc9162_checkpoints_tree",
                "artifact_and_log_primitives.rfc9162_consistency_proofs",
                "artifact_and_log_primitives.salted_set_merkle_construction",
                "artifact_and_log_primitives.smt256_fixed_depth",
                "artifact_and_log_primitives.smt256_multi_leaf",
                "artifact_and_log_primitives.sshsig_real_keygen",
                "artifact_and_log_primitives.x25519_low_order_rejects",
            },
            "ledger-scripts-and-opreturn.json": {
                "bip68_csv_golden", "cast_to_bool_checks", "merkle_batch_0x02",
                "namecoin_consensus_retargets", "mainnet_auxpow_archival",
                "namecoin_prefix_scripts.positive", "namecoin_prefix_scripts.negative",
                "namecoin_prefix_scripts.consensus_raw_positive",
                "opreturn_criticality", "opreturn_frames", "opreturn_ignored", "opreturn_negative",
                "script_policies", "script_policies_negative",
            },
            "constraints-and-schemas.json": {
                "negative_chainview_schema_fixtures", "negative_guardian_consistency_fixtures",
                "negative_schema_fixtures", "negative_semantic_fixtures",
                "joint_prerequisites", "predicate_matches", "predicate_narrowing",
            },
        }
        # Build vector expectation lookup for machine verification of zero contradictory ok=true rows!
        _vec_exp_refusal: dict[tuple[str, str], str] = {}
        _vec_exp_verdict: dict[tuple[str, str], str] = {}
        for case in vectors.get(curator.SUITE_NAME, {}).get("cases", []):
            key = curator.SUITE_NAME, "curator_v2#" + case["id"]
            _vec_exp_verdict[key] = case["expected_verdict"]
            _vec_exp_refusal[key] = case["expected_refusal"]
        for case in vectors.get(products.SUITE_NAME, {}).get("cases", []):
            key = products.SUITE_NAME, "modules_v2#" + case["id"]
            _vec_exp_verdict[key] = case["expected_verdict"]
            _vec_exp_refusal[key] = case["expected_refusal"]
        for case in vectors.get(core.SUITE_NAME, {}).get("cases", []):
            key = core.SUITE_NAME, "core_v2#" + case["id"]
            _vec_exp_verdict[key] = case["expected_verdict"]
            _vec_exp_refusal[key] = case["expected_refusal"]
        for case in vectors.get(cv2.SUITE_NAME, {}).get("cases", []):
            key = cv2.SUITE_NAME, "controller_v2#" + case["id"]
            _vec_exp_verdict[key] = case["expected_verdict"]
            _vec_exp_refusal[key] = case["expected_refusal"]
        if pqv.SUITE_NAME in vectors:
            for case in pqv.iter_cases(vectors[pqv.SUITE_NAME]):
                key = pqv.SUITE_NAME, "pqc_wire_v2#" + case["id"]
                _vec_exp_verdict[key] = case["expected_verdict"]
                _vec_exp_refusal[key] = case["expected_refusal"]
        if "refusal-coverage-matrix.json" in vectors:
            for mc_nd in vectors["refusal-coverage-matrix.json"].get("cases", []):
                _vec_exp_refusal[("refusal-coverage-matrix.json", mc_nd["code"])] = mc_nd["expected_refusal"]
                _vec_exp_verdict[("refusal-coverage-matrix.json", mc_nd["code"])] = "REFUSE"
        for _sh_nd in sec.SECURITY_SHARD_NAMES:
            if _sh_nd in vectors:
                for sc_nd in vectors[_sh_nd].get("cases", []):
                    _vec_exp_verdict[(_sh_nd, sc_nd["id"])] = sc_nd["expected_verdict"]
                    if sc_nd.get("expected_refusal"):
                        _vec_exp_refusal[(_sh_nd, sc_nd["id"])] = sc_nd["expected_refusal"]
        if "constraints-and-schemas.json" in vectors:
            cs_nd = vectors["constraints-and-schemas.json"]
            for it_nd in cs_nd.get("predicate_matches", []):
                _vec_exp_verdict[("constraints-and-schemas.json", f"predicate_matches#{it_nd['id']}")] = "PASS" if it_nd["expected"] else "FAIL"
            for it_nd in cs_nd.get("predicate_narrowing", []):
                _vec_exp_verdict[("constraints-and-schemas.json", f"predicate_narrowing#{it_nd['id']}")] = "PASS" if it_nd["expected"] else "REFUSE"
                if not it_nd["expected"]:
                    _vec_exp_refusal[("constraints-and-schemas.json", f"predicate_narrowing#{it_nd['id']}")] = "GRANT_CHILD_WIDER"
            for sec_k_nd in ("negative_semantic_fixtures", "negative_guardian_consistency_fixtures", "negative_schema_fixtures", "negative_chainview_schema_fixtures"):
                for it_nd in cs_nd.get(sec_k_nd, []):
                    _vec_exp_verdict[("constraints-and-schemas.json", f"{sec_k_nd}#{it_nd['id']}")] = "REFUSE"
                    if it_nd.get("expected_refusal"):
                        _vec_exp_refusal[("constraints-and-schemas.json", f"{sec_k_nd}#{it_nd['id']}")] = it_nd["expected_refusal"]
        if "wire-jcs-and-hashes.json" in vectors:
            wj_nd = vectors["wire-jcs-and-hashes.json"]
            for it_nd in wj_nd.get("jcs_negative", []):
                _vec_exp_verdict[("wire-jcs-and-hashes.json", f"jcs_negative#{it_nd['id']}")] = "REFUSE"
                _vec_exp_refusal[("wire-jcs-and-hashes.json", f"jcs_negative#{it_nd['id']}")] = it_nd["expected_refusal"]
            for it_nd in wj_nd.get("three_hashes_and_signatureset", {}).get("negative_signaturesets", []):
                _vec_exp_verdict[("wire-jcs-and-hashes.json", f"negative_signaturesets#{it_nd['id']}")] = "REFUSE"
                _vec_exp_refusal[("wire-jcs-and-hashes.json", f"negative_signaturesets#{it_nd['id']}")] = it_nd["expected_refusal"]
            for it_nd in wj_nd.get("rfc9162_consistency_proofs", []):
                _vec_exp_verdict[("wire-jcs-and-hashes.json", f"rfc9162_consistency_proofs#{it_nd['id']}")] = "PASS" if it_nd["expected_valid"] else "REFUSE"
                if not it_nd["expected_valid"]:
                    _vec_exp_refusal[("wire-jcs-and-hashes.json", f"rfc9162_consistency_proofs#{it_nd['id']}")] = "CHAIN_FRAME_INVALID"
        if "ledger-scripts-and-opreturn.json" in vectors:
            ls_nd = vectors["ledger-scripts-and-opreturn.json"]
            for sec_k_nd, arr_nd in (
                ("script_policies_negative", ls_nd.get("script_policies_negative", [])),
                ("namecoin_prefix_scripts.negative", ls_nd.get("namecoin_prefix_scripts", {}).get("negative", [])),
                ("opreturn_negative", ls_nd.get("opreturn_negative", [])),
            ):
                for it_nd in arr_nd:
                    _vec_exp_verdict[("ledger-scripts-and-opreturn.json", f"{sec_k_nd}#{it_nd['id']}")] = "REFUSE"
                    _vec_exp_refusal[("ledger-scripts-and-opreturn.json", f"{sec_k_nd}#{it_nd['id']}")] = it_nd["expected_refusal"]

        indexed_rows = list(enumerate(ndjson_rows))
        indexed_rows.sort(
            key=lambda pair: (
                pair[1]["suite"],
                pair[1]["id"].split("#", 1)[0] if pair[1]["suite"] in _direct_suites else "",
                pair[0],
            )
        )
        ordered_rows = [r for _, r in indexed_rows]
        seen_keys: set[tuple[str, str]] = set()
        _trace_id_re = re.compile(r"^trace-0[1-4]#step-[1-9][0-9]*$")
        # D22-FIX-13: Verify emitted NDJSON ordering obeys RUNNERS.md §7.2 (suite/section monotonicity + sorted dict sections)
        prev_order_k: tuple[str, str] | None = None
        dict_sec_keys: dict[tuple[str, str], list[str]] = {}
        for r_nd in ordered_rows:
            s_nd, id_nd, v_nd, rc_nd, ok_nd = r_nd["suite"], r_nd["id"], r_nd["verdict"], r_nd["refusal_code"], r_nd["ok"]
            k_nd = (s_nd, id_nd)
            ord_k = (s_nd, id_nd.split("#", 1)[0] if s_nd in _direct_suites else "")
            if prev_order_k is not None and ord_k < prev_order_k:
                errors.append(f"Canonical NDJSON ordering violation (RUNNERS.md §7.2): {ord_k} after {prev_order_k}")
            prev_order_k = ord_k
            if s_nd == "wire-jcs-and-hashes.json" and "#" in id_nd:
                sec_p, mem_k = id_nd.split("#", 1)
                if sec_p in ("device_signature_algorithms", "artifact_and_log_primitives.log_entry_digests"):
                    dict_sec_keys.setdefault((s_nd, sec_p), []).append(mem_k)
            if k_nd in seen_keys:
                errors.append(f"Canonical NDJSON duplicate (suite, id): {k_nd}")
            seen_keys.add(k_nd)
            if s_nd in _direct_suites:
                if v_nd not in _direct_verdicts:
                    errors.append(f"Canonical NDJSON {s_nd}#{id_nd}: invalid direct-suite verdict {v_nd!r}")
                pref_nd = id_nd.split("#", 1)[0] if "#" in id_nd else ""
                if "#" not in id_nd or pref_nd not in _direct_prefixes[s_nd]:
                    errors.append(f"Canonical NDJSON {s_nd}#{id_nd}: row id violates RUNNERS.md §7.2 grammar")
            else:
                if v_nd not in _runner_verdicts:
                    errors.append(f"Canonical NDJSON {s_nd}#{id_nd}: invalid runner/trace verdict {v_nd!r}")
                if s_nd == "refusal-coverage-matrix.json" and id_nd not in registered_codes:
                    errors.append(f"Canonical NDJSON {s_nd}#{id_nd}: matrix row id must equal registered refusal code")
                elif s_nd.startswith("trace-0") and not _trace_id_re.match(id_nd):
                    errors.append(f"Canonical NDJSON {s_nd}#{id_nd}: trace row id violates trace-0N#step-M grammar")
            if v_nd == "REFUSE":
                if not rc_nd or rc_nd not in registered_codes:
                    errors.append(f"Canonical NDJSON {s_nd}#{id_nd}: REFUSE row must carry registered non-empty refusal_code (got {rc_nd!r})")
            else:
                if rc_nd != "":
                    errors.append(f"Canonical NDJSON {s_nd}#{id_nd}: non-REFUSE row ({v_nd}) must have refusal_code=='' (got {rc_nd!r})")
            if ok_nd is True:
                if k_nd in _vec_exp_verdict and v_nd != _vec_exp_verdict[k_nd]:
                    errors.append(f"Canonical NDJSON contradictory ok=true on {s_nd}#{id_nd}: verdict={v_nd!r} != vector expected {_vec_exp_verdict[k_nd]!r}")
                if k_nd in _vec_exp_refusal and rc_nd != _vec_exp_refusal[k_nd]:
                    errors.append(f"Canonical NDJSON contradictory ok=true on {s_nd}#{id_nd}: refusal_code={rc_nd!r} != vector expected {_vec_exp_refusal[k_nd]!r}")
        for (s_dk, sec_dk), keys_dk in dict_sec_keys.items():
            if keys_dk != sorted(keys_dk):
                errors.append(f"Canonical NDJSON dict section {s_dk} {sec_dk} not sorted lexicographically (RUNNERS.md §7.2): {keys_dk}")
        # D22-FIX-13: Automated RUNNERS.md §4 <-> schemas/runner-contract.schema.json input-key contract audit!
        runners_md_p = ROOT / "vectors" / "RUNNERS.md"
        if runners_md_p.is_file():
            # D24-FIX-16 (CAA-1 Trap #8 / L-3): Verify default journal_id formulas in RUNNERS.md §2.0 match SHA256(UTF8(...))!
            _runners_txt_d24 = runners_md_p.read_text(encoding="utf-8")
            _exp_auj = sl.sha256(b"au-j").hex()
            _exp_slj = sl.sha256(b"sl-j").hex()
            if _exp_auj not in _runners_txt_d24:
                errors.append(f"RUNNERS.md §2.0 missing exact SHA256(UTF8('au-j')) digest {_exp_auj} (D24-FIX-16 / L-3)")
            if _exp_slj not in _runners_txt_d24:
                errors.append(f"RUNNERS.md §2.0 missing exact SHA256(UTF8('sl-j')) digest {_exp_slj} (D24-FIX-16 / L-3)")
        if runners_md_p.is_file() and "runner-contract.schema.json" in schemas:
            rc_defs = schemas["runner-contract.schema.json"].get("$defs", {})
            sch_sec = {
                br["if"]["properties"]["runner"]["const"]: (
                    set(br["then"]["properties"]["inputs"].get("required", [])),
                    set(br["then"]["properties"]["inputs"].get("properties", {}).keys()),
                )
                for br in rc_defs.get("SecurityCase", {}).get("allOf", [])
            }
            sch_mat = {
                br["if"]["properties"]["runner"]["const"]: (
                    set(br["then"]["properties"]["inputs"].get("required", [])),
                    set(br["then"]["properties"]["inputs"].get("properties", {}).keys()),
                )
                for br in rc_defs.get("MatrixCase", {}).get("allOf", [])
            }
            rmd_txt = runners_md_p.read_text(encoding="utf-8")
            if "## 4. Runner Execution Contracts" in rmd_txt and "## 5. Direct Vector Suites" in rmd_txt:
                sec4_txt = rmd_txt.split("## 4. Runner Execution Contracts", 1)[1].split("## 5. Direct Vector Suites", 1)[0]
                md_runners: dict[str, tuple[set[str], set[str], set[str]]] = {}
                for rline in sec4_txt.splitlines():
                    if rline.startswith("| `") and rline.count("|") >= 5:
                        rparts = [p.strip() for p in rline.strip().strip("|").split("|")]
                        rname = rparts[0].strip("`")
                        req_base_s = re.sub(r"\*\([^)]*\)\*", "", rparts[2])
                        md_runners[rname] = (
                            set(re.findall(r"`([a-z0-9_]+)`", req_base_s)),
                            set(re.findall(r"`([a-z0-9_]+)`", rparts[2])),
                            set(re.findall(r"`([a-z0-9_]+)`", rparts[3])),
                        )
                all_sch_r = set(sch_sec) | set(sch_mat)
                if set(md_runners) != all_sch_r:
                    errors.append(f"RUNNERS.md §4 runner set mismatch vs runner-contract.schema.json: diff={sorted(set(md_runners) ^ all_sch_r)}")
                else:
                    for rname in sorted(all_sch_r):
                        rb_k, ra_k, ro_k = md_runners[rname]
                        md_all_k = ra_k | ro_k
                        if rname in sch_sec:
                            s_req_k, s_all_k = sch_sec[rname]
                            if rname == "opreturn_decode":
                                if not {"script_hex", "script_pubkey_hex"} <= md_all_k:
                                    errors.append("RUNNERS.md §4 opreturn_decode missing script_hex/script_pubkey_hex")
                            elif rname == "notary_act":
                                if s_all_k != (md_all_k - {"notary_act"}):
                                    errors.append(f"RUNNERS.md §4 notary_act keys mismatch vs schema: missing={sorted(s_all_k - md_all_k)}, phantom={sorted((md_all_k - {'notary_act'}) - s_all_k)}")
                            else:
                                if s_req_k != rb_k:
                                    errors.append(f"RUNNERS.md §4 {rname} required keys mismatch vs SecurityCase schema: missing={sorted(s_req_k - rb_k)}, extra={sorted(rb_k - s_req_k)}")
                                if s_all_k != md_all_k:
                                    errors.append(f"RUNNERS.md §4 {rname} input keys mismatch vs SecurityCase schema: omitted={sorted(s_all_k - md_all_k)}, phantom={sorted(md_all_k - s_all_k)}")
                        if rname in sch_mat:
                            m_req_k, m_all_k = sch_mat[rname]
                            if m_all_k - md_all_k:
                                errors.append(f"RUNNERS.md §4 {rname} omits MatrixCase keys: {sorted(m_all_k - md_all_k)}")
                            if rname in sch_sec and rname not in ("opreturn_decode", "notary_act"):
                                _, s_all_k = sch_sec[rname]
                                if m_all_k != s_all_k:
                                    errors.append(
                                        f"runner-contract.schema.json MatrixCase vs SecurityCase key drift on {rname}: "
                                        f"missing_in_matrix={sorted(s_all_k - m_all_k)}, extra_in_matrix={sorted(m_all_k - s_all_k)}"
                                    )
                            elif rname not in sch_sec:
                                if m_req_k != rb_k:
                                    errors.append(f"RUNNERS.md §4 {rname} required keys mismatch vs MatrixCase schema: missing={sorted(m_req_k - rb_k)}, extra={sorted(rb_k - m_req_k)}")
                                if m_all_k != md_all_k:
                                    errors.append(f"RUNNERS.md §4 {rname} input keys mismatch vs MatrixCase schema: omitted={sorted(m_all_k - md_all_k)}, phantom={sorted(md_all_k - m_all_k)}")
            # D27-FIX-08: Verify MultiStepJournalStep includes expect_root_log_id (Hex64) and journal_cas_fence requires an explicit operation branch.
            msj_props = rc_defs.get("MultiStepJournalStep", {}).get("properties", {})
            if msj_props.get("expect_root_log_id") != {"$ref": "common.schema.json#/$defs/Hex64"}:
                errors.append("D27-FIX-08: runner-contract.schema.json#/$defs/MultiStepJournalStep must declare optional expect_root_log_id ($ref Hex64)")
            jcf_br = [
                br for br in rc_defs.get("SecurityCase", {}).get("allOf", [])
                if br.get("if", {}).get("properties", {}).get("runner", {}).get("const") == "journal_cas_fence"
            ]
            jcf_inp = jcf_br[0]["then"]["properties"]["inputs"] if jcf_br else {}
            if "append_body" not in set(jcf_inp.get("required", [])) or not isinstance(jcf_inp.get("anyOf"), list) or len(jcf_inp["anyOf"]) < 2:
                errors.append("D27-FIX-08: runner-contract.schema.json journal_cas_fence inputs must require append_body plus anyOf(append_kind | use_closure_helper==true)")
        if js_ok and "runner-contract.schema.json" in schemas:
            from jsonschema import Draft202012Validator
            from referencing import Registry, Resource
            from referencing.jsonschema import DRAFT202012
            nd_res = [
                (sd.get("$id", f"https://seallink.org/schemas/{sn}"), Resource.from_contents(sd, default_specification=DRAFT202012))
                for sn, sd in schemas.items()
            ]
            nd_reg = Registry().with_resources(nd_res)
            rc_uri = schemas["runner-contract.schema.json"].get("$id", "https://seallink.org/schemas/runner-contract.schema.json")
            val_nd = Draft202012Validator({"$ref": f"{rc_uri}#/$defs/CanonicalNdjsonRow"}, registry=nd_reg)
            for idx_nd, r_nd in enumerate(ordered_rows):
                errs_nd = list(val_nd.iter_errors(r_nd))
                if errs_nd:
                    errors.append(f"Canonical NDJSON row[{idx_nd}] ({r_nd.get('suite')}#{r_nd.get('id')}) failed CanonicalNdjsonRow schema: {errs_nd[0].message}")
                    break
        if args.emit_ndjson:
            nd_bytes = b"".join(sl.jcs_encode(r_nd) + b"\n" for r_nd in ordered_rows)
            nd_emit = (Path(args.emit_ndjson), nd_bytes, len(ordered_rows))

    if all(name in vectors and isinstance(vectors[name].get("joint_prerequisites"), dict) for name in ("wire-jcs-and-hashes.json", "constraints-and-schemas.json")):
        handoff_path = ROOT / "conformance" / "joint-interop-v2-prereq.json"
        expected_handoff = joint_prerequisite_handoff(vectors)
        if not handoff_path.is_file() or handoff_path.read_bytes() != expected_handoff:
            errors.append("PR1 prerequisite handoff is not byte-equal to pinned suite projection; run tools/gen_vectors.py")
    if pqv.SUITE_NAME in vectors:
        handoff_path = ROOT / "conformance" / "joint-interop-v2-signer.json"
        if not handoff_path.is_file() or handoff_path.read_bytes() != pqv.signer_handoff(vectors[pqv.SUITE_NAME]):
            errors.append("PR2 signer handoff is not byte-equal to the pinned signed-suite projection; run tools/build_pqc_wire_v2_suite.py --write")

    # 8b. Enforce monotonic conformance floors (conformance/floor.json — shared strict duplicate-key & closed top+nested schema validator, D25-FIX-03 / L01)
    floor_path = ROOT / "conformance" / "floor.json"
    if not floor_path.is_file():
        errors.append("Missing required conformance/floor.json")
    elif not (args.fail_fast and errors):
        floor_cfg, fl_errs = ma.load_floor_json_strict(floor_path)
        if fl_errs:
            errors.extend(fl_errs)
        elif isinstance(floor_cfg, dict):
            req_suites = floor_cfg.get("required_vector_suites")
            if isinstance(req_suites, list):
                for req_s in req_suites:
                    if req_s not in vectors:
                        errors.append(f"conformance/floor.json: missing required vector suite 'vectors/{req_s}'")
            sec_cases = [
                c
                for _sh_fl in sec.SECURITY_SHARD_NAMES
                for c in vectors.get(_sh_fl, {}).get("cases", [])
            ]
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
                if not isinstance(min_v, int) or isinstance(min_v, bool):
                    errors.append(f"conformance/floor.json: required integer floor '{fk}' is missing or non-integer ({min_v!r})")
                elif actual_v < min_v:
                    errors.append(f"conformance/floor.json: {fk} violated (actual={actual_v} < min={min_v})")

    # 8c. D25-FIX-03 (H07 / F-11): Verify every continuation seal/outpoint property across schemas/*.schema.json
    # is listed in nc_rpc_adapter._CONTINUATION_SEAL_KEYS (catches key typos like roster_prev_outpoint!).
    _schema_cont_keys: set[str] = set()
    _cont_schema_targets = ("origin.schema.json", "guardian.schema.json", "manifest.schema.json")
    for _sname in _cont_schema_targets:
        _sdoc = schemas.get(_sname)
        if not isinstance(_sdoc, dict):
            continue
        def _walk_cont_props(obj: Any) -> None:
            if isinstance(obj, dict):
                props = obj.get("properties")
                if isinstance(props, dict):
                    for pk, pv in props.items():
                        _ref_s = pv.get("$ref", "") if isinstance(pv, dict) else ""
                        if pk == "slots" or (
                            _sname in ("origin.schema.json", "guardian.schema.json")
                            and isinstance(_ref_s, str)
                            and ("#/$defs/Outpoint" in _ref_s or "#/$defs/Seal" in _ref_s or "#/$defs/RevocableSeal" in _ref_s)
                            and pk not in ("registration", "seal", "genesis_seal")
                        ):
                            _schema_cont_keys.add(pk)
                for vv in obj.values():
                    _walk_cont_props(vv)
            elif isinstance(obj, list):
                for item in obj:
                    _walk_cont_props(item)
        _walk_cont_props(_sdoc)
    if not args.vectors_only:
        _missing_cont_keys = sorted(_schema_cont_keys - set(nca._CONTINUATION_SEAL_KEYS))
        if _missing_cont_keys:
            errors.append(
                f"tools/nc_rpc_adapter.py _CONTINUATION_SEAL_KEYS missing schema continuation seal/outpoint keys: {_missing_cont_keys} (H07)"
            )

    unused_codes = sorted(registered_codes - used_codes)
    if unused_codes:
        warnings.append(f"Registered refusal codes not cited in SPEC/PROFILE prose ({len(unused_codes)}): {', '.join(unused_codes)}")
    unused_types = sorted(registered_types - used_types)
    if unused_types:
        warnings.append(f"Registered object types not cited in SPEC/PROFILE prose ({len(unused_types)}): {', '.join(unused_types)}")

    if args.strict and warnings:
        for w in warnings:
            errors.append(f"[--strict] {w}")
        warnings.clear()

    # RT-B H-S6-09: write the canonical NDJSON transcript only after every check has run with zero errors.
    if nd_emit is not None:
        if errors:
            ndjson_summary = f" | NDJSON: not written ({len(errors)} error(s))"
        else:
            out_nd_path, nd_bytes, nd_rows = nd_emit
            out_nd_path.parent.mkdir(parents=True, exist_ok=True)
            out_nd_path.write_bytes(nd_bytes)
            ndjson_summary = f" | NDJSON: {nd_rows} rows -> {out_nd_path} (sha256={hashlib.sha256(nd_bytes).hexdigest()})"

    mut_summary = (
        "verifier meta-mutations skipped (--vectors-only)"
        if args.vectors_only
        else f"{mutations_killed}/10 verifier mutations killed"
    )
    print(
        f"SealLink speclint: {len(normative_files)} normative docs | "
        f"{len(rule_locations)} unique rule IDs | "
        f"{len(registered_types)} object types | "
        f"{len(registered_codes)} refusal codes ({covered_cnt}/{len(registered_codes)} executed) | "
        f"{len(schemas)} schemas (+{len(conformance_schemas)} conformance) | "
        f"{len(vectors)} vector suites ({vector_checks} crypto/logic checks, {exec_checks} live verifier checks, "
        f"{mut_summary}"
        + (f", {schema_checks} Draft 2020-12 schema checks)" if js_ok else ")")
        + ndjson_summary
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
