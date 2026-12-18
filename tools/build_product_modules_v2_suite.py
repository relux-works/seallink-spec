#!/usr/bin/env python3
"""Portable product proofs. Only --write constructs keys, envelopes, and chain fixtures."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_core_authority_v2_suite as core
import build_controller_continuity_v2_suite as cv
import seallink_ref as sl
import seallink_verifier as sv

J = dict[str, Any]
ROOT = Path(__file__).resolve().parents[1]
SUITE_NAME = "product-modules-v2.json"
VERSION = "1.0.0-draft.29"
ML, SLH, NOW = core.ML, core.SLH, core.NOW
h, digest, encoded = core.h, cv.digest, core.encoded
N, R, T = "notarization-v1", "artifact-release-v1", "transparency-v1"
C, D, M, A, P = "contracts-v1", "devices-auth-v1", "mail-v1", "agent-rental-v1", "delegation-pools-v1"
PRODUCTS = (N, R, T, C, D, M, A, P)
OFF, ABSENT, BAD, SHALLOW = (
    "ACTION_UNSUPPORTED",
    "CRED_ANCHOR_MISSING",
    "CHAIN_FRAME_INVALID",
    "CHAIN_DEPTH_INSUFFICIENT",
)
SPENT, DOWN, CAUSE, BROKEN = "SEAL_SPENT", "SEAL_UNAVAILABLE", "CRED_REVOKED_FOR_CAUSE", "CRED_ISSUER_CLOSED"
ITEM, INVALID, REPLAY = "item-withdrawal", "WIRE_MEMBER", "INVOKE_REPLAY"
LOG, FRAUD, REVOKED = "log-head", "LOG_COMPROMISED", "LOG_ENTRY_REVOKED"
ACT, CRED = "verify_notary_act_v2", "verify_credential_v2"
RELEASE, APPROVE = "verify_release_v2", "verify_document_approval_policy_v2"
RESERVE, SETTLE = "admit_and_reserve_v2", "settle_invocation_v2"
JID = h("product-journal")


def packed(data: Any, table: J) -> Any:
    """Intern repeated subtrees bottom up. Addresses cover the expanded canonical value."""
    if not isinstance(data, (dict, list)):
        return data
    if isinstance(data, dict):
        value = {k: packed(v, table) for k, v in data.items()}
    else:
        value = [packed(v, table) for v in data]
    if len(encoded(value)) < 240:
        return value
    addr = digest(data)
    table.setdefault(addr, value)
    return {"$object": addr}


def unpack(node: Any, table: J, used: set[str] | None = None, path: frozenset[str] = frozenset()) -> Any:
    if isinstance(node, dict):
        if set(node) == {"$object"}:
            key = node["$object"]
            if key in path or key not in table:
                raise ValueError("cyclic or missing product object")
            if used is not None:
                used.add(key)
            return unpack(table[key], table, used, path | {key})
        return {k: unpack(v, table, used, path) for k, v in node.items()}
    if isinstance(node, list):
        return [unpack(v, table, used, path) for v in node]
    return node


def step(
    op: str,
    args: J,
    code: str = "",
    writes: str = "",
    *,
    modules: tuple = PRODUCTS,
    details: J | None = None,
    journal: str = "primary",
    **opts: Any,
) -> J:
    return {
        "operation": op,
        "modules": ["core", *modules],
        "request": args,
        "code": code,
        "journal": journal,
        "writes": writes.split(),
        "details": details or {},
        **opts,
    }


class Corpus:
    def __init__(self) -> None:
        self.data = {"suite": "product-modules-v2", "version": VERSION, "objects": {}, "cases": []}

    def add(self, cid: str, *steps: J) -> None:
        calls = []
        positions: dict[str, int] = {}
        for call in steps:
            k = call["journal"]
            before = positions.get(k, 0)
            positions[k] = before + len(call["writes"])
            calls.append(
                {
                    **call,
                    "request": packed(call["request"], self.data["objects"]),
                    "before": before,
                    "after": positions[k],
                }
            )
        code = steps[-1]["code"]
        self.data["cases"].append(
            {"id": cid, "steps": calls, "expected_verdict": "REFUSE" if code else "PASS", "expected_refusal": code}
        )


def _reopen(journal: sv.FencedJournalV2, modules: list[str]) -> sv.FencedJournalV2:
    restored = sv.FencedJournalV2.replay_persisted_entries(
        journal.journal_id,
        [encoded(e) for e in journal.entries],
        chain_scope=core.SCOPE,
        external_witness=journal.external_witness,
        store_commitment=journal.commitment,
        enabled_modules=modules,
        retained_envelopes=journal.retained_envelopes,
    )
    assert restored.pos == journal.pos and restored.state == journal.state and restored.entries == journal.entries
    return restored


@lru_cache(maxsize=1)
def signed_slots() -> dict[str, tuple[tuple[str, ...], ...]]:
    """Read the public alternatives once. A literal raw_hex in application data is just data."""
    defs = json.loads((ROOT / "schemas/runner-contract.schema.json").read_text(encoding="utf-8"))["$defs"]

    def paths(node: J, prefix: tuple[str, ...] = ()):
        ref = node.get("$ref", "")
        if ref == "#/$defs/RawSignedEnvelopeV2":
            yield prefix
        elif ref.startswith("#/$defs/"):
            yield from paths(defs[ref.split("/")[-1]], prefix)
        for opt in node.get("oneOf", []):
            yield from paths(opt, prefix)
        for key, sub in node.get("properties", {}).items():
            yield from paths(sub, (*prefix, key))

    slots = {}
    for name in ("ProductV2Request", "CoreV2Request"):
        for branch in defs[name]["oneOf"]:
            fields = branch["properties"]
            op = fields["operation"]["const"]
            if op in PRODUCT_METHODS or op in CORE_METHODS:
                slots[op] = tuple(paths(fields["inputs"]))
    return slots


def _signed_fields(op: str, request: J):
    for path in signed_slots().get(op, ()):
        parent = request
        for name in path[:-1]:
            parent = parent.get(name) if isinstance(parent, dict) else None
        if isinstance(parent, dict) and path[-1] in parent:
            yield path, parent, path[-1]


def paired_byte_slots(case: J, suite: J) -> set[tuple[str, tuple[str, ...]]]:
    """Only a byte sequence with an executable object control earns slot coverage."""
    covered = set()
    if "expanded_control" in case:
        for call in case["steps"]:
            op = call["operation"]
            for path, parent, key in _signed_fields(op, unpack(call["request"], suite["objects"])):
                if isinstance(parent[key], dict) and set(parent[key]) == {"raw_hex"}:
                    covered.add((op, path))
    return covered


def _dispatch_copy(op: str, request: J) -> J:
    """Keep the JSON projection untouched, including nested commands and secondary proofs."""
    # Source journals are live handles. Their projected retained envelopes
    # are already bytes in the native store and never replace the handle.
    data = {k: v if k == "source_journal" else copy.deepcopy(v) for k, v in request.items()}
    for _, parent, key in _signed_fields(op, data):
        value = parent[key]
        if isinstance(value, dict) and set(value) == {"raw_hex"}:
            raw = value["raw_hex"]
            if isinstance(raw, str) and re.fullmatch(r"(?:[0-9a-f]{2})*", raw):
                parent[key] = bytes.fromhex(raw)
    return data


def _wrapped_control(op: str, request: J) -> J:
    """Build the byte twin only for slots with an actual envelope in the object control."""
    data = copy.deepcopy(request)
    for _, parent, key in _signed_fields(op, data):
        if isinstance(parent[key], dict) and set(parent[key]) == {"payload", "policy", "sigs"}:
            parent[key] = {"raw_hex": encoded(parent[key]).hex()}
    return data


def _replay_tail(journal: sv.FencedJournalV2, data: J) -> sv.VerifierResult:
    """Check a structurally valid next record against both exact and one-entry-behind witnesses."""
    tail = {
        "type": "seallink-journal-entry/2",
        "journal_id": journal.journal_id,
        "pos": journal.pos + 1,
        "prev_commitment": journal.commitment,
        "kind": data["kind"],
        "body": data["body"],
    }
    assert not sv.validate_against_schema("core-v2.schema.json#/$defs/JournalEntryV2", tail)
    commitment = core.step_commitment(journal.commitment, tail)
    confirmed = {**journal.external_witness, "pos": tail["pos"], "commitment": commitment}
    outcomes = []
    for initial in (confirmed, journal.external_witness):
        witness = copy.deepcopy(initial)
        try:
            recovered = sv.FencedJournalV2.replay_persisted_entries(
                journal.journal_id,
                [encoded(e) for e in [*journal.entries, tail]],
                chain_scope=journal.chain_scope,
                external_witness=witness,
                write_token=journal.write_token,
                store_commitment=commitment,
                enabled_modules={"core"},
            )
        except ValueError as exc:
            assert witness == initial
            outcomes.append(str(exc))
        else:
            assert recovered.entries == [*journal.entries, tail] and witness == confirmed
            outcomes.append("")
    assert outcomes[0] == outcomes[1]
    return sv.VerifierResult("REFUSE", outcomes[0]) if outcomes[0] else sv.VerifierResult("ADMIT")


def _invoke(verifier: sv.Tier1Verifier, journal: sv.FencedJournalV2, op: str, data: J) -> sv.VerifierResult:
    if op == "recover_fence" and "expected_envelope" not in data:
        raise AssertionError("missing retained bytes control")
    if op == "constructor":
        for index in range(256):
            modules = {"core", *(tag for i, tag in enumerate(PRODUCTS) if index & (1 << i))}
            permitted = A not in modules or C in modules
            for build in (
                lambda: sv.Tier1Verifier(
                    enabled_modules=modules, enabled_profiles=frozenset(["seallink_v2"])
                ).enabled_v2_modules,
                lambda: sv.FencedJournalV2(JID, chain_scope=core.SCOPE, enabled_modules=modules).enabled_modules,
            ):
                try:
                    got = build()
                except ValueError:
                    assert not permitted
                else:
                    assert permitted and got == modules
        for tag in data["invalid_journal_tags"]:
            try:
                sv.FencedJournalV2(JID, chain_scope=core.SCOPE, enabled_modules=["core", tag])
            except ValueError:
                continue
            raise AssertionError(tag)
        return sv.VerifierResult("ADMIT")
    if op == "older-reader":
        err = sv.validate_against_schema(data["schema"], data["payload"])
        return sv.VerifierResult("REFUSE", err) if err else sv.VerifierResult("ADMIT")
    if op == "recover_fence":
        try:
            env = journal.recover_fence(data["holder_actor_id"], data["migration_id"])
        except ValueError as exc:
            return sv.VerifierResult("REFUSE", str(exc))
        assert env == encoded(data["expected_envelope"])
        return sv.VerifierResult("ADMIT")
    if op == "replay-tail":
        return _replay_tail(journal, data)
    if op == "append":
        try:
            entry = journal.append(data["kind"], data["body"])
        except ValueError as exc:
            return sv.VerifierResult("REFUSE", str(exc))
        return sv.VerifierResult("ADMIT", journal_writes=[entry] if entry else [])
    if op in ("verify_wire_v2", "verify_v2_unsigned_bytes", "verify_v2_unsigned_object"):
        if op == "verify_v2_unsigned_bytes":
            obj = data.pop("object")
            if "padding" in data:
                obj["extra"] = "x" * data.pop("padding")
            data["raw"] = encoded(obj)
        ok, result = getattr(verifier, op)(**data)
        return sv.VerifierResult("ADMIT") if ok else sv.VerifierResult("REFUSE", result)
    data = _dispatch_copy(op, data)
    if "chain" in data:
        data["chain"] = sv.ChainView(data["chain"])
    if op == "verify_private_section_disclosure_v2":
        data["body_bytes"] = bytes.fromhex(data.pop("body_hex"))
    if op == "verify_v2_role_authority":
        return verifier.verify_v2_role_authority(**data, journal=journal)
    if op == "resolve_controller_v2":
        state, err = verifier.resolve_controller_v2(**data, journal=journal)
        return sv.VerifierResult("REFUSE", err) if err else sv.VerifierResult("ADMIT", details=state)
    data["journal" if op in (RESERVE, SETTLE) else "journal_v2"] = journal
    return getattr(verifier, op)(**data)


# The constructor, direct wire checks, recovery and PR 3 calls retain their
# existing runner forms. The 22 product calls share these two projections.
CORE_METHODS = (RESERVE, SETTLE, "verify_private_section_disclosure_v2")
PRODUCT_METHODS = frozenset(
    [
        "verify_notary_act_v2",
        "verify_credential_v2",
        "verify_document_approval_policy_v2",
        "verify_log_checkpoint_v2",
        "verify_log_entry_v2",
        "verify_log_fraud_proof_v2",
        "verify_release_v2",
        "verify_notarized_release_v2",
        "verify_hardened_gatekeeper_v2",
        "verify_assent_v2",
        "verify_contract_assents_v2",
        "verify_termination_v2",
        "verify_device_entry_v2",
        "verify_card_v2",
        "verify_owner_command_v2",
        "verify_auth_challenge_v2",
        "verify_auth_upgrade_v2",
        "verify_session_open_v2",
        "verify_session_use_v2",
        "verify_service_provider_v2",
        "verify_migration_v2",
        "verify_mail_screening_v2",
    ]
)
HELPERS = {
    "constructor",
    "older-reader",
    "restart",
    "append",
    "replay-tail",
    "recover_fence",
    "verify_wire_v2",
    "verify_v2_unsigned_object",
    "verify_v2_unsigned_bytes",
    "resolve_controller_v2",
    "verify_v2_role_authority",
}


def store_projection(j: sv.FencedJournalV2) -> J:
    data = {
        "witness": dict(j.external_witness),
        "entries": list(j.entries),
        "write_token": j.write_token,
        "store_commitment": j.commitment,
    }
    if j.retained_envelopes:
        data["retained_envelopes"] = {addr: {"raw_hex": raw.hex()} for addr, raw in j.retained_envelopes.items()}
    return data


def check_contract(call: J, request: J, result: sv.VerifierResult, coverage: set[str]) -> None:
    """Project the actual call *after* dispatch, so malformed controls reach the public verifier."""
    op = call["operation"]
    core_call = op in CORE_METHODS
    prefix = "runner-contract.schema.json#/$defs/" + ("CoreV2" if core_call else "ProductV2")
    output = {"operation": op, "verdict": result.verdict, "journal_writes": result.journal_writes, **result.details}
    if result.refusal_code:
        output["refusal_code"] = result.refusal_code
    assert not sv.validate_against_schema(prefix + "Result", output), (op, "result", list(output))
    error = sv.validate_against_schema(prefix + "Request", request)
    malformed = call.get("invalid_request", False)
    assert type(malformed) is bool and (not malformed or result.verdict == "REFUSE")
    assert error == ("WIRE_MEMBER" if malformed else None), (op, "request", error)
    if not malformed and op not in coverage:
        coverage.add(op)
        assert sv.validate_against_schema(prefix + "Request", {**request, "unused": True}) == "WIRE_MEMBER"
        assert sv.validate_against_schema(prefix + "Result", {**output, "unused": True}) == "WIRE_MEMBER"


def execute_case(case: J, suite: J, *, contracts: set[str] | None = None) -> tuple[str, str]:
    """Check every step, even when the last call is an idempotent replay."""
    journals = {}
    control = None
    if "expanded_control" in case:
        control = next(c for c in suite["cases"] if c["id"] == case["expanded_control"])
        assert "expanded_control" not in control and len(control["steps"]) == len(case["steps"])
    for index, call in enumerate(case["steps"]):
        if call["operation"] not in HELPERS | PRODUCT_METHODS | set(CORE_METHODS):
            raise ValueError("unknown product operation")
        key = call["journal"]
        modules = call["modules"]
        if key not in journals:
            journals[key] = sv.FencedJournalV2(
                JID if key == "primary" else h(key),
                chain_scope=core.SCOPE,
                enabled_modules=call.get("journal_modules", modules),
            )
        j = journals[key]
        if "witness_patch" in call:
            j.external_witness.update(call["witness_patch"])
        before = copy.deepcopy((j.external_witness, j.commitment, j.entries, j.state, j.retained_envelopes))
        assert j.pos == call["before"]
        v = sv.Tier1Verifier(
            *core.SCOPE,
            enabled_profiles=frozenset() if call.get("disabled") else frozenset({"seallink_v2"}),
            enabled_modules=["core"] if call.get("disabled") else modules,
            operator_min_depth=call.get("depth", 1),
        )
        args = unpack(call["request"], suite["objects"])
        peer = None
        if control is not None:
            # Hold the prefix, policy and transaction inputs fixed across both ingress paths.
            source = control["steps"][index]
            assert core.without(call, "request") == core.without(source, "request")
            expanded = unpack(source["request"], suite["objects"])
            assert args == _wrapped_control(call["operation"], expanded)
            if args != expanded:
                peer = copy.deepcopy(j)
        if "source" in call:
            args["source_journal"] = journals[call["source"]]
            if peer is not None:
                expanded["source_journal"] = journals[call["source"]]
        if call["operation"] == "restart":
            j = journals[key] = _reopen(j, modules)
            result = sv.VerifierResult("ADMIT")
        else:
            if "log_padding" in call:
                args["log_ctx"]["extra"] = "x" * call["log_padding"]
            projection = None
            if contracts is not None and call["operation"] not in HELPERS:
                inputs = dict(args)
                if "source_journal" in inputs:
                    inputs["source_journal"] = store_projection(inputs["source_journal"])
                projection = {"operation": call["operation"], "inputs": inputs}
                if call["operation"] not in CORE_METHODS:
                    projection["enabled_modules"] = modules
                if not call.get("omit_journal"):
                    store = store_projection(j)
                    if call["operation"] in CORE_METHODS:
                        store.pop("retained_envelopes", None)
                    projection["journal_v2"] = store
            result = _invoke(v, None if call.get("omit_journal") else j, call["operation"], args)
            if peer is not None:
                other = _invoke(v, None if call.get("omit_journal") else peer, call["operation"], expanded)
                assert result == other, (case["id"], index, "byte/object result mismatch")
                assert store_projection(j) == store_projection(peer) and j.state == peer.state
            if projection is not None:
                check_contract(call, projection, result, contracts)
        code = result.refusal_code or ""
        if call["code"] != code:
            return ("REFUSE" if code else "PASS", code) if index == len(case["steps"]) - 1 else ("PRIOR", code)
        assert result.verdict == ("REFUSE" if code else call.get("verdict", "ADMIT")), (index, result.verdict)
        if call.get("exact_details"):
            assert result.details == call["details"], (case["id"], index, "unexpected or missing evidence")
        for k, value in call["details"].items():
            assert k in result.details and result.details[k] == value, (index, k, result.details.get(k), value)
        delta = j.entries[call["before"] :]
        assert call["writes"] == [e["kind"] for e in delta] and delta == result.journal_writes, (
            index,
            call["writes"],
            [e["kind"] for e in delta],
        )
        assert j.pos == call["after"] == j.external_witness["pos"]
        if not delta:
            assert (j.external_witness, j.commitment, j.entries, j.state, j.retained_envelopes) == before
        prev = before[1]
        for i, entry in enumerate(delta):
            assert (entry["journal_id"], entry["pos"], entry["type"], entry["prev_commitment"]) == (
                j.journal_id,
                call["before"] + i + 1,
                "seallink-journal-entry/2",
                prev,
            )
            assert len(encoded(entry)) <= 65536
            prev = core.step_commitment(prev, entry)
        assert prev == j.commitment == j.external_witness["commitment"]
        if "balances" in call:
            actual = sorted([list(k[1:]) + [val] for k, val in j.state.charges.items()])
            assert actual == call["balances"], actual
        if "last_body" in call:
            assert all(j.entries[-1]["body"].get(k) == val for k, val in call["last_body"].items())
    return ("REFUSE" if code else "PASS", code)


def restart(**options: Any) -> J:
    return step("restart", {}, **options)


def frame(opcode: int, addr: str) -> str:
    """Independent 42-byte locator-free SLNK encoding for signed product anchors."""
    return f"6a05534c4e4b{opcode:02x}2201{addr}00"


def anchor(
    chain: J,
    opcode: int,
    obj: J,
    height: int = 103,
    *,
    addr: str = "",
    spend: J | None = None,
    selector: list[str] | None = None,
) -> str:
    commitment = addr or digest(obj)
    txid = h(f"anchor-{opcode}-{height}-{commitment}")
    vin = sv.make_segwit_input(h("fees-" + txid), 0)
    if spend:
        output = chain["txs"][spend["txid"]]["outputs"][str(spend["vout"])]
        output["spent_by_txid"] = txid
        vin = sv.make_segwit_input(
            spend["txid"],
            spend["vout"],
            witness_extra=selector or [spend["script_policy"]["pk"]],
            prevout_script_pubkey_hex=output["script_pubkey_hex"],
        )
    chain["txs"][txid] = {
        **core.block(height),
        "inputs": [vin],
        "outputs": {"0": {"script_pubkey_hex": frame(opcode, commitment), "value_sat": 0}},
    }
    return txid


def snapshot(*actors: core.Actor, tip: int = 110, now: int = NOW) -> J:
    blocks = {cv.h(f"block{i}"): i for i in range(88, tip + 1)}
    chain = core.matrix.sync_chain_tip(
        {
            **core.COMMON,
            "now": now,
            "txs": {},
            "names": {},
            "blocks": blocks,
            "clock_source": "regtest_deterministic",
        },
        tip,
        cv.h(f"block{tip}"),
    )
    for actor in actors:
        actor.bind(chain)
    return copy.deepcopy(chain)


def lineage(actor: core.Actor) -> J:
    return {"name": actor.name, "proof_bundle": copy.deepcopy(actor.proofs)}


def document(actor: core.Actor, signer: str, kind: str, **fields: Any) -> J:
    return actor.sign(
        signer,
        {**actor.common, "type": "seallink-" + kind + "/2", "role_policy_sha256": actor.pid(signer), **fields},
    )


def product(actor: core.Actor, kind: str = "document-approval", **edits: Any) -> J:
    p = {"target_sha256": h("document"), "act_kind": kind, "lifecycle": "eternal"}
    if kind.startswith("artifact-"):
        p.update(claims=["build"])
    elif kind == "document-approval":
        p.update(purpose="Finance", approval_scope="2026", policy_ref=h("opaque"))
    elif kind == "child-within-parent":
        p.update(parent_grant_id=h("parent"), row_ordinal=1)
    return document(actor, "notary", "notary", **{**p, **edits})


def cred(actor: core.Actor, subject: core.Actor, **edits: Any) -> J:
    fields = {
        "subject_actor_id": subject.actor,
        "subject_controller_epoch": 1,
        "claims": {"class": "external", "count": 1, "ok": True},
        "credential_kind": "other/public",
        "not_before": 103,
        "not_after": 115,
        "lifecycle": "eternal",
    }
    return document(actor, "cred", "credential", **{**fields, **edits})


def direct(
    actor: core.Actor,
    env: J,
    subject: core.Actor | None = None,
    *,
    height: int = 103,
    chain: J | None = None,
    **anchor_edits: Any,
) -> J:
    if chain is None:
        chain = snapshot(actor, *([subject] if subject else []))
    opcode = 4 if env["payload"]["type"] == "seallink-notary/2" else 9
    txid = anchor(chain, opcode, env, height, **anchor_edits)
    args = {"raw_or_env": env, "chain": chain, "anchor_txid": txid, **lineage(actor)}
    if subject:
        args["subject_proof_bundle"] = lineage(subject)
    return args


# Frozen PR 3 reader. The sole difference in the pair is lifecycle.
FROZEN_NOTARY = json.loads(
    r"""{
  "type": "object",
  "additionalProperties": false,
  "required": [
    "type",
    "network",
    "genesis",
    "actor_id",
    "controller_epoch",
    "role_policy_sha256",
    "target_sha256",
    "act_kind",
    "claims"
  ],
  "properties": {
    "type": {
      "const": "seallink-notary/2"
    },
    "network": {
      "enum": [
        "namecoin:main",
        "namecoin:regtest"
      ]
    },
    "genesis": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$",
      "minLength": 64,
      "maxLength": 64
    },
    "actor_id": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$",
      "minLength": 64,
      "maxLength": 64
    },
    "controller_epoch": {
      "type": "integer",
      "minimum": 1,
      "maximum": 9007199254740991
    },
    "role_policy_sha256": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$",
      "minLength": 64,
      "maxLength": 64
    },
    "target_sha256": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$",
      "minLength": 64,
      "maxLength": 64
    },
    "act_kind": {
      "enum": [
        "artifact-review",
        "artifact-withdrawal"
      ]
    },
    "claims": {
      "type": "array",
      "minItems": 1,
      "maxItems": 64,
      "uniqueItems": true,
      "items": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128
      }
    },
    "evidence_sha256": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$",
      "minLength": 64,
      "maxLength": 64
    },
    "statement": {
      "type": "string",
      "minLength": 1,
      "maxLength": 140000
    }
  }
}"""
)


class Threshold(core.Actor):
    """One selected threshold policy, multiple real signing subsets for the same payload."""

    def __init__(self, label: str, m: int = 2, n: int = 3, role: str = "notary", alg: str = ML):
        self.bound = role
        keys = [cv.key(alg, f"{label}-{i}") for i in range(n)]
        self.policy = {"alg": alg, "m": m, "pks": [p["pks"][0] for p, sk in keys]}
        self.signers = {i: sk for i, (p, sk) in enumerate(keys)}
        super().__init__(alg, label)

    def pid(self, label: str) -> str:
        return digest(self.policy) if label == self.bound else super().pid(label)

    def sign(self, label: str, payload: J) -> J:
        if label != self.bound:
            return super().sign(label, payload)
        return sl.sign_v2_envelope(payload, self.policy, {i: self.signers[i] for i in range(self.policy["m"])})


def withdraw(
    args: J,
    actor: core.Actor,
    kind: str,
    *,
    height: int = 109,
    plain: bool = False,
    swap: bool = False,
    **edits: Any,
) -> J:
    data = copy.deepcopy(args)
    p = data["raw_or_env"]["payload"]
    token = p[kind + "_seal"]
    if plain:
        core.spend(data["chain"], kind, height=height)
    else:
        fields = {"target_kind": kind, "withdrawn_id": digest(p), "reason_code": "superseded", "issued_at": NOW}
        doc = document(
            actor, "notary" if kind == "notary" else "cred", "credential-withdrawal", **{**fields, **edits}
        )
        anchor(
            data["chain"],
            5 if kind == "notary" else 10,
            doc,
            height=height,
            spend=token,
            addr=digest(doc["payload"]) if swap else "",
        )
        data["withdrawal_doc"] = doc
    return data


def direct_cases(c: Corpus, alg: str) -> None:
    a = core.Actor(alg, "notary")
    # All seven kinds share the same closed envelope. The PR 2 kinds still require claims.
    for kind in (
        "artifact-review",
        "artifact-withdrawal",
        "document-approval",
        "contract-notarization",
        "certified-copy",
        "fact-attestation",
        "child-within-parent",
    ):
        env = product(a, kind)
        args = direct(a, env)
        c.add(
            f"C-{alg}-{kind}",
            step(ACT, args, modules=(N,), details={"act_id": digest(env["payload"]), "act_kind": kind}),
        )
    if alg != ML:
        return
    c.add(
        "A-all-constructor-subsets",
        step(
            "constructor",
            {
                "invalid_journal_tags": [
                    "bearer-sessions",
                    "service-migration",
                    "slip-spv",
                    "slip-civil",
                    "slip-arbitration",
                    "unknown-v1",
                ]
            },
        ),
    )
    request = direct(a, product(a))
    c.add("A-disabled-profile", step(ACT, request, OFF, disabled=True))
    c.add("A-disabled-notary", step(ACT, request, OFF, modules=()))
    c.add("A-disabled-journal", step(ACT, request, OFF, journal_modules=["core"]))
    c.add(
        "A-wrong-network",
        step(ACT, {**request, "chain": {**request["chain"], "network": "namecoin:main"}}, "CHAIN_MISMATCH"),
    )
    c.add("A-depth-zero", step(ACT, {**request, "min_depth": 0}, "WIRE_INTEGER", invalid_request=True))
    c.add(
        "A-invalid-observation",
        step(ACT, {**request, "chain": {}}, "NAME_HISTORY_UNAVAILABLE", invalid_request=True),
    )
    c.add(
        "C-notary-33-claims",
        step(ACT, direct(a, product(a, "artifact-review", claims=[str(i) for i in range(33)]))),
    )
    arch = a.role("notary")
    older = {"payload": arch["payload"], "schema": FROZEN_NOTARY}
    c.add("C-archival-notary", step("verify_wire_v2", {"envelope": arch}), step(ACT, direct(a, arch), INVALID))
    c.add("C-older-reader-archival", step("older-reader", older))
    c.add(
        "C-older-reader-extended",
        step("older-reader", {**older, "payload": {**arch["payload"], "lifecycle": "eternal"}}, INVALID),
    )
    c.add(
        "C-claims-required",
        step(ACT, direct(a, product(a, "artifact-review", claims=[])), INVALID, invalid_request=True),
    )
    c.add(
        "C-document-forbids-child", step(ACT, direct(a, product(a, row_ordinal=1)), INVALID, invalid_request=True)
    )
    bad_lf = copy.deepcopy(product(a))
    bad_lf["payload"]["policy_ref"] = "a\nb"
    c.add("C-opaque-policy-no-LF", step(ACT, direct(a, bad_lf), "WIRE_STRING", invalid_request=True))
    review = product(a, "artifact-review")
    withdrawn = product(a, "artifact-withdrawal", withdrawn_act_id=digest(review["payload"]))
    c.add("C-withdraw-prior", step(ACT, {**direct(a, withdrawn), "prior_act": review}))
    c.add("C-withdraw-unrelated", step(ACT, {**direct(a, withdrawn), "prior_act": product(a)}, "NOTARY_REQUIRED"))
    # A threshold endorsement identifies one signed form at the issuance block.
    threshold = Threshold("threshold")
    chain = snapshot(threshold)
    core.create_seal(chain, "notary")
    x = product(threshold, lifecycle="revocable", notary_seal=core.seal("notary"))
    y = sl.sign_v2_envelope(x["payload"], threshold.policy, {i: threshold.signers[i] for i in (0, 2)})
    assert digest(x) != digest(y)
    issued = direct(threshold, x, chain=chain)
    c.add("B-04-threshold-matching", step(ACT, issued, depth=8))
    c.add("B-04-shallow", step(ACT, issued, SHALLOW, depth=9))
    c.add(
        "B-04-logical",
        step(ACT, direct(threshold, x, chain=copy.deepcopy(chain), addr=digest(x["payload"])), ABSENT),
    )
    c.add("B-04-other-subset", step(ACT, {**issued, "raw_or_env": y}, ABSENT))
    c.add("B-04-unobserved-seal", step(ACT, direct(threshold, x), DOWN))
    c.add("B-04-seal-after-issuance", step(ACT, direct(threshold, x, height=100, chain=copy.deepcopy(chain)), BAD))
    cause = withdraw(issued, threshold, "notary")
    pending = core.without(cause, "withdrawal_doc")
    alternate = direct(threshold, y, chain=copy.deepcopy(cause["chain"]))
    matching = {**alternate, "withdrawal_doc": cause["withdrawal_doc"]}
    mismatch = {**pending, "withdrawal_doc": cv.corrupt(cause["withdrawal_doc"])}
    refusal = step(ACT, pending, SPENT, ITEM, details={"cause_verified": False})
    unrelated = direct(threshold, product(threshold, statement="independent"), chain=copy.deepcopy(cause["chain"]))
    c.add(
        "B-05-append-only-cause",
        refusal,
        restart(),
        step(ACT, mismatch, BAD),
        step(ACT, matching, CAUSE, ITEM, details={"cause_verified": True}),
        restart(),
        step(ACT, cause, CAUSE),
        step(ACT, alternate, CAUSE),
        step(ACT, unrelated),
    )
    c.add("B-05-plain", step(ACT, withdraw(issued, threshold, "notary", plain=True), SPENT, ITEM))
    c.add("B-05-wrong-document", step(ACT, mismatch, BAD, ITEM), step(ACT, pending, SPENT))
    c.add("B-05-wrong-kind", step(ACT, withdraw(issued, threshold, "notary", target_kind="credential"), BAD, ITEM))
    c.add("B-05-wrong-id", step(ACT, withdraw(issued, threshold, "notary", withdrawn_id=h("wrong")), BAD, ITEM))
    c.add("B-05-logical", step(ACT, withdraw(issued, threshold, "notary", swap=True), BAD, ITEM))
    c.add("B-05-shallow", step(ACT, cause, DOWN, depth=3))
    c.add("B-05-matching", step(ACT, cause, CAUSE, ITEM, depth=2), step(ACT, cause, CAUSE))
    c.add("B-05-historical", step(ACT, cause, CAUSE, ITEM), step(ACT, {**cause, "eval_height": 108}))


def credential_cases(c: Corpus) -> None:
    issuer, subject = core.Actor(ML, "school"), core.Actor(ML, "qualified")
    env = cred(issuer, subject)
    args = direct(issuer, env, subject)
    valid = {
        "issuer_eligible": "unevaluated",
        "issuer_valid": True,
        "subject_epoch_matched": True,
        "issuance_height": 103,
        "eval_height": 110,
        "horizon_height": 110,
        "eval_block_hash": cv.h("block110"),
        "horizon_block_hash": cv.h("block110"),
    }
    c.add("C-credential", step(CRED, args, modules=(N,), details=valid))
    c.add("C-credential-disabled", step(CRED, args, OFF, modules=()))
    for match, actors in (("eligible", [issuer.actor]), ("ineligible", [])):
        c.add(
            "C-issuer-" + match,
            step(CRED, {**args, "eligible_issuers": actors}, details={"issuer_eligible": match}),
        )
    c.add(
        "C-credential-missing-subject",
        step(
            CRED,
            core.without(args, "subject_proof_bundle"),
            "CONTROLLER_PROOF_UNAVAILABLE",
            details={"subject_epoch_matched": None},
        ),
    )
    c.add(
        "C-credential-incomplete-subject",
        step(
            CRED,
            {**args, "subject_proof_bundle": {"name": subject.name, "proof_bundle": {}}},
            "CONTROLLER_PROOF_UNAVAILABLE",
            details={"subject_epoch_matched": None},
            invalid_request=True,
        ),
    )
    c.add(
        "C-subject-epoch-is-comparison",
        step(CRED, {**args, "expected_subject_epoch": 2}, details={"subject_epoch_matched": False}),
    )
    c.add("B-09-logical", step(CRED, direct(issuer, env, subject, addr=digest(env["payload"])), ABSENT))
    args["chain"]["blocks"][cv.h("block0")] = 0
    for e, horizon, expected in (
        (103, 103, ""),
        (0, 110, ABSENT),
        (102, 110, ABSENT),
        (110, 109, "WIRE_INTEGER"),
        (110, 111, "WIRE_INTEGER"),
        (-1, 109, "WIRE_INTEGER"),
    ):
        c.add(
            f"C-height-{e}-{horizon}",
            step(CRED, {**args, "eval_height": e, "horizon_height": horizon}, expected, invalid_request=e < 0),
        )
    for k in ("eval_block_hash", "horizon_block_hash"):
        c.add(
            "C-swapped-" + k,
            step(
                CRED,
                {**args, "eval_height": 109, k: cv.h("block110" if k.startswith("eval") else "block109")},
                "CHAIN_MISMATCH",
            ),
        )
    for lower, upper, error in [
        (110, 110, "WIRE_INTEGER"),
        (110, 111, ""),
        (111, 115, "CRED_WINDOW_CLOSED"),
        (105, 110, "CRED_WINDOW_CLOSED"),
    ]:
        other = cred(issuer, subject, not_before=lower, not_after=upper)
        c.add(f"C-credential-window-{lower}-{upper}", step(CRED, direct(issuer, other, subject), error))
    # The registration is renewed at 115. A high horizon cannot rewrite an older subject epoch.
    moved = snapshot(issuer, subject, tip=130)
    subject.bind(moved, "transfer")
    move = moved["names"][subject.name]["updates"][-1]
    for v in (move, moved["txs"][move["txid"]]):
        v.update(core.block(115))
    issuer.bind(moved, "rotate-grant")
    changes = direct(issuer, cred(issuer, subject, not_after=140), subject, chain=moved)
    for e in (110, 114, 115, 125):
        c.add(
            f"C-subject-transfer-{e}",
            step(
                CRED,
                {**changes, "eval_height": e, "horizon_height": 130},
                details={"subject_epoch_matched": e < 115, "subject_epoch_at_E": 1 if e < 115 else 2},
            ),
        )
    newer = direct(
        issuer, cred(issuer, subject, lifecycle="revocable", credential_seal=core.seal("credential")), subject
    )
    core.create_seal(newer["chain"], "credential")
    spent = withdraw(newer, issuer, "credential")
    c.add("C-credential-sealed", step(CRED, newer))
    c.add(
        "C-credential-shallow-status", step(CRED, spent, DOWN, depth=3, details={"current_status": "unavailable"})
    )
    c.add(
        "B-0a-upgrade",
        step(CRED, core.without(spent, "withdrawal_doc"), SPENT, ITEM),
        restart(),
        step(CRED, spent, CAUSE, ITEM),
        step(CRED, spent, CAUSE),
        step(CRED, {**spent, "eval_height": 108}),
    )
    c.add("B-0a-mismatched", step(CRED, withdraw(newer, issuer, "credential", swap=True), BAD, ITEM))
    c.add("B-0a-plain", step(CRED, withdraw(newer, issuer, "credential", plain=True), SPENT, ITEM))
    for cutoff in (103, 104):
        src = core.Actor(ML, "school")
        src.standalone(src.brk("cred", cutoff), 107)
        test = direct(src, env, subject)
        c.add(
            f"C-cred-break-{cutoff}",
            step(CRED, test, BROKEN if cutoff == 103 else "", "controller-closure" if cutoff == 103 else ""),
        )


CHECKPOINT, ENTRY, FRAUD_API = "verify_log_checkpoint_v2", "verify_log_entry_v2", "verify_log_fraud_proof_v2"


def leaf(tag: int, env: J) -> str:
    return core.tag_hash("seallink-log-entry/2", bytes([tag]) + bytes.fromhex(digest(env)))


class Log:
    """An independently built chain of native SegWit seals and confirmed 0x14 transactions."""

    def __init__(self, actor: core.Actor, role: str = "notary", *, lid: str = "", chain: J | None = None):
        self.actor, self.role = actor, role
        self.signer = role
        self.root = self.lid = lid or h(actor.name + role + "-log")
        self.chain = chain if chain is not None else snapshot(actor)
        core.create_seal(self.chain, self.root, height=98)
        self.prev = core.seal(self.root)
        self.genesis = core.without(self.prev, "script_policy")
        self.leaves: list[bytes] = []
        self.prefix: list[J] = []
        self.paths: list[J] = []
        self.maps: list[J] = []
        self.count = 0
        self.links: J = {}

    def cp(
        self,
        height: int,
        *,
        issued: tuple = (),
        records: tuple = (),
        handover: str = "",
        terminal: bool = False,
        swap: str = "",
        absent: tuple = (),
        **edits: Any,
    ) -> J:
        seq = len(self.leaves) + 1
        status = dict(self.maps[-1]) if self.maps else {}
        inputs = [leaf(1, env) for env in issued]
        for record in records:
            p = record["payload"]
            inputs.append(leaf(2 if p["type"] == "seallink-log-revocation/2" else 3, record))
            status[p["denial_key"]] = digest(record)
        for key in absent:
            status.pop(key, None)
        root, paths = sl.build_log_batch_root(inputs)
        self.count += len(inputs)
        fields = {
            "role": self.role,
            "log_id": self.lid,
            "genesis_seal_outpoint": self.genesis,
            "seq": seq,
            "prev_log_outpoint": core.without(self.prev, "script_policy"),
            "terminal": terminal or bool(handover),
            "batch_count": len(inputs),
            "cumulative_entries_count": self.count,
            "batch_root": root,
            "denials_root": sl.smt_root(status),
            "checkpoints_root": sl.rfc9162_mth(self.leaves).hex(),
            **self.links,
        }
        if seq > 1:
            fields["prev_checkpoint_id"] = digest(
                core.without(self.prefix[-1]["checkpoint"]["payload"], "prev_log_outpoint")
            )
        new_policy = {"kind": "key", "pk": core.l1_key(f"log-{self.lid}-{seq}")}
        if handover:
            fields.update(handover_next_vout=1, handover_next_policy=new_policy)
        elif not terminal:
            fields.update(next_log_vout=1, next_log_policy=new_policy)
        env = document(self.actor, self.signer, "log-checkpoint", **{**fields, **edits})
        sid = digest(core.without(env["payload"], "prev_log_outpoint"))
        txid = anchor(
            self.chain,
            20,
            env,
            height,
            spend=self.prev,
            addr={"object": digest(env["payload"]), "state": sid}.get(swap, ""),
        )
        if not terminal:
            self.chain["txs"][txid]["outputs"]["1"] = {
                "script_pubkey_hex": sl.compile_script_policy(new_policy)[0].hex(),
                "value_sat": 500000,
            }
            self.prev = {"txid": txid, "vout": 1, "script_policy": new_policy}
        self.leaves.append(sl.ckpt_leaf(seq, sid))
        self.paths.append(paths)
        self.maps.append(status)
        self.prefix.append({"checkpoint": env, "checkpoint_txid": txid})
        if handover:
            self.links = {
                "predecessor_log_id": self.lid,
                "predecessor_terminal_checkpoint": digest(env["payload"]),
                "predecessor_terminal_denials_root": fields["denials_root"],
            }
            self.lid = handover
            self.genesis = core.without(self.prev, "script_policy")
            self.leaves = []
            self.count = 0
        return env

    def point(self, index: int = -1) -> str:
        return digest(self.prefix[index]["checkpoint"]["payload"])

    def args(self, **overrides: Any) -> J:
        return copy.deepcopy(
            {
                **lineage(self.actor),
                "chain": self.chain,
                "expected_log_id": self.root,
                "log_ctx": {"head": self.prefix[-1], "predecessor_chain": self.prefix[:-1]},
                **overrides,
            }
        )

    def tea(self, index: int = 0) -> J:
        entry = self.prefix[index]
        p = entry["checkpoint"]["payload"]
        assert p["seq"] == 1
        return {
            "root_log_id": self.root,
            "log_id": p["log_id"],
            "seq": 1,
            "checkpoint_txid": entry["checkpoint_txid"],
            "checkpoint_state_id": digest(core.without(p, "prev_log_outpoint")),
            "checkpoints_peaks": [],
            "ancestor_log_ids": [self.root] if self.root != p["log_id"] else [],
        }

    def denial(self, key: str, prior: J | None = None, **overrides: Any) -> J:
        state = {
            "role": self.role,
            "log_id": self.lid,
            "denial_key": key,
            "state_seq": 1,
            "reason_code": "superseded",
            "issued_at": NOW,
        }
        if prior:
            state.update(prev_record_id=digest(prior), state_seq=prior["payload"]["state_seq"] + 1)
        kind = "log-reinstatement" if prior else "log-revocation"
        return document(self.actor, self.signer, kind, **{**state, **overrides})

    def proof(self, key: str, record: J | None = None, index: int = -1, *, at: int = -1) -> J:
        value = {"proof": sl.smt_prove(self.maps[at], key)}
        if record:
            tag = 2 if record["payload"]["type"] == "seallink-log-revocation/2" else 3
            value.update(
                checkpoint_id=self.point(index), batch_proof=self.paths[index][leaf(tag, record)], record=record
            )
        return value

    def item(
        self,
        env: J,
        record: J | None = None,
        *,
        issued: int = 0,
        at: int = -1,
        target: J | None = None,
        **changes: Any,
    ) -> J:
        data = self.args(raw_or_env=env, **changes)
        p = env["payload"]
        key = {"notary": "act", "cred": "cred", "release": "rel"}[self.role] + ":" + digest(p) + "|*"
        ctx = data["log_ctx"]
        ctx.update(
            issuance_checkpoint_id=self.point(issued),
            batch_proof=self.paths[issued][leaf(1, env)],
            status=self.proof(key, record, at),
        )
        if self.role == "release" or p.get("act_kind") == "artifact-review":
            ctx.update(target_status=self.proof("target:" + p["target_sha256"] + "|*", target))
        return copy.deepcopy(data)


def freeze(
    a: core.Actor, lid: str, *, cutoff: int = 105, height: int = 107, role: str = "notary", wrong: bool = False
) -> J:
    p = {
        **a.common,
        "type": "seallink-credential-break/2",
        "role": "log_seal",
        "log_id": lid,
        "affected_role": role,
        "cutoff_height": cutoff,
        "authorizing_policy_sha256": a.pid("A"),
    }
    bid = h("wrong") if wrong else digest(p)
    a.proofs["credential_breaks"][bid] = a.sign("A", p)
    txid = a.standalone(cv.frame(bid, cutoff), height)
    return {
        "actor_id": a.actor,
        "log_id": lid,
        "affected_role": role,
        "break_id": bid,
        "cutoff_height": cutoff,
        "confirmation_height": height,
        "txid": txid,
    }


def log_cases(c: Corpus) -> None:
    a = core.Actor(ML, "log")
    l = Log(a)
    env = product(a, lifecycle="log_tracked", log_id=l.root)
    issued = l.cp(103, issued=(env,))
    key = "act:" + digest(env["payload"]) + "|*"
    good = l.item(env)
    ctx = good["log_ctx"]
    base = l.args()
    # A fresh root and an authenticated absence do not establish issuance.
    c.add(
        "A-tracked-notary",
        step(ACT, good, writes=LOG, modules=(N, T)),
        restart(modules=()),
        step(ACT, good, OFF, modules=(N,)),
    )
    c.add("A-no-log", step(ACT, good, OFF, modules=(N,)))
    c.add("A-standalone-log", step(ENTRY, good, writes=LOG, modules=(T,)))
    # Valid key for the requested role, but a differently labelled signed checkpoint.
    mismatch = a.sign("notary", {**issued["payload"], "role": "release"})
    c.add(
        "D-signed-role-conflict",
        step(
            "verify_v2_role_authority",
            {
                "raw_or_env": mismatch,
                "role": "notary",
                "expected_type": "seallink-log-checkpoint/2",
                "chain": good["chain"],
                **lineage(a),
            },
            "WIRE_SIGNATURE",
        ),
    )
    c.add(
        "D-log-cross-role",
        step(
            "verify_v2_role_authority",
            {
                "raw_or_env": issued,
                "role": "release",
                "expected_type": "seallink-log-checkpoint/2",
                "chain": good["chain"],
                **lineage(a),
            },
            "WIRE_SIGNATURE",
        ),
    )
    c.add("A-standalone-log-disabled", step(CHECKPOINT, base, OFF, modules=()))
    c.add(
        "B-14",
        step(
            CHECKPOINT,
            base,
            writes=LOG,
            details={
                "checkpoint_id": digest(issued["payload"]),
                "checkpoint_state_id": digest(core.without(issued["payload"], "prev_log_outpoint")),
                "checkpoint_content_addr": digest(issued),
            },
        ),
        restart(),
        step(CHECKPOINT, base),
    )
    for swap in ("object", "state"):
        wrong = Log(a)
        wrong.cp(103, issued=(env,), swap=swap)
        c.add("B-14-" + swap, step(CHECKPOINT, wrong.args(), BAD))
    c.add("D-standalone-without-store", step(ACT, good, omit_journal=True))
    c.add("D-unpinned-log", step(CHECKPOINT, core.without(base, "expected_log_id"), ABSENT))
    c.add("D-shadow-log", step(CHECKPOINT, {**base, "expected_log_id": h("unrelated")}, BAD))
    for part, code in [
        ("batch_proof", ABSENT),
        ("issuance_checkpoint_id", ABSENT),
        ("status", DOWN),
        ("head", DOWN),
    ]:
        c.add(
            "D-missing-" + part,
            step(ACT, {**good, "log_ctx": core.without(ctx, part)}, code, invalid_request=part == "head"),
        )
    for age, code in ((7, ""), (6, DOWN), (0, DOWN)):
        c.add(
            f"D-fresh-{age}",
            step(ACT, {**good, "heartbeat_max_blocks": age}, code, "" if code else LOG, invalid_request=age == 0),
        )
    c.add("D-checkpoint-depth", step(CHECKPOINT, base, SHALLOW, depth=9))
    c.add("D-checkpoint-time", step(CHECKPOINT, {**base, "eval_height": 102}, ABSENT))
    # The transient denial never leaves a closure. A reinstatement needs policy permission.
    revoked = l.denial(key)
    l.cp(105, records=(revoked,))
    red = l.item(env, revoked)
    c.add("D-revocation-wire", step("verify_wire_v2", {"envelope": revoked}))
    c.add("D-revoked", step(ACT, red, REVOKED))
    # At H = 110, a denial at 105 is current for five blocks. Both APIs
    # must suspend reliance with no writes if the configured limit is four.
    for age, code in ((5, REVOKED), (4, DOWN)):
        query = {**red, "heartbeat_max_blocks": age}
        c.add(
            f"D-revocation-freshness-{age}",
            step(ENTRY, query, code, modules=(T,)),
            step(ACT, query, code, modules=(N, T), journal="notary"),
        )
    # Verifying what a record says is distinct from authorizing the denied item.
    c.add("D-revocation-inclusion", step(ENTRY, {**red, "raw_or_env": revoked}, writes=LOG, modules=(T,)))
    c.add("D-stale-utxo", step(CHECKPOINT, {**base, "chain": red["chain"]}, DOWN))
    c.add("D-historical-utxo", step(CHECKPOINT, {**base, "chain": red["chain"], "eval_height": 104}))
    restored = l.denial(key, revoked)
    l.cp(107, records=(restored,))
    green = l.item(env, restored, allow_reinstatement=True)
    c.add("D-reinstatement", step(ACT, red, REVOKED), restart(), step(ACT, green, writes=LOG))
    c.add("D-reinstatement-inclusion", step(ENTRY, {**green, "raw_or_env": restored}, writes=LOG, modules=(T,)))
    c.add("D-stale-record-splice", step(ENTRY, {**green, "raw_or_env": revoked}, BAD, modules=(T,)))
    c.add("D-reinstatement-disabled", step(ACT, core.without(green, "allow_reinstatement"), REVOKED))
    # The directory can be shortened only to a locally trusted checkpoint that appears in the walk.
    l.cp(108, handover=h("successor"))
    l.cp(109)
    hand = l.args()
    c.add("D-handover", step(CHECKPOINT, hand, writes=LOG, details={"log_ids": sorted([l.root, l.lid])}))
    shortened = {**hand, "log_ctx": {"head": hand["log_ctx"]["head"]}, "trusted_epoch_anchor": l.tea(4)}
    c.add("D-TEA-pinned", step(CHECKPOINT, shortened, writes=LOG))
    c.add("D-TEA-unseen", step(CHECKPOINT, {**shortened, "trusted_epoch_anchor": l.tea(0)}, BAD))
    c.add("D-TEA-omitted", step(CHECKPOINT, core.without(shortened, "trusted_epoch_anchor"), BAD))
    bad = Log(a)
    bad.cp(101, handover=h("successor"))
    bad.cp(106, predecessor_terminal_checkpoint=h("different"))
    c.add("D-unlinked-handover", step(CHECKPOINT, bad.args(), BAD))
    # The head persisted before the branch change detects a signed contradiction after restart.
    other = Log(a)
    other.cp(103, issued=(product(a, statement="other"),))
    c.add(
        "D-equivocation",
        step(CHECKPOINT, base, writes=LOG),
        restart(),
        step(CHECKPOINT, other.args(), FRAUD, "log-compromised"),
        restart(),
        step(CHECKPOINT, base, FRAUD),
    )
    for field in ("prev_checkpoint_id", "cumulative_entries_count", "checkpoints_root"):
        invalid = Log(a)
        invalid.cp(102)
        invalid.cp(103, **{field: 1 if field == "cumulative_entries_count" else h("unrelated")})
        c.add("D-inconsistent-" + field, step(CHECKPOINT, invalid.args(), FRAUD, "log-compromised"))
    for mode in ("revocation_omission", "illegal_reversion", "invalid_checkpoint_chain"):
        evidence = Log(a)
        evidence.cp(102, records=(revoked,))
        initial = evidence.proof(key, revoked)
        doc = {"type": "seallink-log-fraud/2", **core.COMMON, "mode": mode, "log_id": evidence.root}
        if mode == "revocation_omission":
            evidence.cp(105, issued=(env,), absent=(key,))
            doc.update(earlier=initial, later=evidence.proof(key))
        elif mode == "illegal_reversion":
            conflicting = evidence.denial(key, reason_code="second")
            evidence.cp(105, records=(conflicting,))
            doc.update(earlier=initial, later=evidence.proof(key, conflicting))
        else:
            evidence.cp(105, prev_checkpoint_id=h("bad-prev"))
        data = evidence.args()
        doc.update(data.pop("log_ctx"))
        c.add(
            "D-" + mode,
            step(FRAUD_API, {**data, "proof": doc}, FRAUD, "log-compromised", last_body={"reason": mode}),
            restart(),
            step(CHECKPOINT, base, FRAUD),
        )
    for num, code in ((16, ""), (17, "WIRE_SIZE")):
        large = {**doc, "predecessor_chain": [doc["head"]] * num}
        c.add(f"D-fraud-count-{num}", step("verify_v2_unsigned_bytes", {"object": large}, code))
    c.add("D-fraud-byte-limit", step("verify_v2_unsigned_bytes", {"object": doc, "padding": 4194304}, "WIRE_SIZE"))


def freeze_cases(c: Corpus) -> None:
    # At H=125, the old role may have broken. A pre-cutoff issue survives
    # rotation and the successor policy's checkpoint remains authoritative.
    a = core.Actor(ML, "temporal")
    a.standalone(a.brk("notary", cutoff=105), 120)
    chain = snapshot(a, tip=125)
    a.bind(chain, "rotate-notary")
    l = Log(a, chain=chain)
    item = product(a, lifecycle="log_tracked", log_id=l.root)
    l.cp(100, issued=(item,))
    l.signer = "new-notary"
    l.cp(125)
    c.add("D-role-break-rotated-head", step(ACT, l.item(item), writes=LOG, details={"issuance_height": 100}))
    # Seal freezes follow the authenticated handover but leave direct acts
    # and a separately pinned new log available.
    b = core.Actor(ML, "temporal")
    fact = freeze(b, l.root, cutoff=105, height=120)
    ll = Log(b, chain=snapshot(b, tip=125))
    ll.cp(100, issued=(item,))
    old = ll.args()
    ll.cp(105, handover=h("L1"))
    same = ll.args()
    ll.cp(125)
    successor = ll.args()
    c.add(
        "D-core-observes-log-freeze",
        step(
            "resolve_controller_v2",
            {**lineage(b), "chain": ll.chain},
            modules=(),
            details={"log_freezes": [fact], "controller_epoch": 1},
        ),
    )
    c.add(
        "D-zero-fallback-log-freeze",
        step(CHECKPOINT, same, BROKEN, "log-freeze", last_body=fact),
        restart(modules=()),
        step(CHECKPOINT, successor, OFF, modules=()),
        restart(),
        step(CHECKPOINT, successor, BROKEN),
        step(CHECKPOINT, {**old, "eval_height": 104}),
        step(CHECKPOINT, {**same, "eval_height": 105, "horizon_height": 119}),
        step(CHECKPOINT, {**same, "eval_height": 105, "horizon_height": 120}, BROKEN),
    )
    c.add(
        "D-descendant-frozen",
        step(CHECKPOINT, successor, BROKEN, "log-freeze"),
        restart(),
        step(
            CHECKPOINT,
            {**successor, "log_ctx": {"head": successor["log_ctx"]["head"]}, "trusted_epoch_anchor": ll.tea(2)},
            BROKEN,
        ),
    )
    clean = Log(b, lid=h("independent"), chain=snapshot(b, tip=125))
    clean.cp(125)
    c.add(
        "D-fresh-lineage",
        step(CHECKPOINT, successor, BROKEN, "log-freeze"),
        step(CHECKPOINT, clean.args(), writes=LOG),
    )
    c.add("D-freeze-direct-survives", step(ACT, direct(b, product(b), chain=snapshot(b, tip=125), height=122)))
    bad = core.Actor(ML, "temporal")
    freeze(bad, l.root, wrong=True)
    c.add("B-0b-wrong-freeze-id", step("resolve_controller_v2", {**lineage(bad), "chain": snapshot(bad)}, BAD))
    raw = next(iter(b.proofs["credential_breaks"].values()))
    for field in ("affected_role", "log_id"):
        x = {**raw, "payload": core.without(raw["payload"], field)}
        c.add("D-freeze-missing-" + field, step("verify_wire_v2", {"envelope": x}, INVALID))
    x = {**raw, "payload": {**raw["payload"], "broken_policy_sha256": b.pid("release")}}
    c.add("D-freeze-forbids-broken", step("verify_wire_v2", {"envelope": x}, INVALID))
    rp = next(iter(a.proofs["credential_breaks"].values()))
    for key, value in (("log_id", l.root), ("affected_role", "notary")):
        c.add(
            "D-role-break-forbids-" + key,
            step("verify_wire_v2", {"envelope": {**rp, "payload": {**rp["payload"], key: value}}}, INVALID),
        )


def large_cases(c: Corpus) -> None:
    # Real full threshold sets must fit the checkpoint cap, including all public keys and signatures.
    for alg, n in [(ML, 16), (SLH, 4)]:
        issuer = Threshold("large", n, n, alg=alg)
        log = Log(issuer)
        signed = log.cp(103)
        assert len(encoded(signed)) <= 131072
        c.add(f"D-{alg}-{n}-of-{n}", step(CHECKPOINT, log.args(), writes=LOG, modules=(T,)))


def qualification_cases(c: Corpus) -> None:
    # Same-epoch rotation on either side preserves the qualification. No
    # qualification check implicitly authorizes private body disclosure.
    a, b = core.Actor(ML, "training"), core.Actor(ML, "worker")
    for name, owner, change in (
        ("subject", b, "new-control"),
        ("issuer", a, "new-control"),
        ("issuer-role", a, "rotate-cred"),
        ("manifest-policy", b, "rotate-manifest"),
    ):
        chain = snapshot(a, b)
        owner.bind(chain, change)
        args = direct(a, cred(a, b), b, chain=chain)
        c.add("C-rotation-" + name, step(CRED, args, details={"subject_epoch_matched": True, "issuer_valid": True}))
    # Independent device leaves before and after replacement do not change the subject epoch.
    devices = core.Actor(ML, "devices")
    previous = []
    for label in ("old", "new"):
        key = {
            **devices.common,
            "type": "seallink-auth-entry/2",
            "salt": h(label),
            "label": label,
            "key": core.device(ML, label),
            "seal": core.seal(label),
        }
        leaf_proof = core.proof(devices.common, "auth", key)
        pin = {"seq": 1, "root_sha256": digest(leaf_proof["head"])}
        previous.append(devices.manifest(seq=len(previous) + 1, sets={"auth": pin}))
    devices.previous_pins, devices.pin = previous[:1], previous[1]
    qualification = cred(a, devices, not_before=100)
    packet_data = direct(a, qualification, devices, height=100)
    c.add(
        "C-subject-key-rotation",
        step(CRED, {**packet_data, "eval_height": 101}, details={"subject_epoch_matched": True}),
        step(CRED, packet_data, details={"subject_epoch_matched": True}),
    )
    c.add(
        "C-no-implicit-disclosure",
        step(
            "verify_private_section_disclosure_v2",
            {
                "stmt_env": qualification,
                "chain": packet_data["chain"],
                **lineage(devices),
                "body_hex": "7b7d",
                "body_salt_hex": h("body"),
            },
            "WIRE_TYPE",
            invalid_request=True,
        ),
    )
    company = core.Fixture()
    relation = core.request(company, company.grant(affiliated=True))
    core.spend(relation["chain"], "members")
    training = direct(company.issuer, cred(company.issuer, company.member), chain=relation["chain"])
    training["subject_proof_bundle"] = relation["presentation"]["recipient"]
    c.add(
        "C-employment-independent",
        step(RESERVE, relation, SPENT, "grant-closure"),
        step(CRED, training, details={"subject_epoch_matched": True}),
    )
    l = Log(a, role="cred", chain=snapshot(a, b))
    env = cred(a, b, lifecycle="log_tracked", log_id=l.root)
    l.cp(103, issued=(env,))
    key = "cred:" + digest(env["payload"]) + "|*"
    good = l.item(env, subject_proof_bundle=lineage(b))
    c.add("C-log-credential", step(CRED, good, writes=LOG))
    c.add("C-log-credential-disabled", step(CRED, good, OFF, modules=(N,)))
    c.add(
        "C-log-credential-status-missing",
        step(
            CRED,
            {**good, "log_ctx": core.without(good["log_ctx"], "status")},
            DOWN,
            details={"current_status": "unavailable"},
        ),
    )
    record = l.denial(key)
    l.cp(105, records=(record,))
    red = l.item(env, record, subject_proof_bundle=lineage(b))
    ok = l.denial(key, record)
    l.cp(107, records=(ok,))
    final = l.item(env, ok, subject_proof_bundle=lineage(b), allow_reinstatement=True)
    c.add(
        "C-log-transient",
        step(CRED, red, REVOKED, details={"current_status": "revoked"}),
        restart(),
        step(CRED, final, writes=LOG),
    )


def packet(args: J) -> J:
    return core.without(args, "chain", "expected_log_id", "subject_proof_bundle")


def veto_packet(log: Log, keys: list[str], record: J | None = None) -> J:
    return {**packet(log.args()), "statuses": {key: log.proof(key, record) for key in keys}}


def veto_spec(log: Log) -> J:
    return {"log_id": log.root, "authority_actor_id": log.actor.actor, "role": log.role}


def approvals_cases(c: Corpus) -> None:
    a, b, v = (core.Actor(ML, "finance-" + name) for name in ("a", "b", "veto"))
    chain = snapshot(a, b, v)
    core.create_seal(chain, "notary")
    first = direct(a, product(a, lifecycle="revocable", notary_seal=core.seal("notary")), chain=chain)
    other = direct(b, product(b), chain=chain)
    l = Log(a, chain=chain)
    second = product(a, lifecycle="log_tracked", log_id=l.root)
    l.cp(103, issued=(second,))
    live = l.item(second)
    key = "act:" + digest(second["payload"]) + "|*"
    group = {
        "group_id": "finance",
        "purpose": "Finance",
        "approval_scope": "2026",
        "policy_ref": h("opaque"),
        "min_organizations": 2,
        "eligible_actors": {a.actor: "A", b.actor: "B"},
    }
    policy = {"document_sha256": h("document"), "groups": [group]}

    def call(
        rows: list[J], code: str, low: int, high: int, writes: str = "", *, scope: str = "closed", **opts: Any
    ) -> J:
        details = {
            "groups": [
                {
                    "group_id": "finance",
                    "candidate_universe": scope,
                    "lower_bound": low,
                    "upper_bound": high,
                    "min_organizations": 2,
                    "outcome": code or "PASS",
                }
            ]
        }
        request = {
            "policy": {**policy, "groups": [{**group, "candidate_universe": scope}]},
            "candidates": [packet(row) for row in rows],
            "chain": copy.deepcopy(chain),
            "log_pins": {a.actor: l.root},
            "allow_reinstatement": True,
            **opts,
        }
        return step(APPROVE, request, code, writes, details=details)

    # Organization A has two independent acts. Removing only A1 cannot remove A2's vote.
    fail = "NOTARY_REQUIRED"
    one = call([first, live], fail, 1, 1)
    two = call([first, live, other], "", 2, 2, LOG)
    c.add("C-org-count-not-signatures", one)
    c.add("C-open-scope", call([first], fail, 1, 1, scope="open"))
    c.add("C-closed-inventory-missing", call([first], DOWN, 1, 2, complete_inventory={"finance": [h("other")]}))
    c.add("C-approval-disabled", step(APPROVE, one["request"], OFF, modules=()))
    c.add("C-approval-nested", step(APPROVE, one["request"], OFF, modules=(N,)))
    c.add(
        "C-impossible-quorum",
        step(
            APPROVE,
            {**one["request"], "policy": {**policy, "groups": [{**group, "min_organizations": 3}]}},
            "WIRE_CONSTRAINT",
        ),
    )
    c.add(
        "C-repeated-group-id",
        step(APPROVE, {**one["request"], "policy": {**policy, "groups": [group, group]}}, "WIRE_CONSTRAINT"),
    )
    unknown = {**live, "log_ctx": core.without(live["log_ctx"], "status")}
    failure = {**group, "group_id": "legal", "purpose": "legal"}
    c.add(
        "C-AND-failure-first",
        step(
            APPROVE,
            {**call([unknown, other], DOWN, 1, 2)["request"], "policy": {**policy, "groups": [group, failure]}},
            fail,
        ),
    )
    bad = {**first, "raw_or_env": cv.corrupt(first["raw_or_env"])}
    wrong = [
        direct(a, product(a, **edit))
        for edit in (
            {"target_sha256": h("revision")},
            {"purpose": "other"},
            {"approval_scope": "other"},
            {"policy_ref": "other"},
            {"kind": "certified-copy"},
            {"kind": "artifact-review"},
        )
    ]
    wrong.extend(
        [
            bad,
            direct(a, cred(a, b), b),
            direct(
                a,
                document(
                    a,
                    "grant",
                    "assent",
                    target_type="seallink-contract/2",
                    target_id=h("document"),
                    party_id="a",
                    issued_at=NOW,
                    expires_at=NOW + 60,
                    nonce=h("n"),
                ),
            ),
        ]
    )
    c.add("C-no-votes", call(wrong, fail, 0, 0))
    closed = withdraw({**first, "chain": chain}, a, "notary")
    chain = l.chain = closed["chain"]
    three = call([closed, live, other], "", 2, 2, ITEM)
    four = call([closed, unknown, other], DOWN, 1, 2)
    c.add("C-mixed-spend-unavailable", {**four, "writes": [ITEM]})
    c.add("C-spend-then-disabled-nested", step(APPROVE, four["request"], OFF, modules=(N,)))
    rev = l.denial(key)
    l.cp(105, records=(rev,))
    five = call([closed, l.item(second, rev), other], fail, 1, 1)
    restored = l.denial(key, rev)
    l.cp(106, records=(restored,))
    six = call([closed, l.item(second, restored), other], "", 2, 2, LOG)
    c.add("C-finance-six-observations", one, two, three, four, five, restart(), six)
    # A required authority can withhold status even at quorum. Document vetoes are act-scoped.
    vl = Log(v, chain=chain)
    spec = {**policy, "required_veto_authorities": [veto_spec(vl)]}
    request = {**two["request"], "policy": spec}
    c.add("C-incomplete-veto-2-of-2", step(APPROVE, request, DOWN, details={"veto_coverage": "incomplete"}))
    keys = ["act:" + digest(row["raw_or_env"]["payload"]) + "|*" for row in (first, other)]
    fresh = snapshot(a, b, v)
    core.create_seal(fresh, "notary")
    f1 = direct(a, first["raw_or_env"], chain=fresh)
    f2 = direct(b, other["raw_or_env"], chain=fresh)
    veto_chain = Log(v, chain=fresh)
    veto_chain.cp(103)
    cfg = {"chain": fresh, "candidates": [packet(f1), packet(f2)], "policy": spec}
    c.add(
        "C-complete-veto",
        step(
            APPROVE,
            {**cfg, "veto_evidence": {veto_chain.root: veto_packet(veto_chain, keys)}},
            writes=LOG,
            details={"veto_coverage": "complete"},
        ),
    )
    denied = veto_chain.denial(keys[0])
    veto_chain.cp(108, records=(denied,))
    c.add(
        "C-active-veto",
        step(
            APPROVE, {**cfg, "veto_evidence": {veto_chain.root: veto_packet(veto_chain, [keys[0]], denied)}}, fail
        ),
    )


def release_cases(c: Corpus) -> None:
    a, b, v = (core.Actor(ML, x) for x in ("publisher", "reviewer", "veto"))
    artifact = {"scheme": "sha256", "digest": h("build")}
    target = core.tag_hash("seallink-artifact-id/1", encoded(artifact))
    spec = {"artifact": artifact, "target_sha256": target}
    env = a.role("release", **spec, lifecycle="eternal")
    chain = snapshot(a, b, v)
    simple = direct(a, env, chain=chain)
    reviewed = "verify_notarized_release_v2"
    hard = "verify_hardened_gatekeeper_v2"
    c.add(
        "A-release-standalone",
        step(
            RELEASE,
            simple,
            modules=(R,),
            details={"veto_coverage": "none", "evidence_mode": "seallink_direct_release"},
        ),
    )
    c.add("A-release-disabled", step(RELEASE, simple, OFF, modules=()))
    c.add("B-09-wrong-release", step(RELEASE, direct(a, env, addr=digest(env["payload"])), ABSENT))
    c.add("D-legacy-release", step(RELEASE, direct(a, a.role("release", **spec)), INVALID))
    c.add(
        "D-wrong-target", step(RELEASE, {**simple, "expected_target_sha256": h("other")}, "ARTIFACT_POLICY_DENIED")
    )
    act = direct(b, product(b, "artifact-review", target_sha256=target), chain=chain)
    wrong = direct(b, product(b, "artifact-review", target_sha256=h("other")), chain=chain)
    pair = {**simple, "acts": [packet(act)], "required_veto_authorities": []}
    c.add("D-pair", step(reviewed, pair, modules=(R, N), details={"veto_coverage": "presented_only"}))
    c.add("D-pair-unrelated", step(reviewed, {**pair, "acts": [packet(wrong)]}, "ARTIFACT_POLICY_DENIED"))
    c.add("A-pair-disabled", step(reviewed, pair, OFF, modules=(R,)))
    c.add("D-pair-required", step(reviewed, simple, "NOTARY_REQUIRED"))
    c.add("D-hardened-requires-log", step(hard, pair, "ARTIFACT_POLICY_DENIED"))
    la = Log(b, chain=chain)
    linked = product(b, "artifact-review", target_sha256=target, lifecycle="log_tracked", log_id=la.root)
    la.cp(104, issued=(linked,))
    tracked = {**simple, "acts": [packet(la.item(linked))], "log_pins": {b.actor: la.root}}
    c.add("A-nested-release-disabled", step(reviewed, tracked, OFF, modules=(R, N)))
    c.add("A-nested-release", step(reviewed, tracked, writes=LOG))
    l = Log(a, role="release", chain=chain)
    signed = a.role("release", **spec, lifecycle="log_tracked", log_id=l.root)
    l.cp(103, issued=(signed,))
    path = l.item(signed)
    c.add("A-tracked-release-disabled", step(RELEASE, path, OFF, modules=(R,)))
    c.add("D-no-vacuous-complete", step(RELEASE, path, writes=LOG, details={"veto_coverage": "none"}))
    veto = Log(v, chain=chain)
    veto.cp(104)
    key = "target:" + target + "|*"
    require = [veto_spec(veto)]
    gate = {
        **l.item(signed),
        "acts": [packet(act)],
        "required_veto_authorities": require,
        "veto_evidence": {veto.root: veto_packet(veto, [key])},
    }
    direct_gate = {
        **pair,
        "required_veto_authorities": require,
        "veto_evidence": gate["veto_evidence"],
        "chain": chain,
    }
    c.add(
        "D-direct-coverage-capped",
        step(reviewed, direct_gate, writes=LOG, details={"veto_coverage": "presented_only"}),
    )
    c.add(
        "D-hardened",
        step(
            hard,
            gate,
            writes=LOG + " " + LOG,
            modules=(R, N, T),
            details={"veto_coverage": "complete", "evidence_mode": "seallink_transparency"},
        ),
    )
    for tag in (N, T):
        c.add("A-hardened-disabled-" + tag, step(hard, gate, OFF, modules=tuple(x for x in (R, N, T) if x != tag)))
    c.add("D-unresolved-release-veto", step(hard, core.without(gate, "veto_evidence"), DOWN))
    rev = veto.denial(key)
    veto.cp(109, records=(rev,))
    c.add(
        "D-veto-target",
        step(
            hard,
            {**gate, "chain": chain, "veto_evidence": {veto.root: veto_packet(veto, [key], rev)}},
            "ARTIFACT_POLICY_DENIED",
        ),
    )
    rev = l.denial(key)
    l.cp(108, records=(rev,))
    c.add("D-local-target", step(RELEASE, l.item(signed, target=rev), "ARTIFACT_POLICY_DENIED"))


CONTRACT, ASSENT, TERMINATE = "verify_contract_assents_v2", "verify_assent_v2", "verify_termination_v2"
NO_ASSENT = "CONTRACT_ASSENT_INVALID"
BRIEF = {"action": "agent/brief", "target": core.TARGET}
RENT = {"action": "agent/session", "target": core.TARGET}
CONFIG = h("contract-config")


def agreement(
    chain: J,
    a: core.Actor,
    b: core.Actor,
    *,
    anchored: bool = False,
    seal: str = "key",
    arbiter: core.Actor | None = None,
    caps: list[J] | None = None,
    label: str = "contract",
    swap: int = 0,
    **overrides: Any,
) -> J:
    parties = [
        {"actor_id": person.actor, "controller_epoch": 1, "party_id": str(i), "policy_sha256": person.pid("grant")}
        for i, person in enumerate((a, b))
    ]
    clause = {"machine_terms": {"capabilities": caps or [BRIEF]}}
    commitment = core.tag_hash("seallink-clause/1", bytes.fromhex(h("clause")) + encoded(clause))
    doc = {
        "type": "seallink-contract/2",
        **core.COMMON,
        "contract_salt": h(label),
        "parties": parties,
        "window": {"not_before_height": 100, "not_after_height": 120},
        "clause_commitments": [commitment],
        "machine_clause_indices": [0],
    }
    if seal:
        core.create_seal(chain, label, height=99)
        ref = core.seal(label)
        if seal != "key":
            pair = sl.canonical_branch_pair(core.l1_key("party-a"), core.l1_key("party-b"))
            if arbiter:
                pair["arbiter"] = core.l1_key("arbiter")
                doc["arbiter_signing_policy"] = cv.key(arbiter.alg, arbiter.name + "/grant")[0]
            ref["script_policy"] = {"kind": "branch", "template": seal, "keys": pair}
            chain["txs"][ref["txid"]]["outputs"]["0"]["script_pubkey_hex"] = sl.compile_script_policy(
                ref["script_policy"]
            )[0].hex()
        doc["seal"] = ref
    doc.update(overrides)
    evidence = {
        "contract": doc,
        "assents": [],
        "disclosures": [{"index": 0, "clause": clause, "salt": h("clause")}],
    }
    for i, person in enumerate((a, b)):
        act = document(
            person,
            "grant",
            "assent",
            target_type=doc["type"],
            target_id=digest(doc),
            party_id=str(i),
            issued_at=chain["tip_median_time_past"] - 15,
            expires_at=NOW + 300,
            nonce=h(label + person.name),
        )
        item = {"raw_or_env": act, **lineage(person)}
        if anchored:
            addr = digest(act["payload"]) if swap == i + 1 else digest(act)
            if i == 1:
                addr, paths = sl.build_merkle_tree([addr])
                item["batch_proof"] = next(iter(paths.values()))
            item["anchor_txid"] = anchor(chain, i + 1, act, 103 + i, addr=addr)
        evidence["assents"].append(item)
    if anchored:
        txid = anchor(chain, 7, doc, 104, addr=h("bad-revision") if swap == 7 else "")
        chain["txs"][txid]["block_time"] = chain["tip_median_time_past"] - 1
        evidence["contract_anchor_txid"] = txid
    return evidence


def contract_cases(c: Corpus) -> None:
    a, b, r = (core.Actor(ML, label) for label in ("party-one", "party-two", "arbiter"))
    chain = snapshot(a, b)
    direct_contract = agreement(chain, a, b)
    live = {"chain": chain, **direct_contract}
    c.add("E-unanchored-contract", step(CONTRACT, live, modules=(C,), details={"anchor_height": None}))
    c.add("A-disabled-contract", step(CONTRACT, live, OFF, modules=()))
    c.add("E-no-machine-disclosure", step(CONTRACT, core.without(live, "disclosures"), "CONTRACT_TERMS_MISMATCH"))
    c.add(
        "E-wrong-clause",
        step(
            CONTRACT,
            {**live, "disclosures": [{**live["disclosures"][0], "salt": h("other")}]},
            "CONTRACT_TERMS_MISMATCH",
        ),
    )
    c.add("E-duplicate-party", step(CONTRACT, {**live, "assents": [live["assents"][0]] * 2}, NO_ASSENT))
    c.add("E-wrong-config", step(CONTRACT, {**live, "expected_config_sha256": CONFIG}, "CONTRACT_CONFIG_MISMATCH"))
    c.add("E-unsigned-contract", step("verify_v2_unsigned_object", {"obj": live["contract"]}))
    for field in ("party_id", "actor_id", "policy_sha256"):
        bad = copy.deepcopy(live["contract"])
        bad["parties"][0][field] = bad["parties"][1][field]
        c.add("E-party-repeated-" + field, step("verify_v2_unsigned_object", {"obj": bad}, NO_ASSENT))
    for i, slots in enumerate(([0, 0], [1])):
        bad = {**live["contract"], "machine_clause_indices": slots}
        c.add(f"E-wrong-terms-index-{i}", step("verify_v2_unsigned_object", {"obj": bad}, "WIRE_INTEGER"))
    # Exactly one direct assent, one batched assent, and the unsigned contract anchor.
    for op, code in ((0, ""), (1, NO_ASSENT), (2, BAD), (7, BAD)):
        ch = snapshot(a, b)
        evidence = agreement(ch, a, b, anchored=True, swap=op)
        c.add(
            f"B-contract-swap-{op}",
            step(
                CONTRACT,
                {**evidence, "chain": ch},
                code,
                details={} if code else {"anchor_height": 104, "contract_id": digest(evidence["contract"])},
            ),
        )
        if not op:
            packet_a = evidence["assents"][0]
            c.add(
                "B-01-assent",
                step(
                    ASSENT,
                    {
                        **packet_a,
                        "chain": ch,
                        "target_id": digest(evidence["contract"]),
                        "contract_anchor_txid": evidence["contract_anchor_txid"],
                    },
                ),
            )
            stale = copy.deepcopy(ch)
            stale["txs"][packet_a["anchor_txid"]].update(core.block(105))
            c.add("E-assent-too-late", step(CONTRACT, {**evidence, "chain": stale}, NO_ASSENT))
            del ch["txs"][evidence["contract_anchor_txid"]]["block_time"]
            c.add("E-no-confirmation-time", step(CONTRACT, {**evidence, "chain": ch}, BAD))
    no_seal = agreement(chain, a, b, seal="")
    c.add("E-free-unsealed", step(CONTRACT, {**no_seal, "chain": chain}))
    c.add(
        "E-framework-seal", step(CONTRACT, {**no_seal, "chain": chain, "framework": True}, "CONTRACT_SEAL_MISSING")
    )
    # A spend closes the agreement independently of the optional signed cause.
    for template, signer, branch in (("both_of_2", a, "both_together"), ("arbiter_or_both", r, "arbiter")):
        ch = snapshot(a, b)
        evidence = agreement(ch, a, b, seal=template, arbiter=r if signer is r else None)
        doc = evidence["contract"]
        seal = doc["seal"]
        token = document(
            signer,
            "grant",
            "termination",
            contract_id=digest(doc),
            termination_branch=branch,
            reason="ended",
            issued_at=NOW - 1,
        )
        script = sl.compile_script_policy(seal["script_policy"])[1].hex()
        sig = sv.make_segwit_input(h("fees"), 0)["witness"][0]
        witness = [sig, "", script] if signer is r else ["", sig, sig, script]
        for mode in ("verified", "wrong-commitment", "plain", "wrong-policy", "wrong-branch"):
            value = copy.deepcopy(ch)
            cause = token
            if mode == "wrong-policy":
                cause = document(
                    a if signer is r else r,
                    "grant",
                    "termination",
                    contract_id=digest(doc),
                    termination_branch=branch,
                    reason="ended",
                    issued_at=NOW - 1,
                )
            if mode == "wrong-branch":
                cause = document(
                    signer,
                    "grant",
                    "termination",
                    contract_id=digest(doc),
                    termination_branch="either_party",
                    reason="ended",
                    issued_at=NOW - 1,
                )
            txid = anchor(
                value,
                8,
                cause,
                107,
                spend=seal,
                selector=[script],
                addr=digest(cause["payload"]) if mode == "wrong-commitment" else "",
            )
            value["txs"][txid]["inputs"][0]["witness"] = witness
            if mode == "plain":
                value["txs"][txid]["outputs"] = {
                    "0": {"script_pubkey_hex": "0014" + h("change")[:40], "value_sat": 200000}
                }
                cause = None
            code = {
                "verified": "",
                "wrong-commitment": BAD,
                "plain": SPENT,
                "wrong-policy": "WIRE_SIGNATURE",
                "wrong-branch": BAD,
            }[mode]
            c.add(
                "B-08-" + branch + "-" + mode,
                step(TERMINATE, {"raw_or_env": cause, "chain": value, "contract_proof": evidence}, code, ITEM),
                restart(),
                step(CONTRACT, {**evidence, "chain": value}, SPENT),
            )
    # Even a valid contract cannot silently opt into verification of a log-tracked act.
    log = Log(r, chain=snapshot(a, b, r))
    review = product(
        r,
        "contract-notarization",
        target_sha256=digest(direct_contract["contract"]),
        lifecycle="log_tracked",
        log_id=log.root,
    )
    log.cp(104, issued=(review,))
    args = {
        **direct_contract,
        "chain": log.chain,
        "notary": packet(log.item(review)),
        "log_pins": {r.actor: log.root},
    }
    core.create_seal(args["chain"], "contract", 99)
    c.add("A-contract-no-notary", step(CONTRACT, args, OFF, modules=(C,)))
    c.add("A-contract-without-log", step(CONTRACT, args, OFF, modules=(C, N)))
    c.add("A-contract-tracked", step(CONTRACT, args, writes=LOG, modules=(C, N, T)))


DEVICE, CARD, LOGIN, UPGRADE, OWNER = (
    "verify_device_entry_v2",
    "verify_card_v2",
    "verify_auth_challenge_v2",
    "verify_auth_upgrade_v2",
    "verify_owner_command_v2",
)
UNPINNED, UNAUTHORIZED = "AUTH_KEY_UNPINNED", "DEVICE_UNAUTHORIZED"
AUTH_BAD, EXPIRED = "AUTH_CHALLENGE_INVALID", "AUTH_CHALLENGE_EXPIRED"


def device_directory(actor: core.Actor, chain: J, *, ssh: bool = False, ceiling: int = 1, bind: bool = True) -> J:
    def entry(tag: str, label: str) -> J:
        core.create_seal(chain, label)
        return {
            **actor.common,
            "type": "seallink-" + tag + "-entry/2",
            "label": label,
            "salt": h(label),
            "key": core.device(ML, label),
            "seal": core.seal(label),
        }

    old, new = entry("auth", "old-key"), entry("auth", "new-key")
    device = {**entry("device", "laptop"), "ceiling": ceiling}
    if ssh:
        device["key"] = {"alg": "ssh-mldsa44-ed25519", "pk": core.transport_keys()["ssh-mldsa44-ed25519"]}
    card = {
        **actor.common,
        "type": "seallink-card/2",
        "display": "Example",
        "links": ["https://public.example/info"],
        "salt": h("card"),
        "seq": 1,
    }
    sets, proofs = {}, {}
    for kind, entries in (("auth", [old, new]), ("devices", [device]), ("card", [card])):
        root, paths = sl.build_salted_set_merkle(entries, depth=16, mask_seed=bytes.fromhex(h("set-" + kind)))
        head = {**actor.common, "type": "seallink-set-head/2", "seq": 1, "set_kind": kind, "merkle_root": root}
        sets[kind] = {"seq": 1, "root_sha256": digest(head)}
        for e in entries:
            path = paths[core.tag_hash(e["type"], encoded(e))]
            proofs[e.get("label", kind)] = {"head": head, "entry": e, "proof": path}
    actor.pin = actor.manifest(sets=sets)
    if bind:
        actor.bind(chain)
    return proofs


def devices_cases(c: Corpus) -> None:
    user = core.Actor(ML, "login")
    chain = snapshot()
    proofs = device_directory(user, chain)
    base = {**lineage(user), "chain": chain}
    device, card, auth, new = (proofs[k] for k in ["laptop", "card", "old-key", "new-key"])
    # The selected card is public metadata only. A lost device loses its authority.
    for op, proof in ((DEVICE, device), (CARD, card)):
        c.add(
            "E-" + op,
            step(
                op,
                {**base, "proof": proof},
                modules=(D,),
                details={"operational_authority": False} if op == CARD else {},
            ),
        )
        c.add("A-off-" + op, step(op, {**base, "proof": proof}, OFF, modules=()))
        for n, size in ((DEVICE, 16384), (CARD, 32768)):
            if op == n:
                c.add(
                    "E-size-" + op,
                    step("verify_v2_unsigned_bytes", {"object": proof["entry"], "padding": size}, "WIRE_SIZE"),
                )
    lost = copy.deepcopy(chain)
    core.spend(lost, "laptop")
    c.add("E-lost-device", step(DEVICE, {**base, "chain": lost, "proof": device}, SPENT))
    unsafe_card = {**card["entry"], "links": ["https://127.0.0.1/private"]}
    c.add("E-card-locator", step("verify_v2_unsigned_object", {"obj": unsafe_card}, "WIRE_STRING"))
    reg = {k: chain["names"][user.name]["updates"][0][k] for k in ("txid", "vout")}

    def login(upgrade: bool = False, **edits: Any) -> J:
        purpose = "auth-upgrade" if upgrade else "auth-challenge"
        challenge = {
            "channel": h("channel"),
            "audience": "https://service.example",
            "nonce": h(purpose),
            "service_actor_id": h("foreign"),
            "purpose": purpose,
            "registration": reg,
            "actor_id": user.actor,
            "controller_epoch": 1,
            "caller_policy_sha256": digest(auth["entry"]["key"]),
            "issued_at": NOW - 119,
            "expires_at": NOW + 1,
            **edits,
        }
        p = {**core.COMMON, "type": "seallink-" + purpose + "/2", **challenge}
        args = {**base, "challenge": challenge, "auth_proof": auth}
        if upgrade:
            p.update(new_policy_sha256=digest(new["entry"]["key"]))
            args.update(new_auth_proof=new, new_signatures=core.sign_device(ML, "new-key", encoded(p))["sigs"])
        args["raw_or_env"] = core.sign_device(ML, "old-key", encoded(p))
        return args

    for action, args in ((LOGIN, login()), (UPGRADE, login(True))):
        c.add(
            "E-consume-" + action,
            step(action, args, writes="auth-nonce"),
            step(action, args, AUTH_BAD),
            restart(),
            step(action, args, AUTH_BAD),
        )
        c.add("A-off-" + action, step(action, args, OFF, modules=()))
        c.add(
            "E-wrong-audience-" + action,
            step(action, {**args, "challenge": {**args["challenge"], "audience": "other"}}, AUTH_BAD),
        )
    for key, edit in (
        ("expiry", {"expires_at": NOW}),
        ("ttl", {"issued_at": NOW - 120}),
        ("future", {"issued_at": NOW + 1, "expires_at": NOW + 2}),
    ):
        c.add("E-login-" + key, step(LOGIN, login(**edit), EXPIRED))
    c.add("E-wrong-registration", step(LOGIN, login(registration={"txid": h("foreign"), "vout": 0}), AUTH_BAD))
    c.add("E-login-devices", step(LOGIN, {**login(), "auth_proof": device}, UNPINNED, invalid_request=True))
    c.add("E-login-card", step(LOGIN, {**login(), "auth_proof": card}, UNPINNED, invalid_request=True))
    c.add(
        "E-login-transport",
        step(LOGIN, {**login(), "auth_proof": {"key": core.device(ML, "tls")}}, UNPINNED, invalid_request=True),
    )
    c.add("E-upgrade-same-key", step(UPGRADE, {**login(True), "new_auth_proof": auth}, UNPINNED))
    c.add("E-upgrade-missing", step(UPGRADE, {**login(True), "new_signatures": []}, "WIRE_SIGNATURE"))
    c.add(
        "E-upgrade-splice",
        step(UPGRADE, {**login(True), "new_signatures": login()["raw_or_env"]["sigs"]}, "WIRE_SIGNATURE"),
    )
    c.add(
        "E-upgrade-old",
        step(UPGRADE, {**login(True), "raw_or_env": cv.corrupt(login(True)["raw_or_env"])}, "WIRE_SIGNATURE"),
    )

    def command(risk: int = 1) -> J:
        p = {
            **user.common,
            "type": "seallink-owner-command/2",
            "host_id": "station",
            "command": "dispatch",
            "cmd_risk": risk,
            "arguments_sha256": digest(core.ARGUMENTS),
            "caller_policy_sha256": digest(device["entry"]["key"]),
            "issued_at": NOW,
            "expires_at": NOW + 120,
            "nonce": h("command"),
        }
        return {
            **base,
            "raw_or_env": core.sign_device(ML, "laptop", encoded(p)),
            "device_proof": device,
            "arguments": core.ARGUMENTS,
            "local_host_id": "station",
            "owner_actor_id": user.actor,
            "command_risks": {"dispatch": risk},
        }

    # A different valid leaf in the same tree cannot stand in for the signed key.
    c.add("E-splice-path-only", step(LOGIN, {**login(), "auth_proof": {**auth, "proof": new["proof"]}}, UNPINNED))
    # Same selected key and a valid path, but built with an unrelated root.
    replacement = core.proof(user.common, "auth", auth["entry"])
    c.add(
        "E-splice-root-only",
        step(LOGIN, {**login(), "auth_proof": {**auth, "proof": replacement["proof"]}}, UNPINNED),
    )
    # The observation can close after it starts. Consume exactly once at
    # the last valid second, and never record a nonce at the expiry boundary.
    for op, args in ((LOGIN, login()), (UPGRADE, login(True)), (OWNER, command())):
        for delta, label in ((-1, "last-second"), (0, "expired")):
            end = args["raw_or_env"]["payload"]["expires_at"] + delta
            closing = {"hash": chain["tip_hash"], "height": chain["tip_height"], "now": end}
            query = {**args, "chain": {**chain, "rebracket_tip": closing}}
            call = step(op, query, EXPIRED) if not delta else step(
                op, query, writes="auth-nonce", last_body={"recorded_at": end}
            )
            c.add(f"E-closing-clock-{op}-{label}", call)
    c.add("E-owner", step(OWNER, command(), writes="auth-nonce"))
    c.add("E-owner-foreign", step(OWNER, {**command(), "is_foreign_service": True}, UNAUTHORIZED))
    c.add("E-owner-foreign-host", step(OWNER, {**command(), "local_host_id": "other"}, UNAUTHORIZED))
    c.add("E-owner-auth", step(OWNER, {**command(), "device_proof": auth}, UNAUTHORIZED, invalid_request=True))
    c.add("E-owner-ceiling", step(OWNER, command(2), UNAUTHORIZED))
    c.add("E-owner-local-risk", step(OWNER, {**command(), "command_risks": {"dispatch": 2}}, UNAUTHORIZED))
    c.add("E-owner-arguments", step(OWNER, {**command(), "arguments": {}}, "WIRE_VALUE"))
    c.add("A-owner-missing-store", step(OWNER, command(), "JOURNAL_LOST", omit_journal=True, invalid_request=True))
    c.add("A-owner-disabled", step(OWNER, command(), OFF, modules=()))
    ssh_user = core.Actor(ML, "ssh-device")
    ssh_chain = snapshot()
    ssh = device_directory(ssh_user, ssh_chain, ssh=True)
    c.add(
        "E-ssh-device",
        step(DEVICE, {**lineage(ssh_user), "chain": ssh_chain, "proof": ssh["laptop"]}, modules=(D,)),
    )


OPEN, USE = "verify_session_open_v2", "verify_session_use_v2"
SESSION_ARGS = {"op": "start", "config_sha256": CONFIG, "session_slot": "alpha"}


def rental(
    f: core.Fixture, *, quotas: list[J] | None = None, affiliated: bool = False, **options: Any
) -> tuple[J, J]:
    base = f.grant(affiliated=affiliated)
    args = core.request(f, base)
    evidence = agreement(args["chain"], f.issuer, f.member, caps=[RENT], config_sha256=CONFIG)
    evidence["assents"][1].update(args["presentation"]["recipient"])
    limits = {"nonce": h("open"), "quotas": quotas if quotas is not None else [core.QUOTA]}
    fields = {"contract_id": digest(evidence["contract"]), "config_sha256": CONFIG, "capabilities": [RENT]}
    grant = f.grant(affiliated=affiliated, **{**fields, **options})
    args["presentation"].update(contract_proof=evidence, session_limits=limits)
    args["executor_cfg"]["config_sha256"] = CONFIG
    args["grant"] = grant
    gid = digest(grant["payload"])
    sid = digest({"grant_id": gid, **limits})
    args["invocation"] = f.invoke(
        grant, action="agent/session", arguments=SESSION_ARGS, arguments_sha256=digest(SESSION_ARGS), session_id=sid
    )
    return args, {"grant_id": gid, "session_id": sid, **limits}


def control(
    f: core.Fixture, data: J, limits: J, op: str = "open", seq: int = 1, *, role: bool = False, **changes: Any
) -> J:
    fields = {**limits, "action": op, "seq": seq, "issued_at": NOW, "expires_at": NOW + 60, **changes}
    if not fields.get("quotas"):
        fields.pop("quotas", None)
    if role:
        env = document(f.issuer, "grant", "session-open", **fields)
    else:
        env = core.sign_device(
            ML,
            "caller",
            encoded(
                {
                    "type": "seallink-session-open/2",
                    **f.member.common,
                    "caller_policy_sha256": digest(core.device(ML, "caller")),
                    **fields,
                }
            ),
        )
    return {**core.without(data, "invocation"), "raw_or_env": env}


def session_cases(c: Corpus) -> None:
    f = core.Fixture(ML)
    req, limits = rental(f)
    start = control(f, req, limits)
    opened = step(OPEN, start, writes="session-state")
    extend = control(f, req, limits, "extend", 2, expires_at=NOW + 3600)
    close = control(f, req, limits, "close", 3)
    use = {**core.without(req, "invocation"), "raw_or_env": req["invocation"]}
    c.add("A-session-off", step(OPEN, start, OFF, modules=(C,)))
    c.add("A-session-off-contract", step(RESERVE, req, OFF, modules=()))
    # Each field independently selects rental. A signed direct session action
    # carries a contract even when it does not draw on an existing session.
    direct_use = f.invoke(
        req["grant"], action="agent/session", arguments=SESSION_ARGS, arguments_sha256=digest(SESSION_ARGS)
    )
    signed_call = {**req, "invocation": direct_use}
    c.add("A-session-action-only-off", step(RESERVE, signed_call, OFF, modules=(C,)))
    c.add("E-session-action-only", step(RESERVE, signed_call, writes="reservation", modules=(C, A)))
    attached = {**req, "invocation": f.invoke(req["grant"], session_id=limits["session_id"])}
    c.add("A-session-id-only-off", step(RESERVE, attached, OFF, modules=(C,)))
    c.add("E-session-role-open", step(OPEN, control(f, req, limits, role=True), writes="session-state"))
    c.add("E-session-clock", step(OPEN, control(f, req, limits, expires_at=NOW + 3601), "SESSION_INVALID"))
    c.add("E-session-expired", step(OPEN, control(f, req, limits, expires_at=NOW), "SESSION_INVALID"))
    c.add(
        "E-session-lifecycle",
        opened,
        step(OPEN, extend, writes="session-state"),
        step(USE, use, writes="session-use"),
        restart(),
        step(USE, use, "SESSION_INVALID"),
        step(OPEN, close, writes="session-state"),
        step(USE, use, "SESSION_INVALID"),
    )
    c.add("E-session-disabled-reopen", opened, restart(modules=()), step(USE, use, OFF, modules=()))
    c.add(
        "E-extension-shorter",
        opened,
        step(OPEN, control(f, req, limits, "extend", 2, expires_at=NOW + 50), "SESSION_INVALID"),
    )
    c.add(
        "E-session-sequence",
        opened,
        step(OPEN, control(f, req, limits, "extend", 3, expires_at=NOW + 90), "SESSION_INVALID"),
    )
    c.add("E-session-no-open", step(RESERVE, req, "SESSION_INVALID"))
    grant = f.grant(capabilities=[RENT])
    c.add(
        "E-session-contract-required",
        step(
            RESERVE,
            core.request(
                f, grant, action="agent/session", arguments=SESSION_ARGS, arguments_sha256=digest(SESSION_ARGS)
            ),
            "GRANT_CONTRACT_REQUIRED",
        ),
    )
    lines = [core.LINE, {**core.LINE, "account": "session", "session_id": limits["session_id"]}]
    receipt = f.receipt(req["invocation"], settlements=lines)
    c.add(
        "E-session-reserve",
        opened,
        step(RESERVE, req, writes="reservation"),
        restart(),
        step(SETTLE, {"receipt": receipt}, writes="settlement"),
        restart(),
    )
    c.add(
        "E-session-disabled-settlement",
        opened,
        step(RESERVE, req, writes="reservation"),
        restart(modules=()),
        step(SETTLE, {"receipt": receipt}, OFF, modules=()),
    )
    c.add(
        "E-session-settlement-confusion",
        opened,
        step(RESERVE, req, writes="reservation"),
        step(SETTLE, {"receipt": f.receipt(req["invocation"])}, INVALID),
    )
    c.add(
        "E-session-config-mismatch",
        opened,
        step(
            RESERVE,
            {**req, "executor_cfg": {**req["executor_cfg"], "config_sha256": h("other")}},
            "CONTRACT_CONFIG_MISMATCH",
        ),
    )
    c.add(
        "E-session-grant-seal-closed",
        opened,
        step(OPEN, control(f, req, limits, "close", 2), writes="session-state"),
        step(RESERVE, req, "SESSION_INVALID"),
    )
    # A verified affiliation revocation halts every new use and extension.
    # A holder can still close, and the pinned executor can reconcile a pending invocation.
    bound, ln = rental(f, affiliated=True)
    active = step(OPEN, control(f, bound, ln), writes="session-state")
    after = copy.deepcopy(bound)
    core.spend(after["chain"], "members")
    ext = control(f, after, ln, "extend", 2, expires_at=NOW + 120)
    end = control(f, after, ln, "close", 2)
    proof_use = {**core.without(after, "invocation"), "raw_or_env": after["invocation"]}
    c.add(
        "E-session-membership-recheck",
        active,
        step(OPEN, ext, SPENT, "grant-closure"),
        restart(),
        step(USE, proof_use, "GRANT_CLOSED"),
        step(OPEN, end, writes="session-state"),
    )
    c.add("E-session-closed-before-open", step(OPEN, control(f, after, ln), SPENT, "grant-closure"))
    c.add("E-session-use-rechecks", active, step(USE, proof_use, SPENT, "grant-closure"))
    # The WAL cannot bind a consumed nonce to another invocation.
    entry = core.expected_reservation(req, [core.DEBIT], {})
    entry["session_use"] = {
        "session_id": limits["session_id"],
        "grant_id": limits["grant_id"],
        "use_nonce": h("other-nonce"),
        "recorded_at": NOW,
    }
    c.add(
        "E-session-wal-confusion", opened, step("append", {"kind": "reservation", "body": entry}, "SESSION_INVALID")
    )
    c.add(
        "E-session-pending-reconcile",
        active,
        step(RESERVE, bound, writes="reservation"),
        step(OPEN, ext, SPENT, "grant-closure"),
        restart(),
        step(
            SETTLE,
            {
                "receipt": f.receipt(
                    bound["invocation"],
                    settlements=[core.LINE, {**core.LINE, "account": "session", "session_id": ln["session_id"]}],
                )
            },
            writes="settlement",
        ),
    )


def delegated(
    *,
    index: int = 1,
    cap: int = 2,
    reuse: bool = False,
    drop: bool = False,
    swap: bool = False,
    batch: bool = False,
    tracked: bool = False,
    row_height: int = 103,
    affiliated: bool = False,
    ordinal: int | None = None,
    wider: bool = False,
) -> tuple[J, J]:
    parent, child = core.Fixture(), core.Fixture(namespace="child-")
    child.issuer = parent.member
    budget = {**core.QUOTA, "window": "seconds:60"}
    pool = {**budget, "max": str(cap)}
    rows = [
        {
            "row_ordinal": i,
            "row_coin": core.seal("row" + str(i)),
            "stop_coin": core.seal("stop" + str(i)),
            "quotas": [budget],
            "capabilities": [BRIEF],
        }
        for i in (1, 2)
    ]
    if reuse:
        rows[0]["stop_coin"] = rows[1]["row_coin"]
    authority = core.Actor(ML, "pool-notary")
    delegate = {"rows": rows, "pools": [pool]}
    if tracked:
        delegate.update(required_act=True, notary_actor_id=authority.actor)
    extra = {"contract_id": h("binding")} if drop else {}
    recipient = {**parent.recipient, "policy_sha256": parent.member.pid("grant")}
    grant = parent.grant(
        affiliated=affiliated,
        recipient=recipient,
        quotas=[pool],
        delegate=delegate,
        capabilities=[{**BRIEF, "quotas": [pool]}],
        **extra,
    )
    base = core.request(parent, grant)
    if affiliated:
        # The delegator is simultaneously parent recipient and child issuer.
        # Both views must use exactly the same certified FIRSTUPDATE.
        core.certify(child.issuer, [parent.reciprocal])
    parent_id = digest(grant["payload"])
    rp = {"grant_id": parent_id, "row_ordinal": ordinal if ordinal is not None else index}
    label = "child-grant-" + str(index)
    final = child.grant(
        affiliated=affiliated,
        parent=rp,
        not_after_height=113 if wider else 112,
        revocation={"mode": "seal", "kind": "revocable", "seal": core.seal(label)},
    )
    req = core.request(child, final)
    chain = req["chain"]
    chain["names"].update(base["chain"]["names"])
    chain["txs"].update(base["chain"]["txs"])
    req["presentation"]["issuer"] = base["presentation"]["recipient"]
    for key in ("row1", "row2", "stop1", "stop2", "child-members", "child-statement", label):
        core.create_seal(chain, key, min(row_height, 101))
    addr = digest(final["payload"]) if swap else digest(final)
    if batch:
        addr = sl.build_merkle_tree([addr])[0]
    row_txid = anchor(chain, 2 if batch else 1, final, row_height, spend=rows[index - 1]["row_coin"], addr=addr)
    evidence = {"row_txid": row_txid, "parent_grant": grant, "presentation": base["presentation"]}
    if tracked:
        authority.bind(chain)
        log = Log(authority, chain=chain)
        act = product(
            authority,
            "child-within-parent",
            target_sha256=digest(final["payload"]),
            parent_grant_id=parent_id,
            row_ordinal=index,
            lifecycle="log_tracked",
            log_id=log.root,
        )
        log.cp(105, issued=(act,))
        evidence["notary"] = packet(log.item(act))
        req["executor_cfg"]["log_pins"] = {authority.actor: log.root}
    req["presentation"]["delegation_proof"] = evidence
    line = {
        **core.LINE,
        "account": "row",
        "parent_grant_id": parent_id,
        "row_ordinal": index,
        "window": budget["window"],
    }
    return req, line


def delegation_cases(c: Corpus) -> None:
    f = core.Fixture()
    req, one = delegated()
    two, row = delegated(index=2)
    # A root cannot spend the capacity it signed over to its child rows.
    parent = copy.deepcopy(req["presentation"]["delegation_proof"]["parent_grant"]["payload"])
    for cap, code in ((2, "QUOTA_EXCEEDED"), (3, "")):
        q = {**parent["quotas"][0], "max": str(cap)}
        g = f.grant(delegate=parent["delegate"], quotas=[q], capabilities=[{**BRIEF, "quotas": [q]}])
        c.add(f"E-residual-{cap}", step(RESERVE, core.request(f, g), code, "" if code else "reservation"))
    c.add("A-delegation-off", step(RESERVE, req, OFF, modules=()))
    c.add("E-row-same-block", step(RESERVE, delegated(row_height=100)[0], writes="reservation"))
    c.add("E-delegation", step(RESERVE, req, writes="reservation", modules=(P,)))
    for label, changes, code in [
        ("R8-5", {"cap": 1}, "GRANT_CHILD_WIDER"),
        ("R8-6", {"reuse": True}, "GRANT_ROW_INVALID"),
        ("too-wide", {"wider": True}, "GRANT_CHILD_WIDER"),
        ("omitted-contract", {"drop": True}, "GRANT_CHILD_WIDER"),
        ("wrong-ordinal", {"ordinal": 2}, "GRANT_ROW_INVALID"),
        ("missing-row", {"ordinal": 3}, "GRANT_ROW_INVALID"),
        ("child-batch", {"batch": True}, "GRANT_ROW_INVALID"),
        ("child-logical", {"swap": True}, BAD),
    ]:
        c.add("E-" + label, step(RESERVE, delegated(**changes)[0], code))
    stopped = copy.deepcopy(req)
    core.spend(stopped["chain"], "stop1")
    c.add("E-stop-spend", step(RESERVE, stopped, "GRANT_ROW_STOPPED"))
    tracked, _ = delegated(tracked=True)
    c.add("A-delegation-requires-notary", step(RESERVE, tracked, OFF, modules=(P,)))
    c.add("A-delegation-requires-log", step(RESERVE, tracked, OFF, modules=(P, N)))
    c.add("E-delegation-required-act", step(RESERVE, tracked, writes="reservation", modules=(P, N, T)))
    # Identical row meters share the parent and original second, but never the row index.
    inv = req["invocation"]
    held = f.receipt(inv, verdict="UNCERTAIN", settlements=[one, core.LINE])
    release = {**one, "settled": "0", "released": "1"}
    paid = f.receipt(inv, settlements=[core.LINE, release])

    def balances(first: int) -> list:
        own = ["grant", "seallink/count", core.TARGET, "starts", "term", "term", 1]
        shared = own[:4] + ["seconds:60", "row", one["parent_grant_id"]]
        return sorted([own, own, [*shared, "1", "sec:" + str(NOW), first], [*shared, "2", "sec:" + str(NOW), 1]])

    c.add(
        "E-two-row-reconcile",
        step(RESERVE, req, writes="reservation"),
        step(RESERVE, two, writes="reservation"),
        step(SETTLE, {"receipt": held}, writes="settlement", balances=balances(1)),
        restart(),
        step(SETTLE, {"receipt": paid, "now_unix": NOW + 90}, writes="settlement", balances=balances(0)),
        restart(),
        step(SETTLE, {"receipt": paid, "now_unix": NOW + 90}, balances=balances(0)),
    )
    c.add(
        "E-cross-row-settlement",
        step(RESERVE, req, writes="reservation"),
        step(SETTLE, {"receipt": f.receipt(inv, settlements=[core.LINE, row])}, INVALID),
    )
    affiliated, line = delegated(affiliated=True)
    previous = step(RESERVE, affiliated, writes="reservation")
    done = f.receipt(affiliated["invocation"], settlements=[core.LINE, line])
    for member in ("members", "child-members"):
        after = copy.deepcopy(affiliated)
        core.spend(after["chain"], member)
        c.add(
            "E-cross-affiliation-" + member,
            previous,
            step(RESERVE, after, SPENT, "grant-closure"),
            restart(),
            step(RESERVE, affiliated, "GRANT_CLOSED"),
            step(SETTLE, {"receipt": done}, writes="settlement"),
        )
    # Optional signed-form root issuance supports both single and batch commitments.
    for op in (1, 2):
        for swap in (False, True):
            direct_req = core.request(f, f.grant())
            addr = digest(direct_req["grant"]["payload"] if swap else direct_req["grant"])
            if op == 2:
                addr, proofs = sl.build_merkle_tree([addr])
                direct_req["presentation"]["batch_proof"] = next(iter(proofs.values()))
            direct_req["presentation"]["anchor_txid"] = anchor(
                direct_req["chain"], op, direct_req["grant"], addr=addr
            )
            c.add(
                f"B-root-{op}-swap-{int(swap)}",
                step(RESERVE, direct_req, BAD if swap else "", "" if swap else "reservation"),
            )


def product_budget_cases(c: Corpus) -> None:
    # Bound the serialized reservation and all settlement forms independently, including the session identity.
    f = core.Fixture()
    rows = [core.QUOTA] + [{**core.QUOTA, "resource": "𠮷" * 178, "unit": f"meter{i}"} for i in range(1, 64)]

    def measure() -> tuple[J, J, list[J], int]:
        base, limits = rental(f, quotas=rows[32:])
        grant = f.grant(
            quotas=rows[:32],
            capabilities=[RENT],
            contract_id=digest(base["presentation"]["contract_proof"]["contract"]),
            config_sha256=CONFIG,
        )
        gid = digest(grant["payload"])
        sid = digest({"grant_id": gid, **base["presentation"]["session_limits"]})
        limits.update(grant_id=gid, session_id=sid)
        i = f.invoke(
            grant,
            action="agent/session",
            arguments=SESSION_ARGS,
            arguments_sha256=digest(SESSION_ARGS),
            session_id=sid,
        )
        data = {**base, "grant": grant, "invocation": i}
        opening = control(f, data, limits)
        debits = [
            {
                **core.without(q, "max"),
                "account": "own",
                "scope": "grant",
                "bucket_id": "term",
                "amount": "1",
                **({"account": "session", "session_id": sid} if n >= 32 else {}),
            }
            for n, q in enumerate(rows)
        ]
        body = core.expected_reservation(
            data,
            debits,
            {"session_use": {"session_id": sid, "grant_id": gid, "recorded_at": NOW, "use_nonce": h("nonce")}},
        )
        width = max(
            len(encoded(core.record("reservation", body, 2, h("prev")))), *core._max_followups(body).values()
        )
        return opening, data, debits, width

    _, _, _, size = measure()
    width, rem = divmod(178 * 4 * 63 + 65536 - size, 63)
    for i, item in enumerate(rows[1:]):
        n, extra = divmod(width + (i < rem), 4)
        item["resource"] = "𠮷" * n + "a" * extra
    opening, data, holds, size = measure()
    assert size == 65536
    lines = [
        {**core.without(line, "amount", "bucket_id"), "reserved": "1", "settled": "0", "released": "1"}
        for line in holds
    ]
    receipt = f.receipt(data["invocation"], settlements=lines)
    c.add(
        "E-product-budget-fit",
        step(OPEN, opening, writes="session-state"),
        step(RESERVE, data, writes="reservation"),
        step(SETTLE, {"receipt": receipt}, writes="settlement"),
        restart(),
    )
    rows[-1]["resource"] += "x"
    opening, data, holds, size = measure()
    assert size == 65537
    c.add(
        "E-product-budget-overflow", step(OPEN, opening, writes="session-state"), step(RESERVE, data, "WIRE_SIZE")
    )
    # Short names fit the byte budget, but 32 + 32 + 1 meters exceed the independent count limit.
    meters = [core.QUOTA] + [{**core.QUOTA, "unit": f"k{i}"} for i in range(31)]
    too_many, limits = rental(f, quotas=[core.QUOTA], capabilities=[{**RENT, "quotas": meters}])
    grant = f.grant(
        config_sha256=CONFIG,
        contract_id=too_many["grant"]["payload"]["contract_id"],
        capabilities=[{**RENT, "quotas": meters}],
        quotas=meters,
    )
    limits["grant_id"] = digest(grant["payload"])
    limits["session_id"] = digest({"grant_id": limits["grant_id"], **too_many["presentation"]["session_limits"]})
    too_many.update(
        grant=grant,
        invocation=f.invoke(
            grant,
            action="agent/session",
            arguments=SESSION_ARGS,
            arguments_sha256=digest(SESSION_ARGS),
            session_id=limits["session_id"],
        ),
    )
    c.add(
        "E-product-line-overflow",
        step(OPEN, control(f, too_many, limits), writes="session-state"),
        step(RESERVE, too_many, "WIRE_SIZE"),
    )


PROVIDER, MIGRATE, SCREEN = "verify_service_provider_v2", "verify_migration_v2", "verify_mail_screening_v2"
UNBOUND, MIG_BAD = "SERVICE_PROVIDER_UNBOUND", "SERVICE_MIGRATION_INVALID"


def mail(f: core.Fixture, action: str = "mail/read", *, nonce: str = "msg", **changes: Any) -> J:
    target = core.MAIL["target"]
    args = {
        "mail/read": core.MAIL_ARGS,
        "mail/list": {"folder": "Inbox", "page": 0},
        "mail/send": {"to": "app@example.org", "subject": "hello", "body_sha256": h("body"), "size_bytes": "2"},
    }[action]
    g = f.grant(
        capabilities=[{"action": action, "target": target}],
        quotas=[{**core.QUOTA, "unit": "messages", "resource": target}],
        **changes,
    )
    if action != "mail/send":
        g = f.issuer.sign("grant", core.without(g["payload"], "quotas"))
    return core.request(
        f, g, action=action, target=target, arguments=args, arguments_sha256=digest(args), nonce=h(nonce)
    )


def provider(actor: core.Actor, executor: J, revision: int = 1) -> J:
    subject = {
        "service": "mail",
        "label": "work",
        "provider_actor_id": executor["actor_id"],
        "provider_controller_epoch": executor["controller_epoch"],
        "revision": revision,
    }
    signed = document(
        actor,
        "manifest",
        "statement",
        statement_kind="service-provider",
        seq=revision,
        not_before=100,
        not_after=201,
        subject=subject,
    )
    proof = core.certify(actor, [signed], seq=revision + 2, advance=revision > 1)[0]
    return {**lineage(actor), "raw_or_env": signed, "cert_proof": proof}


def mail_cases(c: Corpus) -> None:
    f = core.Fixture()
    for action in ("mail/list", "mail/read", "mail/send"):
        key = action.split("/")[1]
        packet_data = mail(f, action)
        c.add("E-mail-" + key, step(RESERVE, packet_data, writes="reservation", modules=(M,)))
        c.add("A-mail-disabled-" + key, step(RESERVE, packet_data, OFF, modules=()))
    unsealed = mail(f, revocation={"mode": "window_only"})
    c.add("E-mail-window", step(RESERVE, unsealed, "GRANT_SEAL_REQUIRED", modules=()))
    # The maximum 12-block window is still distinct from an invalid 13-block grant.
    c.add(
        "E-mail-overlong-window",
        step(
            RESERVE, mail(f, revocation={"mode": "window_only"}, not_after_height=113), "WIRE_INTEGER", modules=()
        ),
    )
    source = f.executor
    dest = {
        "actor_id": h("destination"),
        "controller_epoch": 1,
        "policy_sha256": digest(core.device(ML, "destination")),
    }
    holder = {"actor_id": f.issuer.actor, "controller_epoch": 1}
    directory = provider(f.issuer, source)
    selected = {
        "proof": directory,
        "holder": holder,
        "executor": source,
        "service": "mail",
        "label": "work",
        "chain": snapshot(f.issuer),
    }
    c.add("E-mail-selected", step(PROVIDER, selected, writes="statement-head"), step(PROVIDER, selected))
    c.add("E-mail-other-provider", step(PROVIDER, {**selected, "executor": dest}, UNBOUND))
    unselected = copy.deepcopy(directory)
    unselected["cert_proof"]["entry"]["seq"] = 4
    c.add("E-mail-not-selected", step(PROVIDER, {**selected, "proof": unselected}, UNBOUND))
    c.add("A-provider-disabled", step(PROVIDER, selected, OFF, modules=()))
    # Any supplied selection must be authentic, even when policy allows omission.
    optional = mail(f)
    optional["presentation"]["service_provider"] = unselected
    c.add("E-unsolicited-provider-mismatch", step(RESERVE, optional, UNBOUND, modules=(M,)))
    strong = mail(f)
    strong["executor_cfg"]["require_provider"] = True
    c.add("E-no-provider", step(RESERVE, strong, UNBOUND))
    strong["presentation"]["service_provider"] = directory
    c.add("E-selected-provider-call", step(RESERVE, strong, writes="reservation"))
    strong["executor_cfg"]["requires_contract"] = True
    c.add("E-mail-requires-contract", step(RESERVE, strong, "GRANT_CONTRACT_REQUIRED"))
    bind = agreement(strong["chain"], f.issuer, f.member, caps=[core.MAIL])
    linked = mail(f, contract_id=digest(bind["contract"]))
    core.create_seal(linked["chain"], "contract", 99)
    linked["presentation"]["contract_proof"] = bind
    c.add("E-contract-mail", step(RESERVE, linked, writes="reservation", modules=(M, C)))
    c.add("A-contract-mail-off", step(RESERVE, linked, OFF, modules=(M,)))
    c.add("E-missing-contract", step(RESERVE, mail(f, contract_id=h("changed")), "CONTRACT_NOT_PRESENTED"))
    spliced = mail(f, contract_id=h("changed"))
    spliced["presentation"]["contract_proof"] = bind
    c.add("E-spliced-contract", step(RESERVE, spliced, "CONTRACT_ID_MISMATCH"))
    # The source's initial reservation is recomputed without using journal internals.
    req = mail(f)
    expected = core.expected_reservation(req, [], {})
    prev = core.tag_hash("seallink-journal-init/2", encoded({**core.COMMON, "journal_id": JID}))
    entry = {**core.record("reservation", expected, 1, prev), "journal_id": JID}
    commitment = core.step_commitment(prev, entry)
    inventory = {
        "holder_actor_id": holder["actor_id"],
        "holder_controller_epoch": 1,
        "service": "mail",
        "label": "work",
        "items": [
            {"path": "Inbox/one.eml", "sha256": h("one"), "media_type": "message/rfc822", "size_bytes": "1234"}
        ],
    }
    shared = {
        "holder_actor_id": holder["actor_id"],
        "holder_controller_epoch": 1,
        "source_actor_id": source["actor_id"],
        "source_controller_epoch": 1,
        "dest_actor_id": dest["actor_id"],
        "dest_controller_epoch": 1,
        "source_journal_pos": 1,
        "source_journal_commitment": commitment,
        "inventory_sha256": digest(inventory),
        "outstanding_ids": [expected["invocation_id"]],
        "provider_revision": 1,
    }
    mp = {
        "type": "seallink-migration/2",
        **core.COMMON,
        **shared,
        "service": "mail",
        "label": "work",
        "actor_id": source["actor_id"],
        "controller_epoch": 1,
        "executor_policy_sha256": source["policy_sha256"],
        "contract_id": digest(bind["contract"]),
    }
    migration = core.sign_device(ML, "executor", encoded(mp))
    mid = digest(mp)
    consent = document(
        f.issuer,
        "grant",
        "assent",
        target_id=mid,
        target_type=mp["type"],
        party_id="holder",
        issued_at=NOW - 10,
        expires_at=NOW + 200,
        nonce=h("holder"),
    )

    def statement(side: J, label: str, **extra: Any) -> J:
        payload = {
            "type": "seallink-statement/2",
            **core.COMMON,
            "actor_id": side["actor_id"],
            "controller_epoch": 1,
            "role_policy_sha256": side["policy_sha256"],
            "seq": 1,
            "not_before": 99,
            "not_after": 140,
            "statement_kind": "migration-accept" if side == dest else "migration-fence",
            "subject": {"migration_id": mid, **shared, **extra},
        }
        return core.sign_device(ML, label, encoded(payload))

    fence = statement(source, "executor")
    accept = statement(dest, "destination", fence_object_id=digest(fence["payload"]))
    # Migration statements must use the executor's device-policy limits.
    c.add(
        "E-fence-device-policy",
        step(
            "verify_wire_v2",
            {"envelope": fence, "policy_cfg": {"min_device_pq_category": 5}},
            "CRYPTO_POLICY_DENIED",
        ),
    )
    c.add(
        "E-fence-not-role-policy",
        step("verify_wire_v2", {"envelope": fence, "policy_cfg": {"min_role_pq_category": 5}}),
    )
    stage = {
        "raw_or_env": migration,
        "chain": strong["chain"],
        "mode": "stage",
        "inventory": inventory,
        "holder_assent": {"raw_or_env": consent, **lineage(f.issuer)},
        "provider_proof": directory,
        "source_executor": source,
        "dest_executor": dest,
        "local_executor": dest,
        "contract_proof": bind,
    }
    fence_args = {**stage, "mode": "fence", "fence": fence, "local_executor": source}
    # Activation switches the very same holder name to its next cert directory.
    next_dir = provider(f.issuer, dest, revision=2)
    after = copy.deepcopy(strong["chain"])
    f.issuer.bind(after)
    next_contract = copy.deepcopy(bind)
    next_contract["assents"][0].update(lineage(f.issuer))
    activate = {
        **stage,
        "chain": after,
        "mode": "activate",
        "accept": accept,
        "fence": fence,
        "provider_proof": next_dir,
        "contract_proof": next_contract,
        "holder_assent": {"raw_or_env": consent, **lineage(f.issuer)},
    }
    resume = {"holder_actor_id": holder["actor_id"], "migration_id": mid, "expected_envelope": fence}
    first = step(RESERVE, req, writes="reservation")
    source_fence = step(MIGRATE, fence_args, writes="migration-fenced")
    dest_call = step(MIGRATE, activate, writes="migration-applied", journal="destination", source="primary")
    # A destination selected in the directory still needs its own durable activation.
    client = copy.deepcopy(f)
    client.executor = dest
    incoming = mail(client, nonce="first-destination")
    incoming["executor_cfg"]["migration_id"] = mid
    incoming["presentation"]["service_provider"] = next_dir
    pending_dest = step(RESERVE, incoming, MIG_BAD, journal="destination")
    c.add(
        "E-cutover-before-and-after",
        first,
        pending_dest,
        source_fence,
        dest_call,
        step(RESERVE, incoming, writes="reservation", journal="destination"),
    )
    # Activation is durable, but does not replace a fresh holder selection.
    missing = copy.deepcopy(incoming)
    del missing["presentation"]["service_provider"]
    c.add(
        "E-active-destination-missing-selection",
        first,
        source_fence,
        dest_call,
        restart(journal="destination"),
        step(RESERVE, missing, UNBOUND, journal="destination"),
    )
    prohibited = {
        **inventory,
        "items": [
            {
                "path": "keys/secret.pem",
                "sha256": h("fixture"),
                "media_type": "application/x-pem-file",
                "size_bytes": "32",
            }
        ],
    }
    invalid_export = core.sign_device(ML, "executor", encoded({**mp, "inventory_sha256": digest(prohibited)}))
    c.add(
        "E-migration-rejects-credentials",
        step(MIGRATE, {**stage, "inventory": prohibited, "raw_or_env": invalid_export}, MIG_BAD),
    )
    c.add("A-migration-off", step(MIGRATE, stage, OFF, modules=(M,)))
    c.add("E-migration-stage", step(MIGRATE, stage, details={"active": False}, journal="destination"))
    # The validity interval is inclusive on the left and exclusive on the right.
    for begin, end, code in [(110, 111, ""), (109, 110, MIG_BAD)]:
        body = {**fence["payload"], "not_before": begin, "not_after": end}
        signed = core.sign_device(ML, "executor", encoded(body))
        c.add(
            f"E-fence-bound-{begin}",
            first,
            step(MIGRATE, {**fence_args, "fence": signed}, code, "" if code else "migration-fenced"),
        )
    c.add("E-migration-prefix", step(MIGRATE, fence_args, MIG_BAD))
    c.add(
        "E-migration-no-fence",
        first,
        step("recover_fence", resume, MIG_BAD),
        {**dest_call, "writes": [], "code": MIG_BAD},
    )
    c.add("E-migration-wrong-service", first, step(MIGRATE, {**fence_args, "local_executor": dest}, UNBOUND))
    c.add(
        "E-migration-wrong-fence",
        first,
        step(MIGRATE, {**fence_args, "fence": statement(source, "executor", inventory_sha256=h("bad"))}, MIG_BAD),
    )
    c.add(
        "E-migration-wrong-accept",
        first,
        source_fence,
        step(
            MIGRATE,
            {**activate, "accept": statement(dest, "destination", fence_object_id=h("wrong"))},
            MIG_BAD,
            journal="destination",
            source="primary",
        ),
    )
    later = mail(f, nonce="new")
    paid = {"receipt": f.receipt(req["invocation"], settlements=[])}
    c.add(
        "E-migration-source-crash",
        first,
        source_fence,
        restart(),
        step("recover_fence", resume),
        step(RESERVE, later, MIG_BAD),
        step(SETTLE, paid, writes="settlement"),
        step(SETTLE, paid),
        dest_call,
        restart(journal="destination"),
        {**dest_call, "writes": []},
    )


def screening_cases(c: Corpus) -> None:
    # The source signs a service-scoped instruction. One field change or a disabled
    # device dependency must leave the holder's nonce unused.
    src = core.Actor(ML, "screening")
    chain = snapshot()
    proof = device_directory(src, chain, ceiling=2, bind=False)["laptop"]
    executor = {"actor_id": h("screening"), "controller_epoch": 1, "policy_sha256": h("peer")}
    selection = provider(src, executor)
    src.bind(chain)
    for op, risk in (("federated-screening", 1), ("approve-pii-disclosure", 2)):
        info = {"scope": "mail", "sha256": h(op)}
        args = {"label": "work", "provider": executor, "disclosure": info}
        cmd = {
            **src.common,
            "type": "seallink-owner-command/2",
            "caller_policy_sha256": digest(proof["entry"]["key"]),
            "host_id": "inbox",
            "command": op,
            "cmd_risk": risk,
            "arguments_sha256": digest(args),
            "nonce": h(op + "-nonce"),
            "issued_at": NOW - 10,
            "expires_at": NOW + 1,
        }
        data = {
            "chain": chain,
            "operation": op,
            "provider_proof": selection,
            "holder": {"actor_id": src.actor, "controller_epoch": 1},
            "executor": executor,
            "label": "work",
            "local_host_id": "inbox",
            "disclosure": info,
            "command": {
                **lineage(src),
                "raw_or_env": core.sign_device(ML, "laptop", encoded(cmd)),
                "device_proof": proof,
            },
        }
        c.add("E-" + op, step(SCREEN, data, writes="auth-nonce", modules=(M, D)))
        c.add("A-" + op, step(SCREEN, data, OFF, modules=(M,)))
        c.add("E-" + op + "-spliced", step(SCREEN, {**data, "disclosure": {}}, "WIRE_VALUE"))


def journal_cases(c: Corpus) -> None:
    """These are register-transition probes. Live witnesses and signature checks have separate pairs."""

    def append(kind: str, body: J, code: str = "", *, repeat: bool = False, **opts: Any) -> J:
        return step("append", {"kind": kind, "body": body}, code, "" if code or repeat else kind, **opts)

    lid, aid = h("L"), h("actor")
    frozen = {
        "actor_id": aid,
        "log_id": lid,
        "affected_role": "cred",
        "break_id": h("freeze"),
        "cutoff_height": 102,
        "confirmation_height": 102,
        "txid": h("freeze-tx"),
    }
    record = append("log-freeze", frozen)
    c.add("E-journal-freeze", record, restart(), append("log-freeze", frozen, repeat=True))
    c.add("E-journal-future-freeze", append("log-freeze", {**frozen, "cutoff_height": 103}, BAD))
    c.add(
        "E-journal-disabled-freeze",
        record,
        restart(modules=()),
        append("log-freeze", {**frozen, "break_id": h("new")}, OFF, modules=()),
    )
    first = {
        "subject_kind": "notary",
        "subject_id": h("act"),
        "cause": "SEAL_SPENT",
        "cause_verified": False,
        "cause_commitment": h("doc"),
        "chain_effective_height": 100,
        "observed_height": 100,
        "observed_at": NOW,
        "spend_txid": h("payment"),
    }
    upgrade = {**first, "cause_verified": True, "withdrawal_content_addr": h("doc"), "cause": CAUSE}
    seen = append(ITEM, first)
    c.add("E-journal-notary-only", append(ITEM, first, modules=(N,)))
    c.add("E-journal-upgrade", seen, restart(), append(ITEM, upgrade), append(ITEM, first, repeat=True))
    c.add("E-journal-spend-replacement", seen, append(ITEM, {**upgrade, "spend_txid": h("other")}, BAD))
    c.add(
        "E-journal-cause-substitution", seen, append(ITEM, {**upgrade, "withdrawal_content_addr": h("other")}, BAD)
    )
    c.add("E-journal-future-observation", append(ITEM, {**first, "observed_height": 99}, "WIRE_INTEGER"))
    head = {
        "log_id": lid,
        "role": "cred",
        "actor_id": aid,
        "max_seq": 1,
        "checkpoint_state_id": h("state"),
        "checkpoint_txid": h("l-tx"),
        "checkpoint_content_addr": h("signed"),
        "block_height": 99,
        "block_hash": h("block"),
        "denials_root": sl.SMT_EMPTY_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "checkpoints_peaks": [],
        "terminal": False,
    }
    compromise = {
        "log_id": lid,
        "reason": "revocation_omission",
        "observed_height": 110,
        "evidence_sha256": h("evidence"),
    }
    c.add("E-journal-log-closed", append("log-compromised", compromise), restart(), append(LOG, head, FRAUD))
    c.add(
        "E-journal-same-seq",
        append(LOG, head),
        append(LOG, {**head, "checkpoint_state_id": h("other")}, "MANIFEST_ROLLBACK"),
    )
    c.add(
        "E-journal-terminal",
        append(LOG, {**head, "terminal": True}),
        append(LOG, {**head, "max_seq": 2}, "MANIFEST_ROLLBACK"),
    )
    nonce = {
        "actor_id": aid,
        "controller_epoch": 1,
        "service_actor_id": h("foreign"),
        "nonce": h("auth"),
        "expires_at": NOW,
        "recorded_at": NOW,
    }
    c.add("E-journal-expiry", append("auth-nonce", nonce, EXPIRED))
    start = {
        "session_id": h("s"),
        "grant_id": h("grant"),
        "seq": 1,
        "status": "open",
        "recorded_at": NOW,
        "expires_at": NOW + 3600,
    }
    use = {"session_id": h("s"), "grant_id": h("grant"), "use_nonce": h("nonce"), "recorded_at": NOW + 3600}
    for delta in (0, 3601):
        c.add(
            f"E-journal-TTL-{delta}",
            append("session-state", {**start, "expires_at": NOW + delta}, "SESSION_INVALID"),
        )
    c.add("E-journal-no-open", append("session-state", {**start, "status": "closed"}, "SESSION_INVALID"))
    c.add("E-journal-use-expired", append("session-state", start), append("session-use", use, "SESSION_INVALID"))
    item = {
        "holder_actor_id": aid,
        "holder_controller_epoch": 1,
        "migration_id": h("migration"),
        "fence_object_id": h("fence"),
        "source_actor_id": h("source"),
        "dest_actor_id": h("dest"),
        "effective_height": 100,
        "recorded_at": NOW,
    }
    c.add(
        "E-journal-mismatched-fence",
        append("migration-applied", item),
        restart(),
        append("migration-applied", {**item, "fence_object_id": h("different")}, MIG_BAD),
    )
    c.add(
        "E-journal-lost-fence",
        step(
            "recover_fence",
            {"holder_actor_id": aid, "migration_id": h("m"), "expected_envelope": {}},
            "JOURNAL_FENCED",
            witness_patch={"active_write_token": 2},
        ),
    )
    prefix = {
        k: item[k]
        for k in ("holder_actor_id", "holder_controller_epoch", "migration_id", "fence_object_id", "recorded_at")
    }
    c.add(
        "E-journal-prefix-mismatch",
        append(
            "migration-fenced",
            {
                **prefix,
                "source_journal_pos": 1,
                "source_journal_commitment": h("stale"),
                "fence_content_addr": h("signed"),
                "outstanding_ids": [],
            },
            MIG_BAD,
        ),
    )
    # Standalone role API must bind the role and signature independently of product execution.
    signer = core.Actor(ML, "service")
    grant = signer.role("grant", signer="manifest")
    c.add(
        "E-wrong-issued-policy",
        step(
            "verify_v2_role_authority",
            {**lineage(signer), "chain": snapshot(signer), "raw_or_env": grant, "role": "grant"},
            "WIRE_SIGNATURE",
        ),
    )
    cause = document(
        signer,
        "notary",
        "credential-withdrawal",
        target_kind="credential",
        withdrawn_id=h("id"),
        reason_code="other",
        issued_at=NOW,
    )
    c.add(
        "E-wrong-withdrawal-role",
        step(
            "verify_v2_role_authority",
            {
                **lineage(signer),
                "chain": snapshot(signer),
                "raw_or_env": cause,
                "role": "notary",
                "expected_type": "seallink-credential-withdrawal/2",
            },
            "WIRE_SIGNATURE",
        ),
    )
    # The byte cap is measured after resolving the referenced object.
    log = Log(signer)
    log.cp(103)
    data = log.args()
    size = len(encoded({**data["log_ctx"], "extra": ""}))
    for amount, code in ((4194304, INVALID), (4194305, "WIRE_SIZE")):
        c.add(f"D-log-ctx-{amount}", step(CHECKPOINT, data, code, log_padding=amount - size, invalid_request=True))
    tea = log.tea()
    c.add(
        "D-TEA-inconsistent-peaks",
        step(CHECKPOINT, log.args(trusted_epoch_anchor={**tea, "checkpoints_peaks": [h("extra")]}), BAD),
    )
    c.add(
        "D-clock-unavailable",
        step(CHECKPOINT, log.args(chain={**log.chain, "node_reachable": False}), "CHAIN_UNHEALTHY"),
    )
    c.add("D-log-coincident-heights", step(CHECKPOINT, log.args(eval_height=103, horizon_height=103)))
    log.cp(103)
    c.add("D-log-same-block", step(CHECKPOINT, log.args(), writes=LOG))
    c.add("D-TEA-continued", step(CHECKPOINT, log.args(trusted_epoch_anchor=tea), writes=LOG))
    c.add("D-log-spent-at-evaluation", step(CHECKPOINT, {**data, "chain": log.chain, "eval_height": 103}, DOWN))


def boundary_cases(c: Corpus) -> None:
    # Equal-height events are allowed once the creation precedes the anchor in its block.
    f = core.Fixture()
    a, b = f.issuer, f.member
    env = product(a, lifecycle="revocable", notary_seal=core.seal("notary"))
    ch = snapshot(a)
    core.create_seal(ch, "notary", 103)
    req = direct(a, env, chain=ch)
    c.add("B-same-block-funding", step(ACT, req))
    obs = withdraw(req, a, "notary")
    bare = core.without(obs, "withdrawal_doc")
    # Re-observation at the exact spend height cannot undo a durable withdrawal.
    c.add(
        "B-durable-spend-cutoff",
        step(ACT, bare, SPENT, ITEM),
        restart(),
        step(ACT, {**req, "eval_height": 109}, SPENT),
        step(ACT, {**req, "eval_height": 108}),
        step(ACT, {**req, "withdrawal_doc": obs["withdrawal_doc"], "eval_height": 109}, SPENT),
    )
    c.add(
        "B-spend-known-at-cutoff",
        step(ACT, bare, SPENT, ITEM),
        restart(),
        step(ACT, {**core.without(req, "anchor_txid"), "eval_height": 109}, SPENT),
    )
    c.add("B-historical-spend", step(ACT, {**obs, "eval_height": 109}, CAUSE))
    c.add(
        "B-primary-subset-missing-after-withdrawal",
        step(ACT, obs, CAUSE, ITEM),
        step(ACT, core.without(req, "anchor_txid"), CAUSE),
    )
    late = Log(a)
    late.cp(101)
    tx = late.chain["txs"][core.seal(late.root)["txid"]]
    tx.update(core.block(101))
    c.add("D-funding-same-block", step(CHECKPOINT, late.args(), writes=LOG))
    late.cp(110)
    c.add("D-heartbeat-zero", step(CHECKPOINT, late.args(heartbeat_max_blocks=0), DOWN, invalid_request=True))
    c.add("D-active-head-expiry", step(CHECKPOINT, late.args(heartbeat_max_blocks=1), writes=LOG))
    # Contract times, seal timing, neutrality and grant nesting use independently signed controls.
    for lower, upper, code in [(110, 111, ""), (100, 110, "CONTRACT_TERMS_MISMATCH")]:
        chain = snapshot(a, b)
        agreement_data = agreement(chain, a, b, window={"not_before_height": lower, "not_after_height": upper})
        c.add(f"E-contract-window-{lower}", step(CONTRACT, {**agreement_data, "chain": chain}, code))
    chain = snapshot(a, b)
    receipt = agreement(chain, a, b, window={"not_before_height": 100, "not_after_unix": NOW})
    c.add("E-contract-end-time", step(CONTRACT, {**receipt, "chain": chain}, "CONTRACT_TERMS_MISMATCH"))
    contract = agreement(chain, a, b, anchored=True)
    chain["txs"][contract["contract"]["seal"]["txid"]].update(core.block(104))
    c.add("E-contract-same-block", step(CONTRACT, {**contract, "chain": chain}))
    chain = snapshot(a, b)
    no_seal = agreement(chain, a, b, seal="")
    c.add(
        "E-termination-no-seal",
        step(TERMINATE, {"raw_or_env": None, "contract_proof": no_seal, "chain": chain}, "CONTRACT_SEAL_MISSING"),
    )
    for issue, expiry, code in [
        (NOW, NOW + 259200, ""),
        (NOW - 100, NOW, NO_ASSENT),
        (NOW, NOW + 259201, NO_ASSENT),
    ]:
        params = document(
            a,
            "grant",
            "assent",
            target_id=h("document"),
            target_type="seallink-contract/2",
            party_id="one",
            issued_at=issue,
            expires_at=expiry,
            nonce=h("n"),
        )
        c.add(
            f"E-assent-expiry-{expiry-NOW}",
            step(ASSENT, {**lineage(a), "raw_or_env": params, "target_id": h("document"), "chain": chain}, code),
        )
    bound = core.request(f, f.grant())
    contract = agreement(bound["chain"], a, b, window={"not_before_height": 100, "not_after_height": 112})
    bound["presentation"]["contract_proof"] = contract
    bound["grant"] = f.grant(contract_id=digest(contract["contract"]))
    bound["invocation"] = f.invoke(bound["grant"])
    c.add("E-contract-bound-exact", step(RESERVE, bound, writes="reservation"))
    # Malformed directory paths are verified even with an exact valid SetHead/2.
    user = core.Actor(ML, "tamper")
    chain = snapshot()
    directory = device_directory(user, chain)
    for field in ("leaf_digest", "root"):
        proof = copy.deepcopy(directory["laptop"])
        proof["proof"][field] = h("unrelated")
        c.add("E-device-" + field, step(DEVICE, {**lineage(user), "chain": chain, "proof": proof}, UNAUTHORIZED))
    # Fenced time is checked before an effect, including the exact last second and block.
    for label, attrs, code in (
        ("start", {"not_before_height": 110}, ""),
        ("end", {"not_after_height": 110}, "GRANT_WINDOW_CLOSED"),
        ("unix", {"not_after_unix": NOW}, "GRANT_WINDOW_CLOSED"),
    ):
        args, limits = rental(f, **attrs)
        c.add("E-rental-" + label, step(OPEN, control(f, args, limits), code, "" if code else "session-state"))
    args, limits = rental(f)
    opened = step(OPEN, control(f, args, limits), writes="session-state")
    c.add(
        "E-statement-zero-window",
        step("verify_wire_v2", {"envelope": f.statement(not_before=110, not_after=110)}, "WIRE_INTEGER"),
    )
    c.add(
        "E-close-ttl-edge",
        opened,
        step(OPEN, control(f, args, limits, "close", 2, issued_at=NOW - 10, expires_at=NOW), "SESSION_INVALID"),
    )
    c.add(
        "E-rental-ttl-edge",
        step(OPEN, control(f, args, limits, issued_at=NOW - 10, expires_at=NOW), "SESSION_INVALID"),
    )
    c.add("E-rental-extend-edge", opened, step(OPEN, control(f, args, limits, "extend", 2), "SESSION_INVALID"))
    extend = control(f, args, limits, "extend", 2, expires_at=NOW + 99)
    extend["chain"] = {**args["chain"], "now": NOW + 60}
    c.add("E-rental-too-late", opened, step(OPEN, extend, "SESSION_INVALID"))
    # An equal seconds bucket must remain usable by a second invocation.
    g = f.grant(quotas=[{**core.QUOTA, "window": "seconds:60", "max": "2"}])
    c.add(
        "E-same-bucket",
        step(RESERVE, core.request(f, g), writes="reservation"),
        step(RESERVE, core.request(f, g, nonce=h("second")), writes="reservation"),
    )


def credential_retry_cases(c: Corpus) -> None:
    """Pin the entire withdrawal projection, including caller-local policy on each query."""
    issuer, subject = core.Actor(ML, "school"), core.Actor(ML, "qualified")
    item = cred(issuer, subject, lifecycle="revocable", credential_seal=core.seal("credential"))
    data = direct(issuer, item, subject)
    core.create_seal(data["chain"], "credential")
    p = item["payload"]
    coordinates = {
        "eval_height": 110,
        "eval_block_hash": cv.h("block110"),
        "horizon_height": 110,
        "horizon_block_hash": cv.h("block110"),
    }
    facts = {
        **coordinates,
        "credential_id": digest(p),
        "issuer_actor_id": issuer.actor,
        "issuer_controller_epoch": 1,
        "issuer_valid": True,
        "issuer_eligible": "unevaluated",
        "subject_actor_id": subject.actor,
        "subject_controller_epoch": 1,
        "subject_epoch_at_E": 1,
        "subject_epoch_matched": True,
        "issuance_height": 103,
        "credential_kind": p["credential_kind"],
        "claims": p["claims"],
        "not_before": 103,
        "not_after": 115,
        "lifecycle": "revocable",
    }
    for mode in ("cause", "plain", "pending"):
        evidence = withdraw(data, issuer, "credential", plain=mode == "plain")
        seal = p["credential_seal"]
        coin = evidence["chain"]["txs"][seal["txid"]]["outputs"][str(seal["vout"])]
        verified = mode == "cause"
        code = CAUSE if verified else SPENT
        closure = {
            "subject_kind": "credential",
            "subject_id": digest(p),
            "cause": code,
            "cause_verified": verified,
            "chain_effective_height": 109,
            "observed_height": 110,
            "observed_at": NOW,
            "spend_txid": coin["spent_by_txid"],
        }
        if mode != "plain":
            closure["cause_commitment"] = digest(evidence["withdrawal_doc"])
        if verified:
            closure["withdrawal_content_addr"] = closure["cause_commitment"]
        request = core.without(evidence, "withdrawal_doc") if mode == "pending" else evidence
        status = {"current_status": "withdrawn", "cause_verified": verified, "status_evidence": closure}
        full = {**facts, **status}

        def retry(inputs: J, details: J, *, write: bool = False) -> J:
            return step(CRED, inputs, code, ITEM if write else "", details=details, exact_details=True)

        first = retry(request, full, write=True)
        # First decision, duplicates and restart must agree across all facts. Neither local
        # trust nor an optional epoch comparison belongs in the durable spend.
        c.add(
            "C-retry-" + mode,
            first,
            retry(request, full),
            restart(),
            retry(request, full),
            retry({**request, "eligible_issuers": [issuer.actor]}, {**full, "issuer_eligible": "eligible"}),
            retry({**request, "eligible_issuers": []}, {**full, "issuer_eligible": "ineligible"}),
            retry({**request, "expected_subject_epoch": 2}, {**full, "subject_epoch_matched": False}),
            restart(),
            retry(core.without(request, "withdrawal_doc"), full),
        )
        # Withheld evidence never fabricates a verified issuer or a successful subject match.
        absent = {**coordinates, **status, "subject_epoch_matched": None}
        c.add(
            "C-retry-withheld-" + mode,
            first,
            retry(core.without(request, "anchor_txid"), absent),
            retry({**request, "proof_bundle": {**request["proof_bundle"], "controller_records": {}}}, absent),
            restart(),
            retry(core.without(request, "subject_proof_bundle"), {
                **full, "subject_epoch_at_E": None, "subject_epoch_matched": None,
            }),
            retry(request, full),
        )
        # Compare adjacent heights on the same post-spend chain. No historical call writes.
        c.add(
            "C-retry-history-" + mode,
            first,
            restart(),
            step(CRED, {**request, "eval_height": 108}, details={
                **facts, "eval_height": 108, "eval_block_hash": cv.h("block108"),
                "current_status": "valid", "cause_verified": False,
                "status_evidence": {"content_addr": digest(item)},
            }, exact_details=True),
            retry({**request, "eval_height": 109}, {
                **full, "eval_height": 109, "eval_block_hash": cv.h("block109"),
            }),
            retry(request, full),
        )
        if mode == "pending":
            # A cause can be upgraded once. Missing issuance or seal evidence cannot mask the spend.
            incomplete = copy.deepcopy(evidence)
            del incomplete["chain"]["txs"][closure["spend_txid"]]
            c.add(
                "C-retry-attribution",
                first,
                retry(core.without(evidence, "anchor_txid"), absent),
                retry(incomplete, full),
                step(CRED, evidence, CAUSE, ITEM, details={"cause_verified": True}),
                restart(),
                step(CRED, request, CAUSE, details={"cause_verified": True, "issuer_valid": True}),
            )


def journal_boundary_cases(c: Corpus) -> None:
    """Append and reconstruct extensions against identical pre-transition facts."""
    def append(kind: str, body: J, code: str = "", writes: bool = True, **opts: Any) -> J:
        return step("append", {"kind": kind, "body": body}, code, kind if writes and not code else "", **opts)

    def previous_body(cid: str) -> J:
        base = next(case for case in c.data["cases"] if case["id"] == cid)
        return unpack(base["steps"][0]["request"], c.data["objects"])["body"]

    kind = "session-state"
    start = {**previous_body("E-journal-use-expired"), "expires_at": NOW + 60}
    first = append(kind, start)
    use = {"grant_id": start["grant_id"], "session_id": start["session_id"],
           "use_nonce": h("extension-use"), "recorded_at": NOW + 1}
    used = append("session-use", use)
    # Test both strict comparisons independently. Every invalid extension has
    # positive remaining TTL, so a TTL-only implementation fails these cases.
    for label, recorded, expires, valid in (
        ("last-second", 59, 61, True),
        ("at-expiry", 60, 61, False),
        ("after-expiry", 61, 62, False),
        ("unchanged", 59, 60, False),
        ("shorter", 40, 59, False),
    ):
        body = {**start, "seq": 2, "recorded_at": NOW + recorded, "expires_at": NOW + expires}
        c.add(
            "E-journal-extension-" + label,
            first,
            used,
            restart(),
            step("replay-tail", {"kind": kind, "body": body}, "" if valid else "JOURNAL_LOST"),
            append(kind, body, "" if valid else "SESSION_INVALID"),
        )
    extension = {**start, "seq": 2, "recorded_at": NOW + 59, "expires_at": NOW + 120}
    c.add(
        "E-journal-extension-preserves-nonces",
        first,
        used,
        append(kind, extension),
        restart(),
        append("session-use", {**use, "recorded_at": NOW + 60}, "SESSION_INVALID"),
        append("session-use", {**use, "recorded_at": NOW + 60, "use_nonce": h("different")}),
        append(kind, {**extension, "seq": 3, "status": "closed", "recorded_at": NOW + 120}),
        restart(),
    )
    # A disabled owner cannot probe idempotence, nonce consumption, sequencing or rollback.
    # Structural errors remain visible and previously committed facts still replay.
    nonce = {**previous_body("E-journal-expiry"), "expires_at": NOW + 120}
    for tag, record, enabled_code in (
        (LOG, previous_body("E-journal-same-seq"), ""),
        (ITEM, previous_body("E-journal-upgrade"), ""),
        ("auth-nonce", nonce, AUTH_BAD),
        (kind, start, "SESSION_INVALID"),
    ):
        c.add(
            "E-disabled-append-" + tag,
            append(tag, record),
            restart(modules=()),
            append(tag, {**record, "extra": True}, INVALID, modules=()),
            append(tag, record, OFF, modules=()),
            restart(),
            append(tag, record, enabled_code, writes=False),
        )
    c.add(
        "E-disabled-append-new-session",
        first,
        restart(modules=()),
        append(kind, extension, OFF, modules=()),
        restart(),
        append(kind, extension),
    )


def byte_form_cases(c: Corpus) -> None:
    """Pair each signed input slot, including nested and secondary ones, with its object control."""
    def inputs(cid: str) -> J:
        source = next(case for case in c.data["cases"] if case["id"] == cid)
        return unpack(source["steps"][0]["request"], c.data["objects"])

    # Keep an application argument named raw_hex as ordinary data. Decoding
    # by object shape alone changes the authenticated command digest.
    literal = inputs("E-owner")
    literal["arguments"] = {"raw_hex": "7b7d"}
    payload = {**literal["raw_or_env"]["payload"], "arguments_sha256": digest(literal["arguments"])}
    literal["raw_or_env"] = core.sign_device(ML, "laptop", encoded(payload))
    c.add("E-literal-hex", step(OWNER, literal, writes="auth-nonce"))

    # The original private-section control presents a credential of the wrong
    # type. This pair exercises a valid private statement and a bad opening.
    holder = core.Actor(ML, "direct")
    salt = h("private-opening")
    stmt = document(
        holder, "manifest", "statement", statement_kind="profile-section",
        subject={"section_kind": "org.example/private", "visibility": "private"},
        seq=1, not_before=100, not_after=120,
        body_sha256=core.tag_hash("seallink-clause/1", bytes.fromhex(salt) + b"{}"),
    )
    disclosure = {**lineage(holder), "chain": snapshot(holder), "stmt_env": stmt,
                  "body_hex": "7b7d", "body_salt_hex": salt}
    disclose = "verify_private_section_disclosure_v2"
    c.add("C-opening", step(disclose, disclosure), step(disclose, {**disclosure, "body_hex": "7b207d"}, "WIRE_VALUE"))

    # Each byte case refers to a complete sequence with the same initial journal.
    # Compare every decision and state change, including refusals and restarts.
    controls = {case["id"]: case for case in c.data["cases"]}
    for cid in (
        "C-withdraw-prior", "C-withdraw-unrelated", "B-05-matching", "B-0a-upgrade",
        "A-standalone-log", "A-release-standalone", "D-pair", "D-hardened",
        "B-01-assent", "B-08-arbiter-verified", "E-literal-hex",
        "E-consume-verify_auth_challenge_v2", "E-consume-verify_auth_upgrade_v2",
        "E-session-lifecycle", "E-migration-source-crash", "E-migration-wrong-accept",
        "E-federated-screening", "E-approve-pii-disclosure-spliced", "C-opening",
    ):
        case = copy.deepcopy(controls[cid])
        case.update(id=cid[:2] + "bytes-" + cid[2:], expanded_control=cid)
        for call in case["steps"]:
            original = unpack(call["request"], c.data["objects"])
            wrapped = _wrapped_control(call["operation"], original)
            call["request"] = packed(wrapped, c.data["objects"])
        c.data["cases"].append(case)

    # The JSON wrapper is valid even when its bytes are not. Never parse
    # and re-encode them to repair a malformed envelope before verification.
    cred_request = inputs("C-credential")
    for label, raw, reason in (
        ("truncated", b"{", "WIRE_JSON"),
        ("noncanonical", b"{ " + encoded(cred_request["raw_or_env"])[1:], "WIRE_NOT_CANONICAL"),
    ):
        c.add("C-bytes-" + label, step(CRED, {**cred_request, "raw_or_env": {"raw_hex": raw.hex()}}, reason))
    command = inputs("E-federated-screening")
    command["command"]["raw_or_env"] = {"raw_hex": "7b"}
    c.add("E-bytes-truncated-command", step(SCREEN, command, "WIRE_JSON", modules=(M, D)))


def build_suite() -> J:
    c = Corpus()
    for alg in (ML, SLH):
        direct_cases(c, alg)
    for group in (
        credential_cases,
        log_cases,
        freeze_cases,
        large_cases,
        qualification_cases,
        approvals_cases,
        release_cases,
        contract_cases,
        devices_cases,
        mail_cases,
        screening_cases,
        session_cases,
        delegation_cases,
        product_budget_cases,
        journal_cases,
        boundary_cases,
        credential_retry_cases,
        journal_boundary_cases,
        byte_form_cases,
    ):
        group(c)
    return c.data


def serialize(suite: J) -> str:
    """Keep each complete case and each interned object on its own diffable line."""

    def line(value: Any) -> str:
        return encoded(value).decode("utf-8")

    rows = ["{", '  "cases": [']
    rows.append(",\n".join("    " + line(case) for case in suite["cases"]))
    rows.extend(["  ],", '  "objects": {'])
    rows.append(",\n".join("    " + line(k) + ": " + line(v) for k, v in sorted(suite["objects"].items())))
    rows.extend(["  },", '  "suite": ' + line(suite["suite"]) + ",", '  "version": ' + line(suite["version"]), "}"])
    return "\n".join(rows) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    path = ROOT / "vectors" / SUITE_NAME
    if args.write:
        content = serialize(build_suite()).encode()
        assert len(content) <= 15 * 1024 * 1024
        path.write_bytes(content)
    suite = json.loads(path.read_text(encoding="utf-8"))
    assert len({case["id"] for case in suite["cases"]}) == len(suite["cases"])
    for key, value in suite["objects"].items():
        assert key == digest(unpack(value, suite["objects"]))
    failures = []
    for case in suite["cases"]:
        actual = execute_case(case, suite)
        if actual != (case["expected_verdict"], case["expected_refusal"]):
            failures.append((case["id"], actual, case["expected_refusal"]))
    print(f"product-modules-v2: {len(suite['cases'])} cases, {len(failures)} failures, {path.stat().st_size} bytes")
    for row in failures:
        print(row)
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
