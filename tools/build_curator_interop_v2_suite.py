#!/usr/bin/env python3
"""Portable artifact observations, signed producer examples and offline handoff.

Only generation constructs synthetic signers. Expected records come from fixture
metadata, independent input hashes and explicitly declared ledger transitions.
Verification never needs signing keys or a Curator installation.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_product_modules_v2_suite as modules
import seallink_ref as sl
import seallink_verifier as sv

ROOT = Path(os.environ.get("SEALLINK_ROOT", Path(__file__).resolve().parents[1])).resolve()
SUITE_NAME = "curator-interop-v2.json"
HANDOFF = "conformance/joint-interop-v2-evidence.json"
OP = "build_curator_artifact_evidence_v2"
LIMIT = 10 * 1024 * 1024
VERSION = "1.0.0-draft.29"
PAIR = {
    "scheme": "works.relux.curator/dir-tree-sha256",
    "digest": "82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d",
}
TARGET = "3b94482f20c10578d806133b1824239dc4bc604da81bb1728db25132e22d3105"
OTHER = "1a65eb7bacb01557f2bec63292c5111dbd469a7b3ecf4ed05c4fb795f2076bdb"
MAPPING = "seallink-payload-sha256"
TARGET_KEY = "target:" + TARGET + "|*"
DIRECT, TRANSPARENT = "seallink_direct_release", "seallink_transparency"
RELEASE, STRICT, HARD = "release", "notarized-release", "hardened-gatekeeper"
ML, SLH, core = modules.ML, modules.SLH, modules.core
R, N, T = modules.R, modules.N, modules.T
ALL = ["core", R, N, T]
OFF, SPENT, CAUSE, DOWN, ABSENT = modules.OFF, modules.SPENT, modules.CAUSE, modules.DOWN, modules.ABSENT
REVOKED, BROKEN, BAD = modules.REVOKED, modules.BROKEN, modules.BAD
DENY, GAP = "ARTIFACT_POLICY_DENIED", "CONTROLLER_PROOF_UNAVAILABLE"
J = dict[str, Any]
encoded = modules.encoded
JID = core.h("curator-4c")
ACT_KIND = "artifact-review"
NOTICE = "artifact-withdrawal"
CONTRACT = "runner-contract.schema.json#/$defs/CuratorEvidenceV2"


def digest(value: Any) -> str:
    # ASCII member names and integers only. This encoder is independent of the verifier.
    return hashlib.sha256(encoded(value)).hexdigest()


def take(row: J, *keys: str) -> J:
    return {k: row[k] for k in keys}


def packet(raw: J) -> J:
    return modules.packet(raw)


def signed_release(a: core.Actor, **edits: Any) -> J:
    return a.role("release", **{"product": "curator", "version": "14B", "sequence": 1, "artifact": PAIR,
                                 "target_sha256": TARGET, "lifecycle": "eternal", **edits})


def review(a: core.Actor, kind: str = ACT_KIND, **edits: Any) -> J:
    return modules.product(a, kind, **{"target_sha256": TARGET, "claims": ["reproducible", "audited"], **edits})


def requested(raw: J, *acts: J, verification: str = RELEASE, **options: Any) -> J:
    return {"artifact_identity": PAIR, "verification": verification, **raw, "acts": list(acts), **options}


def step(name: str, inputs: J, code: str = "", *, enabled: list[str] = ALL, restart: bool = False,
         byte_form: bool = False, disabled: bool = False, invalid: bool = False, **facts: Any) -> J:
    """A fixture declares the exact refusal, missing proofs, adverse facts and persistence."""
    return dict(name=name, inputs=copy.deepcopy(inputs), code=code, enabled=enabled, restart=restart,
                byte_form=byte_form, disabled=disabled, invalid=invalid, facts=facts)


def tx_info(chain: J, txid: str) -> J:
    tx = chain["txs"][txid]
    return dict(txid=txid, block_height=tx["confirmed_height"], block_hash=tx["block_hash"])


def reference(q: J, issuer: J) -> J:
    env = q["raw_or_env"]
    p = env["payload"]
    return dict(issuer=issuer, release_id=digest(p), content_addr=digest(env), target_sha256=p["target_sha256"])


def observation(q: J) -> J:
    ch = q["chain"]
    blocks = {v: k for k, v in ch["blocks"].items()}
    horizon = q.get("horizon_height", ch["tip_height"])
    evaluation = q.get("eval_height", horizon)
    return dict(**take(ch, "network", "genesis"), timestamp=ch["now"], block_height=horizon,
                block_hash=blocks[horizon], eval_height=evaluation, eval_block_hash=blocks[evaluation])


def peaks(history: list[J], initial: list[str]) -> list[str]:
    """Independent RFC 9162 carry from the signed predecessors in this epoch."""
    stack = list(initial)
    for cp in history:
        seq = cp["seq"]
        sid = digest(core.without(cp, "prev_log_outpoint"))
        leaf = bytes.fromhex(core.tag_hash("seallink-log-ckpt-leaf/1", seq.to_bytes(8, "big") + bytes.fromhex(sid)))
        while seq % 2 == 0:
            leaf = bytes.fromhex(core.tag_hash("seallink-log-ckpt-node/1", bytes.fromhex(stack.pop()) + leaf))
            seq //= 2
        stack.append(leaf.hex())
    return stack


def checkpoints(ch: J, args: J, root: str) -> dict[str, J]:
    ctx = args["log_ctx"]
    history: list[J] = []
    table: dict[str, J] = {}
    tea = args.get("trusted_epoch_anchor")
    initial = tea["checkpoints_peaks"] if tea else []
    for link in [*ctx.get("predecessor_chain", []), ctx["head"]]:
        env = link["checkpoint"]
        p = env["payload"]
        cid = digest(p)
        if history and history[-1]["log_id"] != p["log_id"]:
            history, initial = [], []
        lineage = dict(root_log_id=root, checkpoint_ids=[*table, cid])
        if tea:
            lineage["trusted_epoch_anchor_sha256"] = digest(tea)
        table[cid] = dict(**take(p, "log_id", "seq", "batch_count", "cumulative_entries_count", "batch_root",
                                 "denials_root", "checkpoints_root"), checkpoint_id=cid,
                          checkpoint_state_id=digest(core.without(p, "prev_log_outpoint")),
                          content_addr=digest(env), **tx_info(ch, link["checkpoint_txid"]),
                          checkpoints_peaks=peaks(history, initial), lineage=lineage)
        history.append(p)
    return table


def checked_subject(q: J, ctx: J, head: J, status: J, issuance: J | None = None) -> J:
    proof = status["proof"]
    key = proof["key_str"]
    subject = dict(key=key, status="clear", proof_sha256=digest(proof), status_checkpoint_id=head["checkpoint_id"])
    if issuance:
        subject.update(issuance=issuance, batch_proof_sha256=digest(ctx["batch_proof"]))
    if proof["state"] == "included":
        env = status["record"]
        p = env["payload"]
        restored = p["type"] == "seallink-log-reinstatement/2"
        if not (restored and q.get("allow_reinstatement")):
            subject["status"] = "vetoed" if key.startswith("target:") else "revoked"
        subject.update(record_kind="reinstatement" if restored else "revocation", record_content_addr=digest(env),
                       record_checkpoint_id=status["checkpoint_id"], denial_state_seq=p["state_seq"],
                       record_batch_proof_sha256=digest(status["batch_proof"]))
    return subject


def log_write(args: J, head: J) -> J:
    p = args["log_ctx"]["head"]["checkpoint"]["payload"]
    return {**take(p, "log_id", "role", "actor_id", "denials_root", "checkpoints_root", "terminal"),
            **take(head, "checkpoint_state_id", "block_height", "block_hash", "checkpoints_peaks"),
            "checkpoint_content_addr": head["content_addr"], "checkpoint_txid": head["txid"], "max_seq": head["seq"]}


def spent_event(q: J, arg: J, verified: bool) -> J:
    chain = q["chain"]
    p = arg["raw_or_env"]["payload"]
    seal = p["notary_seal"]
    txid = chain["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"]
    tx = chain["txs"][txid]
    data = dict(subject_kind="notary", subject_id=digest(p), cause=CAUSE if verified else SPENT,
                cause_verified=verified, chain_effective_height=tx["confirmed_height"],
                observed_height=chain["tip_height"], observed_at=chain["now"], spend_txid=txid)
    script = tx["outputs"]["0"]["script_pubkey_hex"]
    if script.startswith("6a05534c4e4b052201"):
        data["cause_commitment"] = script[18:82]
    if verified:
        data["withdrawal_content_addr"] = data["cause_commitment"]
    return data


class ExpectedStore:
    """Only declared transitions enter this small independent expected hash chain."""

    def __init__(self) -> None:
        seed = {"journal_id": JID, **core.COMMON}
        self.witness = {**seed, "active_write_token": 1, "pos": 0,
                        "commitment": core.tag_hash("seallink-journal-init/2", encoded(seed))}
        self.rows: list[J] = []

    def snapshot(self) -> J:
        return dict(witness=dict(self.witness), entries_sha256=digest(self.rows))

    def append(self, kind: str, body: J) -> J:
        w = self.witness
        row = dict(type="seallink-journal-entry/2", journal_id=JID, pos=w["pos"] + 1,
                   prev_commitment=w["commitment"], kind=kind, body=body)
        w.update(pos=row["pos"], commitment=core.step_commitment(w["commitment"], row))
        self.rows.append(row)
        return row


class Expectation:
    """Assemble independent expected observations. Fixture authors specify all adverse decisions."""

    def __init__(self, data: J) -> None:
        self.data = data
        self.q = q = data["inputs"]
        self.f = data["facts"]
        self.rows: dict[tuple[str, ...], J] = {}
        self.heads: dict[str, J] = {}
        self.point = observation(q)
        self.release: J = {}
        self.acts: list[J] = []
        self.issues: list[J] = []
        self.diagnostics: J = {}
        self.ref: J = {}
        self.site: J = {}

    def checked_log(self, packet: J, role: str, root: str, veto: bool = False, unavailable: bool = False) -> J:
        q = self.q
        ctx = packet["log_ctx"]
        table = checkpoints(q["chain"], packet, root)
        head = list(table.values())[-1]
        lid = head["log_id"]
        actor = ctx["head"]["checkpoint"]["payload"]["actor_id"]
        row = self.rows.setdefault((actor, role, lid), dict(
            authority_actor_id=actor, role=role, log_id=lid, name=packet["name"], head=head,
            lineage=head["lineage"], subjects=[], fresh=True, coverage=[]))
        self.heads[lid] = log_write(packet, head)
        issued = None if veto else table[ctx["issuance_checkpoint_id"]]
        if unavailable:
            row["fresh"] = False
            subject = dict(key=TARGET_KEY, status="unavailable")
            if issued:
                prefix = "act:" if role == "notary" else "rel:"
                subject.update(key=prefix + digest(packet["raw_or_env"]["payload"]) + "|*", issuance=issued,
                               batch_proof_sha256=digest(ctx["batch_proof"]))
                if "status" in ctx and "target_status" not in ctx:
                    # The item's own proof remains valid. The issuer-local target check is incomplete.
                    subject = checked_subject(q, ctx, head, ctx["status"], issued)
                    row["coverage"] = sorted(set(row["coverage"] + [prefix[:-1]]))
        else:
            status = packet["statuses"][TARGET_KEY] if veto else ctx["status"]
            subject = checked_subject(q, ctx, head, status, issued)
            prefix = subject["key"].split(":")[0]
            row["coverage"] = sorted(set(row["coverage"] + [prefix]))
        # Item and target have distinct proofs. The same signed head can also
        # supply the target through a second review or a configured veto packet.
        subjects = {s["key"]: s for s in row["subjects"]}
        if not veto and role == "notary" and packet["raw_or_env"]["payload"]["act_kind"] == ACT_KIND:
            if "target_status" in ctx:
                subjects[TARGET_KEY] = checked_subject(q, ctx, head, ctx["target_status"])
                row["coverage"] = sorted(set(row["coverage"] + ["target"]))
            else:
                subjects.setdefault(TARGET_KEY, dict(key=TARGET_KEY, status="unavailable"))
        if subject["status"] != "unavailable" or subject["key"] not in subjects:
            subjects[subject["key"]] = subject
        row["subjects"] = [subjects[key] for key in sorted(subjects)]
        return dict(kind="log", head=head, subject=subject)

    def publication(self) -> None:
        q, f = self.q, self.f
        env = q["raw_or_env"]
        p = env["payload"]
        issue = f.get("release_issue")
        if issue:
            row = dict(subject_kind="release", logical_id=digest(p), reason=issue)
            if f.get("publisher_veto"):
                row["key"] = TARGET_KEY
            self.issues.append(row)
            if not f.get("release_bound"):
                return
        self.ref = reference(q, dict(name=q["name"], **take(p, "actor_id", "controller_epoch", "role_policy_sha256")))
        tracked = p["lifecycle"] == "log_tracked"
        if tracked:
            root = q.get("expected_log_id") or q["trusted_epoch_anchor"]["root_log_id"]
            log = self.checked_log(q, "release", root, unavailable=issue == DOWN)
            self.site.update(release_checkpoint=log["subject"]["issuance"], publisher_head=log["head"])
            height = self.site["release_checkpoint"]["block_height"]
        else:
            anchor = tx_info(q["chain"], q["anchor_txid"])
            self.site.update(release_anchor={**anchor, "seal_opcode": "0x09"})
            height = anchor["block_height"]
        self.diagnostics["release"] = dict(self.ref, issuance_height=height)

    def act(self, oid: str, a: J) -> None:
        f, q = self.f, self.q
        p = a["raw_or_env"]["payload"]
        issue = f.get("act_issues", {}).get(oid)
        if issue:
            self.issues.append(dict(subject_kind="act", logical_id=oid, reason=issue))
            if oid not in f.get("states", {}):
                return
        status = f.get("states", {}).get(oid, "none")
        row = dict(act_id=oid, content_addr=digest(a["raw_or_env"]), notary_actor_id=p["actor_id"],
                   notary_controller_epoch=p["controller_epoch"], notary_name=a["name"],
                   **take(p, "role_policy_sha256", "target_sha256", "act_kind", "claims", "lifecycle"),
                   withdrawal_status=status, cause_verified=status == "revoked_for_cause")
        if "withdrawn_act_id" in p:
            row.update(withdrawn_act_id=p["withdrawn_act_id"], prior_content_addr=digest(a["prior_act"]))
        if p["lifecycle"] == "log_tracked":
            proof = self.checked_log(a, "notary", q["log_pins"][p["actor_id"]], unavailable=status == "unavailable")
            cp = proof["subject"]["issuance"]
            row["anchor"] = dict(opcode="0x14", **take(cp, "txid", "block_height", "block_hash", "log_id", "checkpoint_id"),
                                 checkpoint_content_addr=cp["content_addr"], batch_proof_sha256=proof["subject"]["batch_proof_sha256"])
        else:
            row["anchor"] = dict(opcode="0x04", **tx_info(q["chain"], a["anchor_txid"]))
            proof = dict(kind="eternal")
            if p["lifecycle"] == "revocable":
                proof = dict(kind="seal", seal=take(p["notary_seal"], "txid", "vout"))
                if status in ("seal_spent", "revoked_for_cause"):
                    event = spent_event(q, a, row["cause_verified"])
                    proof.update(effective_height=event["chain_effective_height"], spend_txid=event["spend_txid"])
                    for k in ("cause_commitment", "withdrawal_content_addr"):
                        if k in event:
                            proof[k] = event[k]
        row["status_proof"] = dict(kind="unavailable", reason=DOWN) if status == "unavailable" else proof
        self.acts.append(row)

    def collect(self) -> J:
        q, f, code = self.q, self.f, self.data["code"]
        if f.get("bare"):
            return {}
        self.publication()
        acts = {digest(a["raw_or_env"]["payload"]): a for a in q.get("acts", [])}
        # These fixtures name the complete, independently constructed proof
        # for the expected observation. A linked prior alone adds only a log.
        priors = {logical(a): a for a in f.get("priors", [])}
        for oid, a in sorted(acts.items()):
            self.act(oid, priors.get(oid, a))
        for prior in priors.values():
            actor = prior["raw_or_env"]["payload"]["actor_id"]
            self.checked_log(prior, "notary", q["log_pins"][actor], unavailable="status" not in prior["log_ctx"])
        for spec in sorted(q.get("required_veto_authorities", []), key=lambda s: (s["authority_actor_id"], s["log_id"])):
            lid = spec["log_id"]
            issue = f.get("veto_issues", {}).get(lid)
            if issue:
                self.issues.append(dict(subject_kind="veto", log_id=lid, authority_actor_id=spec["authority_actor_id"],
                                        key=TARGET_KEY, reason=issue))
                if issue != DENY:
                    self.diagnostics["veto_coverage"] = "incomplete"
                    if lid not in f.get("veto_bound", []):
                        continue
            self.checked_log(q["veto_evidence"][lid], "notary", lid, veto=True, unavailable=issue == DOWN)
        breaks = f.get("breaks", [])
        main = dict(observation_point=self.point, presented_acts=self.acts, break_status="none")
        if breaks:
            main.update(break_details=sorted(breaks, key=lambda b: tuple(b.get(k, "") for k in (
                "subject_kind", "logical_id", "actor_id", "role", "role_policy_sha256"))),
                break_status="compromised_at_cutoff" if any(b["assessment"] == "compromised_at_cutoff" for b in breaks) else "unavailable")
        rows = [self.rows[k] for k in sorted(self.rows)]
        if code:
            if f.get("composite"):
                self.issues.append(dict(subject_kind="composite", reason=f["composite"]))
            if rows:
                self.diagnostics["per_authority_status"] = rows
            if f.get("log_failures"):
                self.diagnostics["log_failures"] = f["log_failures"]
            assert self.issues, self.data["name"]
            return dict(diagnostics=dict(**self.diagnostics, **main, issues=self.issues, reason=code))
        pub = q["raw_or_env"]["payload"]
        coverage = "presented_only" if self.acts else "none"
        tracked = pub["lifecycle"] == "log_tracked"
        if tracked:
            self.site["per_authority_status"] = rows
            if q.get("required_veto_authorities"):
                coverage = "complete"
        return dict(evidence=dict(**self.ref, **main, **self.site, **take(pub, "product", "version", "sequence"),
                                  subject_mapping_version=MAPPING, evidence_mode=TRANSPARENT if tracked else DIRECT,
                                  artifact_identity=pub["artifact"], veto_coverage=coverage))

    def result(self, store: ExpectedStore) -> J:
        f, code = self.f, self.data["code"]
        facts = self.collect()
        changes = list(f.get("writes", []))
        if not code and not f.get("historical"):
            old = [r["body"] for r in store.rows if r["kind"] == modules.LOG]
            changes.extend((modules.LOG, body) for body in self.heads.values() if body not in old)
        writes = [store.append(kind, body) for kind, body in changes]
        result = dict(operation=OP, verdict="REFUSE" if code else "ADMIT", **facts, journal_writes=writes)
        if code:
            result["refusal_code"] = code
        return result



@lru_cache(maxsize=1)
def signed_paths() -> tuple[tuple[str, ...], ...]:
    """Discover raw alternatives through schema references, arrays and keyed maps."""
    defs = json.loads((ROOT / "schemas/runner-contract.schema.json").read_bytes())["$defs"]

    def walk(node: Any, path: tuple[str, ...] = ()):
        if not isinstance(node, dict):
            return
        ref = node.get("$ref", "")
        if ref == "#/$defs/RawSignedEnvelopeV2":
            yield path
        elif ref.startswith("#/$defs/"):
            yield from walk(defs[ref.split("/")[-1]], path)
        for branch in node.get("oneOf", []):
            yield from walk(branch, path)
        for key, child in node.get("properties", {}).items():
            yield from walk(child, (*path, key))
        yield from walk(node.get("items"), (*path, "[]"))
        yield from walk(node.get("additionalProperties"), (*path, "*"))

    return tuple(sorted(set(walk(defs["CuratorEvidenceV2Inputs"]))))


def path_name(path: tuple[str, ...]) -> str:
    return ".".join(path).replace(".[]", "[]")


def signed_fields(inputs: J):
    """Only these paths can contain an envelope wrapper. Leave extension data intact."""
    def visit(node: Any, path: tuple[str, ...]):
        part, rest = path[0], path[1:]
        if part == "[]":
            for item in node:
                yield from visit(item, rest)
        elif part == "*":
            for key in sorted(node):
                yield from visit(node[key], rest)
        elif part in node:
            if rest:
                yield from visit(node[part], rest)
            else:
                yield node, part

    for path in signed_paths():
        for parent, key in visit(inputs, path):
            yield parent, key, path_name(path)


def byte_form(inputs: J) -> J:
    out = copy.deepcopy(inputs)
    for parent, key, _ in signed_fields(out):
        if "payload" in parent[key]:
            parent[key] = {"raw_hex": encoded(parent[key]).hex()}
    return out


def dispatch(inputs: J, unwrap: bool = False) -> J:
    args = copy.deepcopy(inputs)
    for parent, key, _ in signed_fields(args):
        obj = parent[key]
        if "raw_hex" in obj:
            if (set(obj) != {"raw_hex"} or not isinstance(obj["raw_hex"], str)
                    or re.fullmatch(r"(?:[0-9a-f]{2})*", obj["raw_hex"]) is None):
                raise ValueError("invalid signed byte wrapper")
            raw = bytes.fromhex(obj["raw_hex"])
            parent[key] = json.loads(raw) if unwrap else raw
    args["chain"] = sv.ChainView(args["chain"])
    return args


class Corpus:
    def __init__(self) -> None:
        self.objects: J = {}
        self.cases: list[J] = []

    def add(self, cid: str, *steps: J) -> None:
        store = ExpectedStore()
        case = {"id": cid, "steps": []}
        for i, call in enumerate(steps):
            if i and call["enabled"] != steps[i - 1]["enabled"]:
                call["restart"] = True
            q = call["inputs"]
            request = dict(operation=OP, enabled_modules=call["enabled"],
                           inputs=byte_form(q) if call["byte_form"] else q,
                           journal_v2=dict(witness=dict(store.witness), entries=list(store.rows),
                                           write_token=1, store_commitment=store.witness["commitment"]))
            before = store.snapshot()
            result = Expectation(call).result(store)
            entry = dict(id=call["name"], request=modules.packed(request, self.objects),
                         expect=modules.packed(dict(result=result, before=before, after=store.snapshot()), self.objects))
            for flag in ("restart", "disabled", "invalid", "byte_form"):
                if call[flag]:
                    entry[flag] = True
            case["steps"].append(entry)
        case.update(expected_verdict="REFUSE" if steps[-1]["code"] else "PASS", expected_refusal=steps[-1]["code"])
        self.cases.append(case)


def wrong_context(a: core.Actor, env: J, domain: str) -> J:
    import seallink_pqc as pqc

    alg = env["policy"]["alg"]
    role = env["payload"]["type"][9:-2]
    policy, secret = modules.cv.key(alg, a.name + "/" + role)
    assert policy == env["policy"]
    sig = pqc.sign(alg, secret, sl.signing_digest_v2(env["payload"]), (domain + ":" + alg).encode())
    return {**env, "sigs": [dict(i=0, sig=sl.base64url_nopad(sig))]}


def logical(arg: J) -> str:
    return digest(arg["raw_or_env"]["payload"])


def direct_cases(c: Corpus, alg: str) -> None:
    a, b = core.Actor(alg, "curator-publisher"), core.Actor(alg, "notary-a")
    ch = modules.snapshot(a, b)
    core.create_seal(ch, "notary")
    env = signed_release(a)
    pub = modules.direct(a, env, chain=ch)
    first = packet(modules.direct(b, review(b, evidence_sha256=core.h("report"), statement="Reviewed build"),
                                  chain=ch))
    active = packet(modules.direct(b, review(b, lifecycle="revocable", notary_seal=core.seal("notary")), chain=ch))
    other = packet(modules.direct(b, review(b, target_sha256=OTHER), chain=ch))
    solo, pair = requested(pub), requested(pub, first, active, verification=STRICT)
    # The observer and the two strict paths select their own operation before projecting evidence.
    c.add("A1-" + alg + "-package", step("published", solo, enabled=["core", R]),
          step("reviewed", pair, enabled=["core", R, N]),
          step("restart-reversed", dict(pair, acts=[active, first]), restart=True))
    c.add("A1-" + alg + "-unrelated", step("different-target", requested(pub, other), DENY,
                                          act_issues={logical(other): DENY}))
    if alg != ML:
        return
    c.add("A1-byte-pair", step("direct", pair, byte_form=True))
    c.add("A1-registered-params", step("pair-only", dict(solo, artifact_identity=dict(PAIR, params={"dir": "bin"}))))
    for label, identity in (
        ("sha512-local", dict(scheme="works.relux.curator/dir-tree-sha512", digest="a" * 128)),
        ("short", dict(PAIR, digest="0" * 63)), ("params", dict(PAIR, params={"filename": "unknown"})),
        ("unregistered", dict(PAIR, scheme="unknown"))):
        c.add("A1-" + label, step("invalid", dict(solo, artifact_identity=identity), "WIRE_MEMBER",
                                  invalid=True, bare=True))
    c.add("A1-mismatch", step("local-pair", dict(solo, artifact_identity=dict(PAIR, digest=core.h("other"))),
                              DENY, bare=True))
    c.add("A1-inconsistent", step("signed-target", requested(modules.direct(a, signed_release(a, target_sha256=OTHER),
                                                                         chain=ch)), DENY, bare=True))
    # Change only the signature context, keeping a well-shaped key and the exact payload.
    for domain in ("seallink-v1", "curator-v2"):
        c.add("A1-domain-" + domain,
              step("publisher", dict(solo, raw_or_env=wrong_context(a, env, domain)), "WIRE_SIGNATURE", bare=True),
              step("reviewer", requested(pub, dict(first, raw_or_env=wrong_context(b, first["raw_or_env"], domain))),
                   "WIRE_SIGNATURE", act_issues={logical(first): "WIRE_SIGNATURE"}))
    c.add("A1-noncanonical", step("wire", dict(solo, raw_or_env={"raw_hex": (encoded(env) + b" ").hex()}),
                                  "WIRE_JSON", bare=True))
    for label, args, enabled, disabled in (
        ("profile", solo, ["core"], True), ("release", solo, ["core"], False),
        ("observer", requested(pub, first), ["core", R], False),
        ("strict", pair, ["core", R], False), ("hard", dict(pair, verification=HARD), ["core", R, N], False)):
        c.add("A2-disabled-" + label, step("gate", args, OFF, enabled=enabled, disabled=disabled, bare=True))
    c.add("A2-unknown-operation", step("invalid", dict(solo, verification="local-policy"), "WIRE_MEMBER",
                                       invalid=True, bare=True))
    c.add("A2-legacy-release", step("wire-only", dict(solo, raw_or_env=a.sign("release", core.without(
        env["payload"], "lifecycle"))), "WIRE_MEMBER", release_issue="WIRE_MEMBER"))
    c.add("A2-legacy-act", step("wire-only", requested(pub, packet(modules.direct(b, b.role("notary",
        target_sha256=TARGET), chain=ch))), "WIRE_MEMBER",
        act_issues={digest(b.role("notary", target_sha256=TARGET)["payload"]): "WIRE_MEMBER"}))
    c.add("A2-no-acts", step("publication", solo),
          step("strict", dict(solo, verification=STRICT), "NOTARY_REQUIRED", composite="NOTARY_REQUIRED"))
    c.add("A2-direct-hardened", step("strict", dict(pair, verification=HARD), DENY, composite=DENY))
    c.add("A2-height", step("backwards", dict(pair, horizon_height=104, eval_height=105),
                             "WIRE_INTEGER", bare=True))
    c.add("A4-duplicates", step("exact", requested(pub, first, first)),
          step("conflict", requested(pub, first, dict(first, anchor_txid=active["anchor_txid"])),
               "WIRE_CONSTRAINT", bare=True))



def subset_cases(c: Corpus) -> None:
    a, b = modules.Threshold("publisher-group", role="release"), modules.Threshold("notary-group")
    ch = modules.snapshot(a, b)
    core.create_seal(ch, "notary")
    env, act = signed_release(a), review(b, lifecycle="revocable", notary_seal=core.seal("notary"))
    pub = modules.direct(a, env, chain=ch)
    arg = modules.direct(b, act, chain=ch)
    alt_pub, alt_act = [sl.sign_v2_envelope(msg["payload"], who.policy, {i: who.signers[i] for i in (0, 2)})
                        for who, msg in ((a, env), (b, act))]
    alt = packet(modules.direct(b, alt_act, chain=ch))
    q = requested(pub, packet(arg), verification=STRICT)
    # A signature subset has a separate anchor, even when the logical ID is identical.
    c.add("A3-subsets", step("signed-01", q), step("signed-02", requested(
        modules.direct(a, alt_pub, chain=ch), alt, verification=STRICT)))
    for label, publisher, candidate in (
        ("subset", {**pub, "raw_or_env": alt_pub}, {**packet(arg), "raw_or_env": alt_act}),
        ("payload", modules.direct(a, env, chain=ch, addr=digest(env["payload"])),
         packet(modules.direct(b, act, chain=ch, addr=digest(act["payload"]))))):
        c.add("A3-release-" + label, step("unanchored", requested(publisher), ABSENT, release_issue=ABSENT))
        c.add("A3-review-" + label, step("unanchored", requested(pub, candidate), ABSENT,
                                         act_issues={logical(arg): ABSENT}))
    c.add("A3-conflicting-subsets", step("one-id", requested(pub, packet(arg), alt), "WIRE_CONSTRAINT", bare=True))
    # Two valid threshold subsets still conflict when one is presented indirectly by a notice.
    notice = packet(modules.direct(b, review(b, NOTICE, withdrawn_act_id=logical(arg)), chain=ch))
    linked = dict(notice, prior_act=alt_act, prior_proof=core.without(alt, "raw_or_env"))
    c.add("A3-notice-subsets", step("same", requested(pub, linked, alt)), step("different",
          requested(pub, linked, packet(arg)), "WIRE_CONSTRAINT", act_issues={logical(notice): "WIRE_CONSTRAINT"}))
    c.add("A3-shallow", step("at-floor", dict(q, min_depth=8)),
          step("shallow", requested(modules.direct(a, env, height=110, chain=ch), min_depth=2),
               modules.SHALLOW, release_issue=modules.SHALLOW))
    other = packet(modules.direct(b, review(b, claims=["unrelated"]), chain=ch))
    closed = modules.withdraw(arg, b, "notary")
    pub = dict(pub, chain=closed["chain"])
    oid = logical(arg)
    known = dict(states={oid: "revoked_for_cause"}, act_issues={oid: CAUSE})
    c.add("A3-closure-subsets", step("initial", requested(pub, packet(closed), verification=STRICT), CAUSE,
                                   writes=[(modules.ITEM, spent_event(pub, closed, True))], **known),
          step("other-subset", requested(pub, alt, verification=STRICT), CAUSE, restart=True, **known),
          step("independent", requested(pub, other, verification=STRICT)))

    # Logical revocation covers both signer subsets. It cannot authenticate a notice's
    # separate assertion about which exact subset was issued or who issued it.
    swapped = dict(linked, prior_proof=core.without(packet(arg), "raw_or_env"))
    gap = dict(linked, prior_proof=damaged(linked["prior_proof"]))
    c.add("A3-linked-after-closure",
          step("fresh-wrong-subset", requested(pub, swapped), ABSENT, act_issues={logical(notice): ABSENT}),
          step("record-cause", requested(pub, packet(closed), verification=STRICT), CAUSE,
               writes=[(modules.ITEM, spent_event(pub, closed, True))], **known),
          step("wrong-subset", requested(pub, swapped), ABSENT, restart=True, byte_form=True,
               act_issues={logical(notice): ABSENT}),
          step("missing-lineage", requested(pub, gap), GAP, restart=True,
               breaks=[missing(oid, "prior")], act_issues={logical(notice): GAP}),
          step("linked-notice", requested(pub, linked), restart=True),
          step("still-closed", requested(pub, alt, verification=STRICT), CAUSE, restart=True, **known))


def spend_cases(c: Corpus) -> None:
    a, b, d = [core.Actor(ML, k) for k in ("curator-publisher", "notary-a", "notary-b")]
    ch = modules.snapshot(a, b, d)
    core.create_seal(ch, "notary")
    pub = modules.direct(a, signed_release(a), chain=ch)
    original = modules.direct(b, review(b, lifecycle="revocable", notary_seal=core.seal("notary")), chain=ch)
    oid = logical(original)
    first = packet(original)
    active = packet(modules.direct(d, review(d), chain=ch))
    unrelated = modules.direct(b, review(b, target_sha256=OTHER), chain=ch)
    linked = packet(modules.direct(b, review(b, NOTICE, withdrawn_act_id=oid), chain=ch))
    notice = dict(linked, prior_act=first["raw_or_env"], prior_proof=core.without(first, "raw_or_env"))
    standalone = packet(modules.direct(b, review(b, NOTICE), chain=ch))
    # Signed notices have their own identity. The signed prior alone does not prove issuance.
    c.add("C1-prior-unanchored", step("no-proof", requested(pub, core.without(notice, "prior_proof")),
                                       "NOTARY_REQUIRED", act_issues={logical(notice): "NOTARY_REQUIRED"}))
    c.add("C1-notice", step("linked", requested(pub, notice, first), byte_form=True),
          step("presented-prior", requested(pub, first, core.without(notice, "prior_proof")), restart=True),
          step("without-reference", requested(pub, standalone)))
    c.add("C1-not-a-review", step("strict", requested(pub, notice, verification=STRICT), DENY, composite=DENY))
    for label, prior in (("issuer", active), ("target", packet(unrelated)), ("missing", None)):
        candidate = dict(notice, prior_act=prior["raw_or_env"], prior_proof=core.without(prior, "raw_or_env")) if prior else linked
        c.add("C1-wrong-" + label, step("notice", requested(pub, candidate), "NOTARY_REQUIRED",
                                       act_issues={logical(notice): "NOTARY_REQUIRED"}))
    plain = modules.withdraw(original, b, "notary", plain=True)
    cause = modules.withdraw(original, b, "notary")
    without_cause = core.without(packet(cause), "withdrawal_doc")
    for label, spend in (("plain", plain), ("pending", cause)):
        query = requested(dict(pub, chain=spend["chain"]), without_cause, verification=STRICT)
        fact = spent_event(query, without_cause, False)
        negative = dict(states={oid: "seal_spent"}, act_issues={oid: SPENT})
        c.add("C2-" + label, step("spend", query, SPENT, writes=[(modules.ITEM, fact)], **negative),
              step("restart", query, SPENT, restart=True, **negative))
    closed = dict(pub, chain=cause["chain"])
    verified, pending = [spent_event(closed, cause, flag) for flag in (True, False)]
    early = requested(closed, first, verification=STRICT, eval_height=108)
    mismatch = dict(without_cause, withdrawal_doc=modules.withdraw(original, b, "notary", withdrawn_id=logical(active))["withdrawal_doc"])
    bad = requested(closed, mismatch)
    bogus = dict(states={oid: "seal_spent"}, act_issues={oid: BAD})
    c.add("C2-wrong-cause", step("reject", bad, BAD, byte_form=True, writes=[(modules.ITEM, pending)], **bogus),
          step("repeat", bad, BAD, restart=True, **bogus))
    proven = requested(closed, packet(cause), active, verification=STRICT)
    known = dict(states={oid: "revoked_for_cause"}, act_issues={oid: CAUSE})
    c.add("C2-upgrade", step("pending", requested(closed, first, verification=STRICT), SPENT,
                             writes=[(modules.ITEM, pending)], **negative),
          step("mismatch", bad, BAD, restart=True, **bogus),
          step("authenticated", proven, CAUSE, restart=True, writes=[(modules.ITEM, verified)], **known),
          step("no-downgrade", requested(closed, active, first, verification=STRICT), CAUSE, restart=True, **known),
          step("at-spend", requested(closed, first, verification=STRICT, eval_height=109), CAUSE,
               historical=True, restart=True, **known),
          step("historical", early, historical=True), step("retry", proven, CAUSE, **known))
    # Independent spend evidence survives a missing controller proof, even if that packet is presented first.
    unavailable = damaged(active)
    partial = dict(states=known["states"], act_issues={oid: CAUSE, logical(active): GAP},
                   breaks=[missing(logical(active), "act")])
    c.add("D3-withdrawal-and-gap",
          step("missing-first", requested(closed, unavailable, packet(cause), verification=STRICT),
               CAUSE, writes=[(modules.ITEM, verified)], **partial),
          step("opposite-order", requested(closed, packet(cause), unavailable, verification=STRICT),
               CAUSE, restart=True, **partial))
    # A mismatched cause after a verified withdrawal is still invalid. The known cause survives.
    c.add("C2-post-upgrade", step("verified", proven, CAUSE, writes=[(modules.ITEM, verified)], **known),
          step("wrong-document", bad, BAD, restart=True, states=known["states"], act_issues={oid: BAD}),
          step("reopen", proven, CAUSE, restart=True, **known))
    c.add("C2-adverse-observation",
          step("notice-and-spend", requested(closed, dict(notice, prior_proof=core.without(packet(cause), "raw_or_env")),
                                             packet(cause)), byte_form=True, writes=[(modules.ITEM, verified)], **known),
          step("published", requested(closed, active, first), restart=True, **known),
          step("disabled-after-restart", proven, OFF, enabled=["core", R], restart=True, bare=True),
          step("strict", proven, CAUSE, restart=True, **known))
    # A missing seal only suspends the assertion. No cause or permanent closure can be inferred.
    no_coin = copy.deepcopy(pub)
    del no_coin["chain"]["txs"][core.seal("notary")["txid"]]
    gap = dict(states={oid: "unavailable"}, act_issues={oid: DOWN})
    c.add("C2-incomplete", step("observer", requested(no_coin, first), **gap),
          step("strict", requested(no_coin, first, verification=STRICT), DOWN, **gap),
          step("resolve", requested(pub, first, verification=STRICT), restart=True))



def tracked_release(log: modules.Log, **edits: Any) -> J:
    return signed_release(log.actor, lifecycle="log_tracked", log_id=log.lid, **edits)


def tracked_act(log: modules.Log, **edits: Any) -> J:
    return review(log.actor, lifecycle="log_tracked", log_id=log.lid, **edits)


def log_cases(c: Corpus) -> None:
    a, b, d = [core.Actor(ML, k) for k in ("curator-publisher", "notary-a", "notary-b")]
    ch = modules.snapshot(a, b, d)
    pub = modules.Log(a, "release", chain=ch)
    x, y = modules.Log(b, chain=ch), modules.Log(d, chain=ch)
    release = tracked_release(pub)
    # The history sizes are 0 and 1. Actual /2 sequence numbers are 1 and 2, and the cumulative size stays 2.
    pub.cp(103, issued=(release, tracked_release(pub, version="14A", sequence=2)))
    start = requested(pub.item(release))
    pub.cp(107)
    c.add("B1-batch-2-to-0", step("two", start), step("heartbeat", requested(pub.item(release)), restart=True))
    # The signed sequence starts at one, even though its initial history has zero leaves.
    zero = modules.Log(a, "release")
    zero.cp(103, issued=(release,), seq=0)
    c.add("B1-zero-sequence", step("zero", requested(zero.item(release)), "WIRE_MEMBER", invalid=True,
                                    release_issue="WIRE_MEMBER"))
    first, second = tracked_act(x), tracked_act(y)
    x.cp(104, issued=(first,))
    x.cp(106)
    y.cp(105, issued=(second,))
    pins = {b.actor: x.root, d.actor: y.root}
    ax, ay = packet(x.item(first)), packet(y.item(second))
    specs = [modules.veto_spec(log) for log in (x, y)]
    veto = {log.root: modules.veto_packet(log, [TARGET_KEY]) for log in (x, y)}
    policy = dict(log_pins=pins, required_veto_authorities=specs, veto_evidence=veto)
    complete = requested(pub.item(release), ax, ay, verification=HARD, **policy)
    c.add("B1-hardened", step("three-heads", complete),
          step("reverse", dict(complete, acts=[ay, ax], required_veto_authorities=specs[::-1]),
               restart=True, byte_form=True))
    ordinary = dict(complete, verification=STRICT, required_veto_authorities=[])
    c.add("B1-no-required", step("strict", ordinary), step("hard", dict(ordinary, verification=HARD),
                                                           DENY, composite=DENY))
    c.add("B1-disabled", step("no-tracking", complete, OFF, enabled=["core", R, N], bare=True),
          step("no-reviews", complete, OFF, enabled=["core", R, T], bare=True),
          step("publisher", requested(pub.item(release)), OFF, enabled=["core", R], bare=True))
    direct = modules.direct(a, signed_release(a), chain=ch)
    c.add("B1-auxiliary", step("veto-only", requested(direct, **policy)),
          step("tracked-act", requested(direct, ax, **policy), restart=True, byte_form=True),
          step("disabled", requested(direct, ax, log_pins=pins), OFF, enabled=["core", R, N], restart=True, bare=True))
    c.add("B1-auxiliary-disabled", step("veto", requested(direct, **policy), OFF, enabled=["core", R], bare=True))
    # A missing slot cannot be discharged by another authority, key, log or a stale checkpoint.
    one = dict(complete, acts=[ax])
    c.add("B2-required-nonreviewer", step("two-authorities", one, byte_form=True))
    short = dict(veto, **{y.root: dict(veto[y.root], statuses={})})
    substituted = dict(veto, **{y.root: veto[x.root]})
    wrong_key = dict(veto, **{y.root: dict(veto[y.root], statuses={TARGET_KEY: y.proof("act:" + logical(ay) + "|*")})})
    for label, changes, bound in (
        ("omitted", dict(veto_evidence={x.root: veto[x.root]}), False),
        ("proof", dict(veto_evidence=short), True),
        ("substituted-log", dict(veto_evidence=substituted), False),
        ("substituted-key", dict(veto_evidence=wrong_key), True),
        ("substituted-actor", dict(required_veto_authorities=[dict(specs[1], authority_actor_id=b.actor)]), False),
        ("stale", dict(required_veto_authorities=[specs[0], dict(specs[1], max_staleness_blocks=4)]), True)):
        c.add("B1-" + label, step("incomplete", dict(one, **changes), DOWN, veto_issues={y.root: DOWN},
                                  veto_bound=[y.root] if bound else []))
    c.add("B1-duplicate-authority", step("duplicate", dict(one, required_veto_authorities=[specs[0]] * 2),
                                         "WIRE_CONSTRAINT", bare=True))
    c.add("B2-publisher-role", step("wrong-role", dict(one, required_veto_authorities=[modules.veto_spec(pub)]),
                                    "WIRE_MEMBER", invalid=True, bare=True))
    # Authenticating an SMT absence does not issue the release. A head cannot select its own local pin.
    ctx = complete["log_ctx"]
    for label, changes, code in (
        ("no-batch", {"log_ctx": core.without(ctx, "batch_proof")}, ABSENT),
        ("no-root", {}, ABSENT), ("no-head", {"log_ctx": None}, DOWN),
        ("no-link", {"log_ctx": dict(ctx, predecessor_chain=[])}, BAD)):
        q = requested(pub.item(release))
        if label == "no-root":
            del q["expected_log_id"]
        elif label == "no-head":
            del q["log_ctx"]
        else:
            q.update(changes)
        c.add("B3-" + label, step("proof", q, code, release_issue=code))
    c.add("B3-tea", step("observed-pin", requested(pub.item(release), trusted_epoch_anchor=pub.tea())),
          step("wrong-pin", requested(pub.item(release), trusted_epoch_anchor=dict(pub.tea(), seq=2)), BAD,
               release_issue=BAD))
    no_current = dict(ax, log_ctx=core.without(ax["log_ctx"], "status"))
    c.add("B3-act-status-gap", step("known-issuance", requested(pub.item(release), no_current, log_pins=pins),
                                     act_issues={logical(ax): DOWN}, states={logical(ax): "unavailable"}))
    # An authenticated item proof cannot fill an omitted issuer-local target slot.
    item_only = dict(ax, log_ctx=core.without(ax["log_ctx"], "target_status"))
    c.add("B3-act-target-gap", step("observer", requested(pub.item(release), item_only, log_pins=pins),
                                      act_issues={logical(ax): DOWN}, states={logical(ax): "unavailable"}),
          step("strict", requested(pub.item(release), item_only, log_pins=pins, verification=STRICT), DOWN,
               restart=True, act_issues={logical(ax): DOWN}, states={logical(ax): "unavailable"}))
    for slot in ("status", "target_status"):
        c.add(f"B3-publisher-{slot.replace('_', '-')}-gap", step("bound", dict(requested(pub.item(release)),
              log_ctx=core.without(ctx, slot)), DOWN, release_issue=DOWN, release_bound=True))
    # A missing controller proof for a required authority cannot be reported as a missing SMT proof.
    broken_packet = dict(veto, **{y.root: damaged(veto[y.root])})
    failed = y.prefix[0]["checkpoint"]
    c.add("D3-veto-controller", step("unresolved", dict(one, veto_evidence=broken_packet), GAP,
          breaks=[missing(digest(failed["payload"]), "checkpoint")], veto_issues={y.root: GAP},
          composite=DOWN), step("complete", one, restart=True))
    deny = y.denial(TARGET_KEY)
    y.cp(108, records=(deny,))
    selected = {**veto, y.root: modules.veto_packet(y, [TARGET_KEY], deny)}
    adverse = dict(one, chain=ch, veto_evidence=selected)
    c.add("B2-absent-veto", step("other-authority", adverse, DENY, veto_issues={y.root: DENY}, byte_form=True))
    c.add("B2-veto-before-gap", step("independent", dict(adverse, veto_evidence={y.root: selected[y.root]}),
                                     DENY, veto_issues={x.root: DOWN, y.root: DENY}))
    # A publisher-local target refusal affects publication, never the count of independent notary sources.
    blocked = pub.denial(TARGET_KEY)
    pub.cp(109, records=(blocked,))
    c.add("B2-publisher-veto", step("target", requested(pub.item(release, target=blocked)), DENY,
                                    release_issue=DENY, publisher_veto=True, release_bound=True, byte_form=True))


def local_veto_cases(c: Corpus) -> None:
    # Vary only the act status at each head. A local veto must be decisive
    # without an extra configured packet, which cannot count the same key twice.
    for blocked in (False, True):
        a, b = [core.Actor(ML, k) for k in ("curator-publisher", "notary-a")]
        ch = modules.snapshot(a, b)
        pub, log = modules.Log(a, "release", chain=ch), modules.Log(b, chain=ch)
        env = tracked_release(pub)
        pub.cp(103, issued=(env,))
        clear, revoked = [tracked_act(log, claims=[x]) for x in ("tests", "provenance")]
        log.cp(104, issued=(clear, revoked))
        rec = log.denial("act:" + digest(revoked["payload"]) + "|*")
        ban = log.denial(TARGET_KEY) if blocked else None
        log.cp(107, records=(rec, ban) if blocked else (rec,))
        good = packet(log.item(clear, target=ban))
        gap = dict(good, log_ctx=core.without(good["log_ctx"], "status"))
        bad = packet(log.item(revoked, rec, target=ban))
        label = "veto" if blocked else "clear"
        for name, item, issue, state in (("active", good, "", "none"), ("gap", gap, DOWN, "unavailable"),
                                         ("revoked", bad, REVOKED, "log_revoked")):
            q = requested(pub.item(env), item, log_pins={b.actor: log.root})
            code = DENY if blocked else ""
            data = dict(states={logical(item): state}, act_issues={logical(item): code or issue})
            explicit = dict(q, required_veto_authorities=[modules.veto_spec(log)],
                            veto_evidence={log.root: modules.veto_packet(log, [TARGET_KEY], ban)})
            c.add(f"B2-local-{label}-{name}",
                  step("local", q, code, byte_form=True, **data),
                  step("additional-packet", explicit, code, restart=True, veto_issues={log.root: code}, **data),
                  # The underlying strict product check still reports its item failure.
                  step("strict", dict(q, verification=STRICT), code or issue, composite=issue if blocked else "", **data))
        if blocked:
            # A review supplied only as a linked prior still exposes a veto. It
            # is not a presented positive act and the notice has its own ID.
            notice = review(b, NOTICE, withdrawn_act_id=logical(gap))
            link = dict(packet(modules.direct(b, notice, chain=ch)), prior_act=gap["raw_or_env"],
                        prior_proof=core.without(gap, "raw_or_env"))
            c.add("B2-local-veto-prior", step("linked-gap", requested(pub.item(env), link,
                  log_pins={b.actor: log.root}), DENY, byte_form=True,
                  act_issues={logical(link): DENY}, priors=[gap]))
        else:
            # A valid local target cannot replace a missing required packet.
            required = requested(pub.item(env), good, log_pins={b.actor: log.root},
                                 required_veto_authorities=[modules.veto_spec(log)])
            empty = dict(modules.veto_packet(log, [TARGET_KEY]), statuses={})
            c.add("B2-local-missing-required",
                  step("missing", required, DOWN, veto_issues={log.root: DOWN}),
                  step("no-target", dict(required, veto_evidence={log.root: empty}), DOWN, byte_form=True,
                       veto_issues={log.root: DOWN}, veto_bound=[log.root]),
                  step("complete", dict(required, veto_evidence={log.root: modules.veto_packet(log, [TARGET_KEY])})))
            # A tracked notice has an item state but no review-target check.
            # Its revocation stays local to the signed notice.
            notice = review(b, NOTICE, lifecycle="log_tracked", log_id=log.lid)
            oid = digest(notice["payload"])
            log.cp(108, issued=(notice,))
            denial = log.denial(f"act:{oid}|*")
            log.cp(109, records=(denial,))
            revoked_notice = packet(log.item(notice, denial, issued=2))
            q = requested(pub.item(env), revoked_notice, log_pins={b.actor: log.root})
            item_state = dict(act_issues={oid: REVOKED}, states={oid: "log_revoked"})
            # Missing configured coverage must expose the notice's own adverse
            # status in diagnostics without inferring any target from that notice.
            c.add("B2-notice-status-only",
                  step("item", q, **item_state),
                  step("missing-required", dict(q, required_veto_authorities=[modules.veto_spec(log)]),
                       DOWN, restart=True, byte_form=True, veto_issues={log.root: DOWN}, **item_state))


def reinstatement_cases(c: Corpus) -> None:
    a, b = [core.Actor(ML, k) for k in ("curator-publisher", "notary-a")]
    ch = modules.snapshot(a, b)
    pub, log = modules.Log(a, "release", chain=ch), modules.Log(b, chain=ch)
    env = tracked_release(pub)
    pub.cp(103, issued=(env,))
    left, right = [tracked_act(log, claims=[claim]) for claim in ("provenance", "tests")]
    oid = digest(left["payload"])
    log.cp(104, issued=(left, right))
    key = "act:" + oid + "|*"
    record = log.denial(key)
    log.cp(107, records=(record,))
    rev, good = packet(log.item(left, record)), packet(log.item(right))
    pins = dict(log_pins={b.actor: log.root})
    q = requested(pub.item(env), rev, good, **pins)
    adverse = dict(states={oid: "log_revoked"}, act_issues={oid: REVOKED})
    c.add("B2-distinct-status", step("observer", q, **adverse),
          step("strict", dict(q, verification=STRICT), REVOKED, **adverse),
          step("reverse", dict(q, verification=STRICT, acts=[good, rev]), REVOKED, restart=True, byte_form=True, **adverse))
    # External reinstatement is policy-dependent. A pre-existing independent closure is never erased.
    restored = log.denial(key, record)
    log.cp(109, records=(restored,))
    later = requested(pub.item(env), packet(log.item(left, restored)), packet(log.item(right)), **pins,
                      verification=STRICT)
    c.add("C3-reinstatement", step("active", dict(q, verification=STRICT), REVOKED, **adverse),
          step("disabled", later, REVOKED, restart=True, **adverse),
          step("restored", dict(later, allow_reinstatement=True), restart=True, byte_form=True))
    # Carry the entire authenticated prior through the linked notice, including a secondary log record.
    notice = packet(modules.direct(b, review(b, NOTICE, withdrawn_act_id=oid), chain=ch))
    prev = later["acts"][0]
    linked = dict(notice, prior_act=left, prior_proof=core.without(prev, "raw_or_env"))
    c.add("C1-tracked-prior", step("secondary", dict(later, chain=ch, acts=[prev, linked], allow_reinstatement=True),
                                   byte_form=True))
    # A separately authenticated target reinstatement has its own proof. Use all
    # secondary slots in the request and retain the active review's signed claim.
    target_deny = log.denial(TARGET_KEY)
    log.cp(109, records=(target_deny,))
    target_clear = log.denial(TARGET_KEY, target_deny)
    log.cp(110, records=(target_clear,))
    prev = packet(log.item(left, target=target_clear))
    prev["log_ctx"]["status"] = log.proof(key, restored, index=2)
    provided = {**modules.veto_packet(log, [TARGET_KEY], target_clear), "log_ctx": prev["log_ctx"]}
    linked = dict(notice, prior_act=left, prior_proof=core.without(prev, "raw_or_env"))
    combined = requested(pub.item(env), prev, linked, **pins, verification=HARD,
                         required_veto_authorities=[modules.veto_spec(log)], veto_evidence={log.root: provided},
                         allow_reinstatement=True)
    c.add("C3-secondary-records", step("all-objects", combined),
          step("all-bytes", dict(combined, acts=[linked, prev]), byte_form=True, restart=True))

    # An independent confirmed spend remains conclusive after a different item's reinstatement.
    core.create_seal(ch, "notary")
    spent = modules.withdraw(modules.direct(b, review(b, lifecycle="revocable", notary_seal=core.seal("notary")),
                                            chain=ch), b, "notary")
    closed = packet(spent)
    together = dict(combined, chain=spent["chain"], acts=[closed, prev])
    facts = dict(act_issues={logical(closed): CAUSE}, states={logical(closed): "revoked_for_cause"})
    c.add("C3-permanent-independent",
          step("closed", together, CAUSE, writes=[(modules.ITEM, spent_event(together, spent, True))], **facts),
          step("hold", dict(together, acts=[prev, closed]), CAUSE, restart=True, **facts),
          step("unrelated", dict(together, acts=[prev]), restart=True))
    pub_id = "rel:" + digest(env["payload"]) + "|*"
    status = pub.denial(pub_id)
    pub.cp(110, records=(status,))
    c.add("C3-publication-withdrawn", step("release-status", requested(pub.item(env, status)), REVOKED,
                                          release_issue=REVOKED, release_bound=True, byte_form=True))



def cutoff(who: core.Actor, role: str, at: int, confirmed: int = 108, signer: str = "A") -> J:
    script = who.brk(role, cutoff=at, signer=signer)
    txid = who.standalone(script, confirmed)
    return dict(closure_kind="role_break", role=role, actor_id=who.actor, broken_policy_sha256=who.pid(role),
                cutoff_height=at, confirmation_height=confirmed, txid=txid, break_id=script[18:82])


def broken(fact: J, oid: str, height: int, what: str) -> J:
    return dict(subject_kind=what, logical_id=oid, assessment="compromised_at_cutoff",
                role_policy_sha256=fact["broken_policy_sha256"], issuance_height=height,
                **take(fact, "role", "actor_id", "break_id", "confirmation_height", "cutoff_height"))


def missing(oid: str, what: str) -> J:
    return dict(subject_kind=what, logical_id=oid, assessment="unavailable", missing_proof="controller_or_break")


def damaged(arg: J, key: str = "controller_records") -> J:
    return dict(arg, proof_bundle={**arg["proof_bundle"], key: {}})


def facts_event(*facts: J) -> tuple[str, J]:
    return "controller-closure", dict(closures=sorted(facts, key=lambda f: (
        f["actor_id"], f["role"], f["broken_policy_sha256"], f["break_id"])))


def break_cases(c: Corpus) -> None:
    # At an unchanged epoch the cutoff includes the exact boundary. Observation of the frame starts at B.
    for role, what in (("release", "release"), ("notary", "act")):
        a, b = core.Actor(ML, "curator-publisher"), core.Actor(ML, "notary-a")
        fact = cutoff(a if role == "release" else b, role, 104)
        ch = modules.snapshot(a, b)
        for h in (103, 104, 105):
            pub = modules.direct(a, signed_release(a), height=h, chain=ch)
            act = packet(modules.direct(b, review(b), height=h, chain=ch))
            q = requested(pub, act, verification=STRICT)
            oid = logical(pub if role == "release" else act)
            if h < 104:
                c.add("D1-" + role + "-before", step("before-cutoff", q))
                continue
            item = {"release_issue": BROKEN} if role == "release" else {"act_issues": {oid: BROKEN}}
            info = dict(breaks=[broken(fact, oid, h, what)], **item)
            old = dict(q, horizon_height=107)
            c.add(f"D1-{role}-{h}", step("pre-confirmation", old, historical=True),
                  step("at-B", dict(q, horizon_height=108), BROKEN, **info, historical=True),
                  step("current", q, BROKEN, **info, writes=[facts_event(fact)]),
                  step("earlier", old, historical=True, restart=True), step("retry", q, BROKEN, **info))
    a, b, d = [core.Actor(ML, label) for label in ("curator-publisher", "notary-a", "notary-b")]
    fact = cutoff(b, "notary", 102)
    ch = modules.snapshot(a, b, d)
    pub = modules.direct(a, signed_release(a), chain=ch)
    issue = packet(modules.direct(b, review(b), chain=ch))
    healthy = packet(modules.direct(d, review(d), chain=ch))
    unresolved = damaged(healthy)
    aid, bid = logical(issue), logical(healthy)
    c.add("D3-publisher-gap", step("unknown", requested(damaged(pub)), GAP, release_issue=GAP,
                                    breaks=[missing(logical(pub), "release")]),
          step("resolved", requested(pub), restart=True))
    c.add("D3-notary-gap", step("unknown", requested(pub, unresolved), GAP, act_issues={bid: GAP},
                                 breaks=[missing(bid, "act")]),
          step("resolved", requested(pub, healthy), restart=True))
    # An absent proof bundle and an incomplete controller table both leave the break unresolved.
    c.add("D3-omitted-bundle", step("absent", requested(pub, core.without(healthy, "proof_bundle")), GAP,
          invalid=True, act_issues={bid: GAP}, breaks=[missing(bid, "act")]), step("present", requested(pub, healthy)))
    c.add("D3-missing-break", step("missing", requested(pub, damaged(issue, "credential_breaks")), GAP,
                                   act_issues={aid: GAP}, breaks=[missing(aid, "act")]),
          step("confirmed", requested(pub, issue), BROKEN, act_issues={aid: BROKEN}, writes=[facts_event(fact)],
               breaks=[broken(fact, aid, 103, "act")]))
    both = dict(act_issues={aid: BROKEN, bid: GAP}, breaks=[broken(fact, aid, 103, "act"), missing(bid, "act")])
    c.add("D3-cutoff-first", step("known", requested(pub, issue, unresolved), BROKEN, writes=[facts_event(fact)], **both),
          step("reverse", requested(pub, unresolved, issue), BROKEN, restart=True, **both))
    c.add("D3-gap-first", step("mixed", requested(pub, unresolved, issue), BROKEN, writes=[facts_event(fact)], **both))
    # One policy cutoff affects 33 different signed subjects. Each subject keeps the decisive cutoff.
    earlier = cutoff(b, "notary", 101, 107)
    later = cutoff(b, "notary", 101, 109, signer="R")
    ch = modules.snapshot(a, b)
    pub = modules.direct(a, signed_release(a), chain=ch)
    items = [packet(modules.direct(b, review(b, claims=[f"check-{i}"]), chain=ch)) for i in range(33)]
    c.add("D1-many-affected", step("earliest", requested(pub, *items), BROKEN,
                                    act_issues={logical(x): BROKEN for x in items},
                                    breaks=[broken(earlier, logical(x), 103, "act") for x in items],
                                    writes=[facts_event(fact, earlier, later)]))
    # A later, lower cutoff is in storage after restart. An earlier H must exclude it.
    # An unrelated policy of this issuer is never decisive for a notary item.
    delayed = cutoff(b, "notary", 100, 110)
    separate = cutoff(b, "release", 100, 108)
    ch = modules.snapshot(a, b)
    pub = modules.direct(a, signed_release(a), chain=ch)
    item = packet(modules.direct(b, review(b), chain=ch))
    scoped = requested(pub, item)
    affected = {logical(item): BROKEN}
    c.add("D1-scoped-horizon",
          step("lowest", scoped, BROKEN, act_issues=affected,
               breaks=[broken(delayed, logical(item), 103, "act")],
               writes=[facts_event(fact, earlier, later, delayed, separate)]),
          step("retained-before-B", dict(scoped, horizon_height=109), BROKEN, act_issues=affected,
               breaks=[broken(earlier, logical(item), 103, "act")], historical=True, restart=True))


def freeze_cases(c: Corpus) -> None:
    a, b = [core.Actor(ML, label) for label in ("curator-publisher", "notary-a")]
    lid = core.h("frozen-publisher")
    fact = modules.freeze(a, lid, role="release", cutoff=105, height=108)
    ch = modules.snapshot(a, b)
    pub = modules.Log(a, "release", lid=lid, chain=ch)
    rel = tracked_release(pub)
    pub.cp(103, issued=(rel,))
    early = requested(pub.item(rel), eval_height=104)
    pub.cp(105, handover=core.h("replacement"))
    same = requested(pub.item(rel))
    detail = dict(status="frozen", **fact, checkpoint_id=pub.point(), checkpoint_log_id=lid, checkpoint_height=105)
    pub.cp(109)
    descendant = requested(pub.item(rel))
    separate = modules.Log(a, "release", lid=core.h("independent"), chain=ch)
    fresh = tracked_release(separate)
    separate.cp(109, issued=(fresh,))
    # A confirmed freeze follows the authenticated lineage, never an unrelated log or older checkpoint.
    refusal = dict(release_issue=BROKEN, log_failures=[detail])
    c.add("D2-log-freeze", step("before", early, historical=True), step("seen", same, BROKEN, **refusal,
                                                                        writes=[("log-freeze", fact)]),
          step("descendant", descendant, BROKEN, restart=True, **refusal),
          step("replay-disabled", descendant, OFF, enabled=["core", R], bare=True, restart=True),
          step("history", early, historical=True, restart=True),
          step("independent", requested(separate.item(fresh))))
    c.add("D2-descendant", step("handover", descendant, BROKEN, **refusal, writes=[("log-freeze", fact)]))
    # A confirmed freeze against the required notary is distinct from missing veto evidence.
    notary_id = core.h("frozen-required-authority")
    freeze = modules.freeze(b, notary_id)
    chain = modules.snapshot(a, b)
    publication = modules.direct(a, signed_release(a), chain=chain)
    veto = modules.Log(b, lid=notary_id, chain=chain)
    veto.cp(105)
    unavailable = requested(publication, required_veto_authorities=[modules.veto_spec(veto)],
                            veto_evidence={notary_id: modules.veto_packet(veto, [TARGET_KEY])})
    refusal = dict(veto_issues={notary_id: BROKEN}, composite=DOWN, log_failures=[
        dict(status="frozen", **freeze, checkpoint_id=veto.point(), checkpoint_log_id=notary_id,
             checkpoint_height=105)])
    c.add("D2-frozen-veto-source", step("initial", unavailable, BROKEN, **refusal, writes=[("log-freeze", freeze)]),
          step("restart", unavailable, BROKEN, restart=True, **refusal))
    # The same lineage works at an earlier horizon. A fresh policy pin must identify an encountered checkpoint.
    other = core.Actor(ML, "curator-publisher")
    log = modules.Log(other, "release")
    env = tracked_release(log)
    log.cp(103, issued=(env,), handover=core.h("successor"))
    log.cp(107)
    c.add("B3-handover", step("all", requested(log.item(env)), byte_form=True))
    # The signed chain contradicts its anchored predecessor. That fact persists across re-open.
    fraud = modules.Log(other, "release")
    fraud.cp(103, issued=(env,))
    fraud.cp(106, prev_checkpoint_id=core.h("contradiction"))
    data = requested(fraud.item(env))
    failure = dict(log_id=fraud.root, reason="invalid_checkpoint_chain", observed_height=110,
                   evidence_sha256=digest(dict(evidence=fraud.prefix)))
    info = dict(release_issue=modules.FRAUD, log_failures=[dict(status="compromised", **failure)])
    c.add("B3-proven-fraud", step("contradiction", data, modules.FRAUD, writes=[("log-compromised", failure)], **info),
          step("restart", data, modules.FRAUD, restart=True, **info))
    # Role policy cutoffs also bind the signed checkpoint. An early item alone cannot authenticate its current state.
    who = core.Actor(ML, "curator-publisher")
    br = cutoff(who, "release", 105)
    log = modules.Log(who, "release")
    env = tracked_release(log)
    log.cp(103, issued=(env,))
    log.cp(105)
    c.add("D1-checkpoint", step("head", requested(log.item(env)), BROKEN, release_issue=BROKEN,
                                 writes=[facts_event(br)], breaks=[broken(br, log.point(), 105, "checkpoint")]))



def stress_cases(c: Corpus) -> None:
    # Same publisher, two independent limits. Neither result can be truncated to turn overflow into success.
    a, b = [core.Actor(ML, label) for label in ("curator-publisher", "notary-a")]
    ch = modules.snapshot(a, b)
    pub = modules.Log(a, "release", chain=ch)
    env = tracked_release(pub)
    pub.cp(103, issued=(env,))
    log = modules.Log(b, chain=ch)
    acts = tuple(tracked_act(log, claims=[f"review-{i}"]) for i in range(97))
    log.cp(105, issued=acts)
    all_acts = [packet(log.item(e)) for e in acts]
    batch = requested(pub.item(env), *all_acts, log_pins={b.actor: log.root})
    c.add("A4-96-acts", step("bounded", dict(batch, acts=all_acts[:96])))
    c.add("A4-97-acts", step("overflow", batch, "WIRE_SIZE", bare=True))
    # Each notary controls an independent, authenticated log and a single review.
    # The publisher consumes one row as well. A 96th distinct notary would be row 97.
    ch = modules.snapshot(a)
    pub = modules.Log(a, "release", chain=ch)
    pub.cp(103, issued=(env,))
    packets, pins, authorities = [], {}, []
    for i in range(96):
        signer = core.Actor(ML, f"auditor-{i}")
        signer.bind(ch)
        log = modules.Log(signer, chain=ch)
        msg = tracked_act(log)
        log.cp(105, issued=(msg,))
        packets.append(packet(log.item(msg)))
        pins[signer.actor] = log.root
        authorities.append(modules.veto_spec(log))
    many = requested(pub.item(env), *packets, log_pins=pins)
    c.add("A4-96-authorities", step("bounded", dict(many, acts=packets[:-1])))
    c.add("A4-97-authorities", step("overflow", many, "WIRE_SIZE", bare=True))
    # Exactly 96 locally required vetoes may be unresolved. The 97th crosses the policy limit.
    solo = requested(modules.direct(a, signed_release(a)))
    c.add("A4-required-limit",
          step("fit", dict(solo, required_veto_authorities=authorities), DOWN,
               veto_issues={spec["log_id"]: DOWN for spec in authorities}),
          step("overflow", dict(solo, required_veto_authorities=[*authorities, modules.veto_spec(modules.Log(b))]),
               "WIRE_SIZE", invalid=True, bare=True))


def distributed_cutoff_cases(c: Corpus) -> None:
    # The two signed reviews share the role and issuance height. Only the
    # distribution of authenticated break disclosures between packets varies.
    a, b = core.Actor(ML, "curator-publisher"), core.Actor(ML, "notary-a")
    weak = cutoff(b, "notary", 102)
    first = cutoff(b, "notary", 101, 107)
    last = cutoff(b, "notary", 101, 109, signer="R")
    ch = modules.snapshot(a, b)
    pub = modules.direct(a, signed_release(a), chain=ch)
    left, right = [packet(modules.direct(b, review(b, claims=[f"check-{i}"]), chain=ch)) for i in (7, 13)]
    assert logical(left) < logical(right)

    def disclose(item: J, *facts: J) -> J:
        bundle = item["proof_bundle"]
        records = bundle["credential_breaks"]
        return dict(item, proof_bundle=dict(bundle, break_txids=[f["txid"] for f in facts],
                                            credential_breaks={f["break_id"]: records[f["break_id"]] for f in facts}))

    all_breaks = facts_event(weak, first, last)
    weaker = disclose(left, weak)
    for label, x, y, decisive, writes in (
        ("both", left, right, first, [all_breaks]),
        ("early", left, disclose(right), first, [all_breaks]),
        ("late", disclose(left), right, first, [all_breaks]),
        ("stronger", weaker, right, first, [facts_event(weak), facts_event(first, last)]),
        ("weak-only", weaker, disclose(right, weak), weak, [facts_event(weak)]),
    ):
        facts = dict(act_issues={logical(t): BROKEN for t in (x, y)},
                     breaks=[broken(decisive, logical(t), 103, "act") for t in (x, y)])
        q = requested(pub, x, y)
        c.add("D1-distributed-" + label,
              step("first", q, BROKEN, byte_form=True, writes=writes, **facts),
              step("duplicate", q, BROKEN, **facts),
              step("reverse", requested(pub, y, x), BROKEN, restart=True, **facts),
              step("before-B", dict(q, horizon_height=106), historical=True, restart=True))
    # A review issued before C survives, even when its packet supplies the only
    # break proof against a different review issued after C.
    old = packet(modules.direct(b, right["raw_or_env"], height=100, chain=ch))
    mixed = requested(pub, disclose(left), old)
    facts = dict(act_issues={logical(left): BROKEN}, breaks=[broken(first, logical(left), 103, "act")])
    c.add("D1-distributed-before-cutoff",
          step("late-proof", mixed, BROKEN, writes=[all_breaks], **facts),
          step("reverse", dict(mixed, acts=mixed["acts"][::-1]), BROKEN, byte_form=True, restart=True, **facts),
          step("historical", dict(mixed, horizon_height=106), historical=True))


def linked_cause_cases(c: Corpus) -> None:
    # Each notice authenticates the exact same signed review. Changing its claim
    # selects the two logical-ID orders without changing the 0x05 spend.
    a, b = core.Actor(ML, "curator-publisher"), core.Actor(ML, "notary-a")
    ch = modules.snapshot(a, b)
    core.create_seal(ch, "notary")
    pub = modules.direct(a, signed_release(a), chain=ch)
    review_env = review(b, lifecycle="revocable", notary_seal=core.seal("notary"))
    spend = modules.withdraw(modules.direct(b, review_env, chain=ch), b, "notary")
    oid = logical(spend)
    known = packet(spend)
    unproven = core.without(known, "withdrawal_doc")
    pending, verified = [(modules.ITEM, spent_event(spend, known, flag)) for flag in (False, True)]
    for label, claim in (("early", "reference-0"), ("late", "reference-9")):
        closed = dict(pub, chain=copy.deepcopy(spend["chain"]))
        env = review(b, NOTICE, withdrawn_act_id=oid, claims=[claim])
        link = dict(packet(modules.direct(b, env, chain=closed["chain"])), prior_act=review_env)
        assert (logical(link) > oid) == (label == "late")
        with_cause = dict(link, prior_proof=core.without(known, "raw_or_env"))
        for source in ("absent", "direct", "prior", "both"):
            act = known if source in ("direct", "both") else unproven
            notice = with_cause if source in ("prior", "both") else link
            writes = [verified]
            if source == "absent":
                writes = [pending]
            elif source == "prior" and label == "late":
                writes = [pending, verified]
            code = SPENT if source == "absent" else CAUSE
            facts = dict(states={oid: "seal_spent" if code == SPENT else "revoked_for_cause"},
                         act_issues={oid: code})
            q = requested(closed, act, notice)
            c.add(f"C2-linked-{label}-{source}",
                  step("first", q, byte_form=True, writes=writes, **facts),
                  step("duplicate", q, **facts),
                  step("reverse", requested(closed, notice, act), restart=True, **facts),
                  step("strict", dict(q, verification=STRICT), code, **facts),
                  step("before-spend", dict(q, eval_height=108), historical=True, restart=True))
        if label == "late":
            # A valid linked cause cannot excuse a substituted direct document.
            # A bad linked document cannot erase a previously verified cause.
            wrong = modules.withdraw(dict(unproven, chain=ch), b, "notary", withdrawn_id=logical(link))
            clash = dict(unproven, withdrawal_doc=wrong["withdrawal_doc"])
            bad_link = dict(link, prior_proof=core.without(clash, "raw_or_env"))
            confirmed = {oid: "revoked_for_cause"}
            c.add("C2-linked-conflicting-cause",
                  step("wrong-direct", requested(closed, clash, with_cause), BAD, byte_form=True,
                       writes=[pending, verified], states=confirmed, act_issues={oid: BAD}),
                  step("wrong-prior", requested(closed, unproven, bad_link), BAD, restart=True,
                       states=confirmed, act_issues={oid: CAUSE, logical(link): BAD}),
                  step("intact", requested(closed, unproven, link), restart=True,
                       states=confirmed, act_issues={oid: CAUSE}))


def distributed_freeze_cases(c: Corpus) -> None:
    # The publisher, the two review anchors and the notary head stay fixed.
    # Only the packet disclosing the confirmed 0x0b changes within each group.
    a, b = core.Actor(ML, "curator-publisher"), core.Actor(ML, "notary-a")
    ch = modules.snapshot(a, b)
    pub, log = modules.Log(a, "release", chain=ch), modules.Log(b, chain=ch)
    env = tracked_release(pub)
    pub.cp(103, issued=(env,))
    reviews = [tracked_act(log, claims=[name]) for name in ("tests", "provenance")]
    log.cp(104, issued=tuple(reviews))
    log.cp(107)
    left, right = sorted((packet(log.item(r)) for r in reviews), key=logical)
    direct = packet(modules.direct(b, review(b), chain=ch))
    veto = modules.veto_packet(log, [TARGET_KEY])
    policy = dict(required_veto_authorities=[modules.veto_spec(log)], veto_evidence={log.root: veto})
    pins = {b.actor: log.root}
    assert logical(left) < logical(direct)

    def disclosure(who: core.Actor, lid: str, *, cutoff_height: int = 105, role: str = "notary") -> tuple[J, J, J]:
        actor = copy.deepcopy(who)
        fact = modules.freeze(actor, lid, cutoff=cutoff_height, height=108, role=role)
        chain = copy.deepcopy(ch)
        chain["txs"][fact["txid"]] = modules.snapshot(actor)["txs"][fact["txid"]]
        return dict(pub.item(env), chain=chain), actor.proofs, fact

    publication, proof, fact = disclosure(b, log.root)
    detail = dict(status="frozen", **fact, checkpoint_id=log.point(), checkpoint_log_id=log.root,
                  checkpoint_height=107)
    frozen = [("log-freeze", fact)]
    for mode, other in ((RELEASE, direct), (STRICT, direct), (HARD, direct), ("reviews", right), ("veto", veto)):
        # The same refusal must have the same scoped provenance on the first
        # call, with an open journal and after reconstructing it from entries.
        for carrier in ("both", "first", "second"):
            x = left if carrier == "second" else dict(left, proof_bundle=proof)
            y = other if carrier == "first" else dict(other, proof_bundle=proof)
            issues = {logical(left): BROKEN}
            facts = dict(act_issues=issues, log_failures=[detail])
            opts = dict(log_pins=pins, verification=RELEASE if mode in ("reviews", "veto") else mode)
            if mode == "reviews":
                issues[logical(right)] = BROKEN
            if mode in (HARD, "veto"):
                facts.update(veto_issues={log.root: BROKEN})
                opts.update(policy, veto_evidence={log.root: y if mode == "veto" else veto})
            if mode == "veto":
                facts["composite"] = DOWN
            q = requested(publication, *([x] if mode == "veto" else [x, y]), **opts)
            c.add(f"D2-distributed-{mode}-{carrier}",
                  step("first", q, BROKEN, byte_form=True, writes=frozen, **facts),
                  step("retry", q, BROKEN, **facts),
                  step("restart", dict(q, acts=q["acts"][::-1]), BROKEN, restart=True, **facts))

    # The same direct bundle supplies a freeze even as a linked prior. It
    # authenticates the notice without adding another presented review.
    notice = review(b, NOTICE, withdrawn_act_id=logical(direct))
    linked = dict(packet(modules.direct(b, notice, height=109, chain=publication["chain"])),
                  prior_act=direct["raw_or_env"], prior_proof=dict(core.without(direct, "raw_or_env"),
                                                                    proof_bundle=proof))
    q = requested(publication, left, linked, log_pins=pins)
    scoped = dict(act_issues={logical(left): BROKEN}, log_failures=[detail])
    c.add("D2-distributed-prior",
          step("prior-only", q, BROKEN, writes=frozen, **scoped),
          step("reopened", q, BROKEN, restart=True, byte_form=True, **scoped))

    # In ID order the middle notice can authenticate its own issuer only
    # after the last review supplies missing status. Its freeze invalidates
    # the earlier checkpoint, including the prior that the notice needs.
    later = review(b, NOTICE, withdrawn_act_id=logical(right), claims=["audit"])
    gap = dict(core.without(right, "raw_or_env"), log_ctx=core.without(right["log_ctx"], "status"))
    pending = dict(packet(modules.direct(b, later, height=109, chain=publication["chain"])),
                   prior_act=right["raw_or_env"], prior_proof=gap)
    assert logical(left) < logical(pending) < logical(right)
    last = dict(pending, proof_bundle=proof)
    q = requested(publication, left, last, right, log_pins=pins)
    effects = dict(act_issues={logical(item): BROKEN for item in (left, last, right)}, log_failures=[detail])
    c.add("D2-distributed-notice",
          step("late", q, BROKEN, writes=frozen, **effects),
          step("retry", q, BROKEN, byte_form=True, **effects),
          step("reopened", q, BROKEN, restart=True, **effects))
    c.add("D2-distributed-notice-clear",
          step("filled", requested(publication, left, pending, right, log_pins=pins), priors=[right]))

    # A direct act by itself cannot trigger a log closure. The same journal
    # answers queries on both sides of B even after the freeze is durable.
    known = dict(direct, proof_bundle=proof)
    q = requested(publication, left, known, log_pins=pins)
    c.add("D2-distributed-horizon",
          step("direct-only", requested(publication, known)),
          step("before-B", dict(q, eval_height=107, horizon_height=107), historical=True),
          step("at-B", dict(q, eval_height=107, horizon_height=108), BROKEN, historical=True, **scoped),
          step("current", q, BROKEN, writes=frozen, **scoped),
          step("before-B-again", dict(q, horizon_height=107), historical=True, restart=True),
          step("retained", requested(publication, left, direct, log_pins=pins), BROKEN, **scoped))

    # A matching identifier on its own proves neither actor nor role. An
    # unrelated line or C greater than the head also leaves coverage intact.
    for label, actor, lid, height, role in (
        ("lineage", b, core.h("independent-other-log"), 105, "notary"),
        ("after-head", b, log.root, 108, "notary"),
        ("role", b, log.root, 105, "release"),
        ("actor", a, log.root, 105, "notary"),
    ):
        source, bundle, _ = disclosure(actor, lid, cutoff_height=height, role=role)
        if actor is a:
            source["proof_bundle"] = bundle
        item = direct if actor is a else dict(direct, proof_bundle=bundle)
        q = requested(source, left, item, verification=HARD, log_pins=pins, **policy)
        c.add("D2-independent-" + label, step("clear", q), step("reopened", q, restart=True, byte_form=True))

    # A late proof of a freeze on the original log applies to a successor
    # only through the signed, anchored predecessor path. Equality with C counts.
    log.cp(107, handover=core.h("notary-successor"))
    log.cp(108)
    item = packet(log.item(reviews[0]))
    source, bundle, boundary = disclosure(b, log.root, cutoff_height=108)
    q = requested(source, item, dict(direct, proof_bundle=bundle), log_pins=pins)
    failure = dict(status="frozen", **boundary, checkpoint_id=log.point(), checkpoint_log_id=log.lid,
                   checkpoint_height=108)
    scoped = dict(act_issues={logical(item): BROKEN}, log_failures=[failure])
    c.add("D2-distributed-handover",
          step("descendant-at-C", q, BROKEN, writes=[("log-freeze", boundary)], **scoped),
          step("reopened", q, BROKEN, restart=True, **scoped))


def linked_status_cases(c: Corpus) -> None:
    # Each pair selects one signed head. Removing a redundant proof must
    # preserve the status, proof address, issuance and exact journal suffix.
    a, b = core.Actor(ML, "curator-publisher"), core.Actor(ML, "notary-a")
    ch = modules.snapshot(a, b)
    pub, log = modules.Log(a, "release", chain=ch), modules.Log(b, chain=ch)
    env = tracked_release(pub)
    pub.cp(103, issued=(env,))
    left, right = [tracked_act(log, claims=[claim]) for claim in ("provenance", "tests")]
    log.cp(104, issued=(left, right))
    oid = digest(left["payload"])
    key = f"act:{oid}|*"
    notice = review(b, NOTICE, withdrawn_act_id=oid)
    link = dict(packet(modules.direct(b, notice, height=108, chain=ch)), prior_act=left)
    pins = dict(log_pins={b.actor: log.root})
    deny = log.denial(key)
    log.cp(107, records=(deny,))
    clear = packet(log.item(right))
    revoked = packet(log.item(left, deny))
    early = copy.deepcopy(revoked)
    clear_link = dict(packet(modules.direct(b, review(b, NOTICE, withdrawn_act_id=logical(clear)),
                                             height=108, chain=ch)), prior_act=right)
    reinstated = log.denial(key, deny)
    for label, full, ref, expected, allow in (
        ("revoked", revoked, link, REVOKED, False), ("clear", clear, clear_link, "", False),
        ("restored", None, link, "", True), ("held", None, link, REVOKED, False),
    ):
        if label == "restored":
            log.cp(109, records=(reinstated,))
        if full is None:
            full = packet(log.item(left, reinstated))
        act_id = logical(full)
        partial = dict(full, log_ctx=core.without(full["log_ctx"], "status"))
        known = dict(ref, prior_proof=core.without(full, "raw_or_env"))
        gap = dict(ref, prior_proof=core.without(partial, "raw_or_env"))
        combined = requested(pub.item(env), full, known, allow_reinstatement=allow, **pins)
        by_prior = dict(combined, acts=[partial, known])
        facts = dict(priors=[full], states={act_id: "log_revoked" if expected else "none"},
                     act_issues={act_id: expected})
        c.add("C1-status-" + label,
              step("both", combined, **facts),
              step("direct-only", dict(combined, acts=[full, gap]), byte_form=True, **facts),
              step("prior-only", by_prior, restart=True, **facts))
        c.add("C1-status-" + label + "-via-prior",
              step("first", by_prior, byte_form=True, **facts),
              step("retry", by_prior, **facts),
              step("restart", dict(by_prior, acts=[known, partial]), restart=True, **facts),
              # The 4B composite still checks the unmodified presented review.
              step("strict", dict(by_prior, verification=STRICT), DOWN, composite=DOWN, **facts))
        c.add("C1-status-" + label + "-notice",
              step("notice", dict(combined, acts=[known]), priors=[full]),
              step("notice-again", dict(combined, acts=[known]), restart=True, byte_form=True, priors=[full]),
              step("missing-review", dict(combined, acts=[known], verification=STRICT), DENY,
                   composite=DENY, priors=[full]))
        c.add("C1-status-" + label + "-gap",
              step("neither", dict(combined, acts=[partial, gap]), DOWN, byte_form=True,
                   act_issues={act_id: DOWN, logical(gap): DOWN}, states={act_id: "unavailable"}),
              step("no-required-source", dict(by_prior, required_veto_authorities=[modules.veto_spec(log)]),
                   DOWN, veto_issues={log.root: DOWN}, **facts),
              step("filled", by_prior, restart=True, **facts))

    # A previous head carrying a denial cannot supply status for the later
    # head. The contradictory selection is rejected before publishing heads.
    current = packet(log.item(left, reinstated))
    missing = dict(current, log_ctx=core.without(current["log_ctx"], "status"))
    older = dict(link, prior_proof=core.without(early, "raw_or_env"))
    conflict = dict(act_issues={oid: DOWN, logical(older): "WIRE_CONSTRAINT"}, states={oid: "unavailable"})
    c.add("C1-status-different-head",
          step("inconsistent", requested(pub.item(env), missing, older, **pins), "WIRE_CONSTRAINT", **conflict),
          step("reopened", requested(pub.item(env), older, missing, **pins), "WIRE_CONSTRAINT",
               byte_form=True, restart=True, **conflict))

    # The item and target proofs may be split across the two copies. An
    # absent required veto presentation still cannot be filled from either.
    half = dict(current, log_ctx=core.without(current["log_ctx"], "target_status"))
    split = dict(link, prior_proof=core.without(half, "raw_or_env"))
    q = requested(pub.item(env), missing, split, allow_reinstatement=True, **pins)
    c.add("C1-status-split-proofs",
          step("split", q, priors=[current]),
          step("no-veto", dict(q, required_veto_authorities=[modules.veto_spec(log)]), DOWN,
               priors=[current], veto_issues={log.root: DOWN}, byte_form=True, restart=True))

    # An independent target veto is decisive with the linked copy alone.
    ban = log.denial(TARGET_KEY)
    log.cp(110, records=(ban,))
    active = packet(log.item(left, target=ban))
    active["log_ctx"]["status"] = log.proof(key, reinstated, index=2)
    vetoed = dict(link, prior_proof=core.without(active, "raw_or_env"))
    partial = dict(active, log_ctx=core.without(active["log_ctx"], "status"))
    q = requested(pub.item(env), partial, vetoed, allow_reinstatement=True, **pins)
    facts = dict(act_issues={oid: DENY, logical(vetoed): DENY}, states={oid: "none"}, priors=[active])
    c.add("C1-status-prior-target-veto", step("linked", q, DENY, byte_form=True, **facts),
          step("both", dict(q, acts=[active, vetoed]), DENY, **facts),
          step("notice", dict(q, acts=[vetoed]), DENY, act_issues={logical(vetoed): DENY}, priors=[active]))


def retained_freeze_cases(c: Corpus) -> None:
    """Exercise both sides of B and C without resupplying the journal's signed disclosures."""
    a, b = core.Actor(ML, "curator-publisher"), core.Actor(ML, "notary-a")
    ch = modules.snapshot(a, b)
    pub, log = modules.Log(a, "release", chain=ch), modules.Log(b, chain=ch)
    env = tracked_release(pub)
    pub.cp(103, issued=(env,))
    reviews = [tracked_act(log, claims=[s]) for s in ("tests", "provenance")]
    log.cp(104, issued=tuple(reviews))
    log.cp(107)
    item = min(reviews, key=lambda r: digest(r["payload"]))
    oid = digest(item["payload"])
    direct = packet(modules.direct(b, review(b), chain=ch))
    pins = {b.actor: log.root}
    assert oid < logical(direct)
    signer = copy.deepcopy(b)

    def publish(cutoff: int, height: int, lid: str = log.root) -> J:
        return modules.freeze(signer, lid, cutoff=cutoff, height=height)

    def disclose(packet: J, facts: tuple[J, ...]) -> J:
        proof = copy.deepcopy(b.proofs)
        for fact in facts:
            bid = fact["break_id"]
            proof["credential_breaks"][bid] = signer.proofs["credential_breaks"][bid]
            proof.setdefault("break_txids", []).append(fact["txid"])
        return dict(packet, proof_bundle=proof)

    def request(*proofs: J, later: tuple[J, ...] = (), retained: tuple[J, ...] = (),
                at: tuple[int, int] | None = None) -> J:
        act = disclose(packet(log.item(item)), proofs)
        veto = modules.veto_packet(log, [TARGET_KEY])
        q = requested(pub.item(env), act, disclose(direct, later), verification=HARD, log_pins=pins,
                      required_veto_authorities=[modules.veto_spec(log)], veto_evidence={log.root: veto})
        for fact in (*proofs, *later, *retained):
            txid = fact["txid"]
            q["chain"]["txs"][txid] = signer.txs[txid]
        if at:
            q.update(eval_height=at[0], horizon_height=at[1])
            if at[0] == 104:
                for scope in (act, veto):
                    ctx = scope["log_ctx"]
                    ctx["head"] = ctx["predecessor_chain"].pop()
        return q

    def failure(fact: J, index: int, path: modules.Log = log) -> J:
        cp = path.prefix[index]
        return dict(status="frozen", **fact, checkpoint_id=path.point(index),
                    checkpoint_log_id=cp["checkpoint"]["payload"]["log_id"],
                    checkpoint_height=path.chain["txs"][cp["checkpoint_txid"]]["confirmed_height"])

    def closed(label: str, q: J, *applicable: J, new: tuple[J, ...] = (), **flags: Any) -> J:
        # The independent oracle names every decisive ID and its first affected
        # checkpoint, including cases where a later checkpoint is also frozen.
        failures = [failure(f, 0 if f["cutoff_height"] == 104 else 1) for f in applicable]
        return step(label, q, BROKEN, act_issues={oid: BROKEN}, veto_issues={log.root: BROKEN},
                    log_failures=sorted(failures, key=lambda f: f["break_id"]),
                    writes=[("log-freeze", f) for f in sorted(new, key=lambda f: (f["log_id"], f["break_id"]))],
                    **flags)

    # Neither lexical order nor the packet supplying the second break
    # determines which confirmed records survive a retry or a cold replay.
    early, late = publish(106, 108), publish(105, 109)
    assert late["break_id"] < early["break_id"]
    both = (early, late)
    for label, q in (("together", request(*both)), ("split", request(early, later=(late,))),
                     ("redundant", request(*both, later=both[::-1]))):
        c.add("D2-retain-" + label,
              closed("live", q, *both, new=both, byte_form=True),
              closed("retry", q, *both),
              closed("memory", request(retained=both, at=(107, 108)), early),
              closed("reopened", request(retained=both, at=(107, 108)), early, restart=True, byte_form=True),
              closed("disclosed", request(*both, at=(107, 108)), early),
              step("before", request(retained=both, at=(107, 107)), historical=True))
    c.add("D2-retain-additional",
          closed("later-only", request(late), late, new=(late,)),
          closed("learn-earlier", request(*both), *both, new=(early,), restart=True),
          closed("retained", request(retained=both), *both, restart=True))
    outside = publish(108, 109)
    c.add("D2-retain-outside-cutoff",
          closed("only-one", request(early, outside), early, new=(early,)),
          closed("after-reopen", request(retained=(early, outside)), early, restart=True))

    # At H=108 only the first ID is known. At checkpoint 104 only the
    # second cutoff applies. A single representative fails at least one cell.
    first, second = publish(105, 108), publish(104, 109)
    pair = (first, second)
    cases = [closed("live", request(*pair), *pair, new=pair)]
    for e, h, applicable in ((104, 108, ()), (104, 109, (second,)), (107, 108, (first,)), (107, 109, pair)):
        for mode, supplied in (("stored", ()), ("repeated", pair)):
            q = request(*supplied, retained=pair, at=(e, h))
            label = f"{mode}-{e}-{h}"
            cases.append(closed(label, q, *applicable, restart=True) if applicable else
                         step(label, q, historical=True, restart=True, byte_form=True))
    c.add("D2-retain-cross-height", *cases)

    # Two transactions, one signed break. Learning the earlier one appends
    # exactly one correction and cannot rewrite the old hash-chain prefix.
    assert first["break_id"] == late["break_id"] and first["txid"] != late["txid"]
    repeat = (late, first)
    old = request(retained=repeat, at=(107, 108))
    c.add("D2-provenance-improvement",
          closed("sparse", request(late), late, new=(late,)),
          step("unknown", request(retained=(late,), at=(107, 108)), historical=True),
          closed("historical-proof", request(*repeat, at=(107, 108)), first),
          step("still-unknown", old, historical=True),
          closed("correction", request(*repeat), first, new=(first,), restart=True, byte_form=True),
          closed("memory", old, first),
          closed("restart", old, first, restart=True),
          closed("same", request(first), first),
          closed("later", request(late), first, byte_form=True),
          step("before", request(retained=repeat, at=(107, 107)), historical=True),
          closed("at-later", request(retained=repeat, at=(107, 109)), first))
    for label, q in (("early", request(first)), ("both", request(*repeat))):
        c.add("D2-provenance-" + label,
              closed("initial", q, first, new=(first,)),
              closed("no-regression", request(late), first, restart=True),
              closed("retained", old, first, restart=True))

    # Different transactions in one block use lexical standalone order.
    # A name update at that height has priority even over a lower txid.
    txid = core.h("second-inclusion")
    signer.txs[txid] = dict(signer.txs[first["txid"]], inputs=[sv.make_segwit_input(core.h("other-funding"), 0)])
    lo, hi = sorted((first, dict(first, txid=txid)), key=lambda f: f["txid"])
    c.add("D2-provenance-tie",
          closed("sparse", request(hi), hi, new=(hi,)),
          closed("tie", request(hi, lo), lo, new=(lo,), restart=True),
          closed("retry", request(hi), lo, restart=True),
          closed("retained", request(retained=(hi, lo)), lo))
    q = request(lo)
    named = copy.deepcopy(b)
    named.bind(q["chain"], "rotate-cred")
    update = q["chain"]["names"][b.name]["updates"][-1]
    name_txid = update["txid"]
    assert update["confirmed_height"] == 108 and name_txid > lo["txid"]
    out = signer.txs[lo["txid"]]["outputs"]["0"]
    q["chain"]["txs"][name_txid]["outputs"]["1"] = out
    update["opreturns"] = [dict(out, vout=1)]
    named.proofs["credential_breaks"] = q["acts"][0]["proof_bundle"]["credential_breaks"]
    for carrier in (*q["acts"], q["veto_evidence"][log.root]):
        carrier["proof_bundle"].update(named.proofs)
    by_name = dict(first, txid=name_txid)
    c.add("D2-provenance-name",
          closed("name-first", q, by_name, new=(by_name,)),
          closed("reopened", q, by_name, restart=True, byte_form=True))

    # The frozen predecessor still requires a real, signed handover.
    # A signed successor naming the wrong predecessor authenticates no
    # additional freeze. Its own log ID alone cannot establish a lineage.
    successor = core.h("notary-successor")
    terminal = copy.deepcopy(log)
    terminal.cp(108, handover=successor)
    inherited = publish(108, 108)
    child = publish(109, 109, successor)
    for valid in (True, False):
        path = copy.deepcopy(terminal)
        path.cp(109, **({} if valid else {"predecessor_terminal_checkpoint": core.h("unlinked")}))
        source = pub.item(env)
        source["chain"] = path.chain
        for fact in (inherited, child):
            path.chain["txs"][fact["txid"]] = signer.txs[fact["txid"]]
        tracked = packet(path.item(item))
        q = requested(source, disclose(tracked, (inherited, child)), direct, log_pins=pins)
        details = [failure(inherited, -2, path)]
        writes = [inherited]
        code = BROKEN if valid else "CHAIN_FRAME_INVALID"
        if valid:
            details.append(failure(child, -1, path))
            writes.append(child)
        params = dict(act_issues={oid: code}, log_failures=sorted(details, key=lambda f: f["break_id"]))
        c.add("D2-retain-handover-" + ("linked" if valid else "unlinked"),
              step("live", q, code, writes=[("log-freeze", f) for f in sorted(writes, key=lambda f: f["log_id"])],
                   **params),
              step("retained", dict(q, acts=[tracked, direct]), code, restart=True, byte_form=True, **params))


def build_suite() -> J:
    assert core.tag_hash("seallink-artifact-id/1", encoded(PAIR)) == TARGET
    suite = Corpus()
    for alg in (ML, SLH):
        direct_cases(suite, alg)
    for generate in (subset_cases, stress_cases, log_cases, spend_cases, reinstatement_cases, break_cases,
                     freeze_cases, local_veto_cases, distributed_cutoff_cases, linked_cause_cases,
                     distributed_freeze_cases, linked_status_cases, retained_freeze_cases):
        generate(suite)
    return dict(suite=SUITE_NAME[:-5], version=VERSION, cases=suite.cases, objects=suite.objects)


def strict_load(raw: bytes) -> J:
    def pairs(values):
        out = dict(values)
        if len(values) != len(out):
            raise ValueError("duplicate JSON member")
        return out

    if len(raw) > LIMIT:
        raise ValueError("suite 16 exceeds 10 MiB")
    def invalid_number(value):
        raise ValueError("non-integral number")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_float=invalid_number,
                      parse_constant=invalid_number)


def validate_table(suite: J) -> None:
    """Bound the expanded graph, counting each use even when its hash is already known."""
    if set(suite) != {"suite", "version", "objects", "cases"} or (
            suite["suite"], suite["version"]) != (SUITE_NAME[:-5], VERSION):
        raise ValueError("curator suite metadata")
    table = suite["objects"]
    if not isinstance(table, dict) or not isinstance(suite["cases"], list) or not suite["cases"]:
        raise ValueError("invalid case table")
    verified: dict[str, tuple[Any, int, int]] = {}

    def resolve(node: Any, path: set[str], depth: int) -> tuple[Any, int, int]:
        if depth > 96:
            raise ValueError("expansion depth")
        if not isinstance(node, (list, dict)):
            return node, len(encoded(node)), 0
        if isinstance(node, dict) and "$object" in node:
            if len(node) != 1:
                raise ValueError("conflicting reference")
            ref = node["$object"]
            if not isinstance(ref, str) or ref not in table:
                raise ValueError("missing object")
            if ref in path:
                raise ValueError("cyclic reference")
            if ref not in verified:
                raw = table[ref]
                if not isinstance(raw, (dict, list)) or isinstance(raw, dict) and "$object" in raw:
                    raise ValueError("invalid table value")
                val = resolve(raw, path | {ref}, depth + 1)
                if digest(val[0]) != ref:
                    raise ValueError("expanded object digest")
                verified[ref] = val
            value, length, height = verified[ref]
            if height + 1 + depth > 96:
                raise ValueError("expansion depth")
            return value, length, height + 1
        obj = isinstance(node, dict)
        expanded: Any = {} if obj else []
        size, height = 2 + max(0, len(node) - 1), 0
        for k, v in node.items() if obj else enumerate(node):
            child, n, h = resolve(v, path, depth + 1)
            size += n
            if obj:
                size += len(encoded(k)) + 1
                expanded[k] = child
            else:
                expanded.append(child)
            height = max(height, h + 1)
            if size > 64 * 1024 * 1024:
                raise ValueError("expanded case size")
        return expanded, size, height

    ids: set[str] = set()
    budget = 512 * 1024 * 1024
    for case in suite["cases"]:
        if (not isinstance(case, dict) or set(case) != {"id", "expected_verdict", "expected_refusal", "steps"}
                or not isinstance(case["id"], str) or not re.fullmatch(r"[A-D][1-4]-[a-z0-9-]+", case["id"])
                or not isinstance(case["steps"], list) or not case["steps"]
                or not isinstance(case["expected_refusal"], str)
                or case["expected_verdict"] != ("REFUSE" if case["expected_refusal"] else "PASS")):
            raise ValueError("invalid case")
        if case["id"] in ids:
            raise ValueError("duplicate case ID")
        ids.add(case["id"])
        for call in case["steps"]:
            if (not isinstance(call, dict) or not {"id", "request", "expect"} <= set(call)
                    or not isinstance(call["id"], str) or not call["id"]
                    or any(k not in {"invalid", "disabled", "restart", "byte_form"} or call[k] is not True
                           for k in set(call) - {"id", "request", "expect"})
                    or any(not isinstance(call[k], dict) or "$object" not in call[k] for k in ("request", "expect"))):
                raise ValueError("invalid step")
        if len({s["id"] for s in case["steps"]}) != len(case["steps"]):
            raise ValueError("invalid step IDs")
        budget -= resolve(case, set(), 0)[1]
        if budget < 0:
            raise ValueError("expanded suite size")
    if set(verified) != set(table):
        raise ValueError("unreferenced object")


def compare(expected: Any, actual: Any, path: str) -> None:
    """Fail at the mismatched field, never let bool/int equality hide a discrepancy."""
    if type(expected) is not type(actual):
        raise AssertionError(path + ": type")
    if isinstance(expected, dict):
        if set(expected) != set(actual):
            raise AssertionError(path + " members: " + str(sorted(set(expected) ^ set(actual))))
        for key in expected:
            compare(expected[key], actual[key], path + "." + key)
    elif isinstance(expected, list):
        if len(expected) != len(actual):
            raise AssertionError(path + ": count")
        for i, item in enumerate(expected):
            compare(item, actual[i], f"{path}[{i}]")
    elif expected != actual:
        raise AssertionError(f"{path}: expected {str(expected)[:90]}, got {str(actual)[:90]}")


def actual_snapshot(store: sv.FencedJournalV2) -> J:
    w = store.external_witness
    assert store.pos == len(store.entries) == w["pos"] and store.commitment == w["commitment"]
    return dict(witness=dict(w), entries_sha256=digest(store.entries))


def check_freeze_index(store: sv.FencedJournalV2, body: J) -> None:
    """Reopened state must select the retained signed scope and its best publication."""
    key = body["log_id"], body["break_id"]
    assert store.state.log_freezes[key] == body
    before = actual_snapshot(store)
    assert store.append("log-freeze", body) is None
    # Reusing an ID with a different signed scope must fail even if its
    # proposed publication would otherwise be idempotent. Use a private copy.
    for field, other in (("actor_id", core.h("another-actor")), ("log_id", core.h("another-log")),
                         ("affected_role", "cred"), ("cutoff_height", body["cutoff_height"] - 1)):
        conflict = dict(body, **{field: other})
        try:
            store.append("log-freeze", conflict)
        except ValueError as exc:
            assert str(exc) == "CHAIN_FRAME_INVALID", (field, str(exc))
        else:
            raise AssertionError("accepted a conflicting log freeze " + field)
    assert before == actual_snapshot(store) and store.state.log_freezes[key] == body


def check_step(v: sv.Tier1Verifier, j: sv.FencedJournalV2, request: J, expect: J, call: J,
               contracts: set[str] | None = None) -> J:
    before = actual_snapshot(j)
    compare(expect["before"], before, "before")
    compare(request["journal_v2"], modules.store_projection(j), "prefix")
    assert request["operation"] == OP
    if contracts is not None:
        error = sv.validate_against_schema(CONTRACT + "Request", request)
        assert error == ("WIRE_MEMBER" if call.get("invalid") else None), "request contract"
        if call.get("byte_form"):
            contracts.update(path for node, k, path in signed_fields(request["inputs"]) if "raw_hex" in node[k])
    old = copy.deepcopy((j.state, j.retained_envelopes))
    inputs = request["inputs"]
    peer = modules._reopen(copy.deepcopy(j), request["enabled_modules"]) if call.get("byte_form") else None
    # A malformed signed byte string reaches the wire verifier intact. Its JSON wrapper is a valid request.
    out = v.build_curator_artifact_evidence_v2(**dispatch(inputs), journal_v2=j)
    result = dict(operation=OP, verdict=out.verdict, journal_writes=out.journal_writes, **out.details)
    if out.refusal_code:
        result["refusal_code"] = out.refusal_code
    compare(expect["result"]["verdict"], result["verdict"], "verdict")
    compare(expect["result"].get("refusal_code", ""), out.refusal_code or "", "refusal_code")
    compare(expect["result"], result, "result")
    if contracts is not None:
        assert not sv.validate_against_schema(CONTRACT + "Result", result), "result contract"
    changes = j.entries[before["witness"]["pos"]:]
    compare(result["journal_writes"], changes, "committed")
    compare(expect["after"], actual_snapshot(j), "after")
    if not changes:
        assert old == (j.state, j.retained_envelopes), "zero writes changed the state"
    else:
        # The same bytes must reconstruct all indices and the external CAS after a crash.
        reopened = modules._reopen(j, request["enabled_modules"])
        for entry in changes:
            if entry["kind"] == "log-freeze":
                check_freeze_index(copy.deepcopy(reopened), entry["body"])
    if peer is not None:
        control = v.build_curator_artifact_evidence_v2(**dispatch(inputs, unwrap=True), journal_v2=peer)
        assert control == out and j.state == peer.state, "native bytes and object control disagree"
        compare(modules.store_projection(j), modules.store_projection(peer), "byte-form store")
    return result


def execute_case(case: J, suite: J, *, contracts: set[str] | None = None,
                 recorded: dict[tuple[str, str], J] | None = None) -> tuple[str, str]:
    store = None
    for call in case["steps"]:
        request = modules.unpack(call["request"], suite["objects"])
        expected = modules.unpack(call["expect"], suite["objects"])
        enabled = request["enabled_modules"]
        if store is None:
            store = sv.FencedJournalV2(JID, chain_scope=core.SCOPE, enabled_modules=enabled)
        if call.get("restart"):
            store = modules._reopen(store, enabled)
        assert store.enabled_modules == frozenset(enabled), "module changes require restart"
        profiles = frozenset({"seallink_v1" if call.get("disabled") else "seallink_v2"})
        v = sv.Tier1Verifier(*core.SCOPE, enabled_profiles=profiles, enabled_modules=enabled)
        try:
            result = check_step(v, store, request, expected, call, contracts)
        except AssertionError as exc:
            exc.add_note(f"{case['id']}/{call['id']}")
            raise
        if recorded is not None:
            recorded[case["id"], call["id"]] = result
    return ("PASS" if result["verdict"] == "ADMIT" else "REFUSE", result.get("refusal_code", ""))



def rejected(reason: str, fn, error=ValueError) -> None:
    try:
        fn()
    except error as exc:
        if str(exc).split(":")[0] == reason:
            return
        raise
    raise AssertionError("missed control " + reason)


def sample(suite: J, cid: str, index: int = 0) -> tuple[J, J, J]:
    call = next(case for case in suite["cases"] if case["id"] == cid)["steps"][index]
    table = suite["objects"]
    return modules.unpack(call["request"], table), modules.unpack(call["expect"], table), call


def checker_controls(suite: J) -> None:
    """Exercise the actual comparator with otherwise valid, independently damaged fixtures."""
    source, wanted, call = sample(suite, "B1-hardened")
    enabled = source["enabled_modules"]
    v = sv.Tier1Verifier(*core.SCOPE, enabled_profiles=frozenset({"seallink_v2"}), enabled_modules=enabled)

    def run():
        store = sv.FencedJournalV2(JID, chain_scope=core.SCOPE, enabled_modules=enabled)
        check_step(v, store, request, expect, call, set())

    request, expect = source, wanted
    run()
    for reason in ("result.evidence.presented_acts[0].claims[0]", "result.evidence.content_addr",
                   "verdict", "result.journal_writes"):
        request, expect = copy.deepcopy((source, wanted))
        ev = expect["result"]["evidence"]
        if reason.endswith("claims[0]"):
            ev["presented_acts"][0]["claims"][0] = "other"
        elif reason.endswith("content_addr"):
            ev["content_addr"] = ev["presented_acts"][0]["content_addr"]
        elif reason == "verdict":
            key = request["inputs"]["required_veto_authorities"][0]["log_id"]
            del request["inputs"]["veto_evidence"][key]
        else:
            expect["result"]["journal_writes"].pop()
        rejected(reason, run, AssertionError)

    # Malformed JSON wrappers stop at the runner. Typed wire errors have their own protocol cases.
    for bad in ({"raw_hex": "000"}, {"raw_hex": "01", "type": 0}, {"raw_hex": "FF"}):
        request = copy.deepcopy(source)
        request["inputs"]["acts"][0]["raw_or_env"] = bad
        assert sv.validate_against_schema(CONTRACT + "Request", request) == "WIRE_MEMBER"
        rejected("invalid signed byte wrapper", lambda: dispatch(request["inputs"]))

    # A sibling proof field named raw_hex has no dispatch semantics.
    request = copy.deepcopy(source)
    request["inputs"]["proof_bundle"]["raw_hex"] = "aa"
    assert dispatch(request["inputs"])["proof_bundle"]["raw_hex"] == "aa"
    _, direct, _ = sample(suite, "A1-ml-dsa-65-package", 1)
    admission = direct["result"]
    tracked = wanted["result"]
    for result in (admission, tracked):
        assert not sv.validate_against_schema(CONTRACT + "Result", result)

    def invalid(result: J, path: tuple, value: Any) -> None:
        bad = copy.deepcopy(result)
        node = bad["evidence"]
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
        assert sv.validate_against_schema(CONTRACT + "Result", bad) == "WIRE_MEMBER", path

    invalid(admission, ("subject_mapping_version",), "seallink-object-id-sha256-v2")
    invalid(admission, ("presented_acts", 0), admission["evidence"]["presented_acts"][0]["act_id"])
    invalid(admission, ("per_authority_status",), [])
    invalid(admission, ("veto_coverage",), "complete")
    invalid(admission, ("consumer_admitted",), True)
    invalid(admission, ("presented_acts", 0, "claims"), [])
    invalid(admission, ("presented_acts", 0, "claims"), list(map(str, range(65))))
    invalid(admission, ("presented_acts", 0, "claims"), ["a" * 129])
    invalid(tracked, ("publisher_head", "checkpoint_age_seconds"), 0)
    invalid(tracked, ("publisher_head", "seq"), 0)
    rows = tracked["evidence"]["per_authority_status"]
    for i, row in enumerate(rows):
        key = TARGET_KEY if row["role"] == "release" else "rel:" + tracked["evidence"]["release_id"] + "|*"
        invalid(tracked, ("per_authority_status", i, "subjects", 0, "key"), key)
    _, many, _ = sample(suite, "D1-many-affected")
    details = many["result"]["diagnostics"]["break_details"]
    assert len(details) > 32
    bad = copy.deepcopy(many["result"])
    bad["diagnostics"]["break_details"] = [dict(details[0], logical_id=f"{i:064x}") for i in range(385)]
    assert sv.validate_against_schema(CONTRACT + "Result", bad) is None
    bad["diagnostics"]["break_details"].append(dict(details[0], logical_id=f"{385:064x}"))
    assert sv.validate_against_schema(CONTRACT + "Result", bad) == "WIRE_MEMBER"


def table_controls() -> None:
    """Tiny input graph proves closure and length checks without loading another fixture corpus."""
    ref = digest({"n": 1})
    pointer = {"$object": ref}
    step0 = {"id": "x", "request": pointer, "expect": pointer}
    case = dict(id="A1-x", steps=[step0], expected_refusal="", expected_verdict="PASS")
    ok = dict(suite=SUITE_NAME[:-5], version=VERSION, cases=[case], objects={ref: {"n": 1}})
    validate_table(ok)
    rejected("duplicate JSON member", lambda: strict_load(b'{"a":0,"a":1}'))
    rejected("duplicate case ID", lambda: validate_table(dict(ok, cases=[case, case])))
    rejected("invalid step IDs", lambda: validate_table(dict(ok, cases=[dict(case, steps=[step0, step0])])))
    for reason, table in (("expanded object digest", {ref: {"n": 2}}),
                          ("missing object", {}), ("cyclic reference", {ref: [pointer]}),
                          ("conflicting reference", {ref: [dict(pointer, extra=1)]}),
                          ("invalid table value", {ref: "x"}),
                          ("unreferenced object", {**ok["objects"], digest([]): []})):
        rejected(reason, lambda: validate_table(dict(ok, objects=table)))
    deep: Any = 0
    for _ in range(100):
        deep = [deep]
    rejected("expansion depth", lambda: validate_table(dict(ok, objects={ref: deep})))
    block = {"x": "!" * 65536}
    table = {digest(block): block, ref: [{"$object": digest(block)}] * 1024}
    rejected("expanded case size", lambda: validate_table(dict(ok, objects=table)))



def product_freeze_controls(suite: J, v: sv.Tier1Verifier) -> None:
    # The checkpoint, log entry and notary readers must make the same
    # historical decision as the producer, without needing a second packet.
    for operation in ("verify_log_checkpoint_v2", "verify_log_entry_v2", "verify_notary_act_v2"):
        for cid in ("D2-retain-together", "D2-provenance-improvement", "D2-retain-cross-height",
                    "D2-retain-handover-linked", "D2-retain-handover-unlinked"):
            case = next(c for c in suite["cases"] if c["id"] == cid)
            store = sv.FencedJournalV2(JID, chain_scope=core.SCOPE, enabled_modules=ALL)
            for index, call in enumerate(case["steps"]):
                req, expected, _ = sample(suite, cid, index)
                if call.get("restart"):
                    store = modules._reopen(store, ALL)
                q = dispatch(req["inputs"], unwrap=True)
                actor = q["acts"][0]["raw_or_env"]["payload"]["actor_id"]
                args = dict(q["acts"][0], expected_log_id=q["log_pins"][actor], chain=q["chain"])
                if operation == "verify_log_checkpoint_v2":
                    del args["raw_or_env"]
                    args["log_ctx"] = take(args["log_ctx"], "head", "predecessor_chain")
                for field in ("eval_height", "horizon_height"):
                    if field in q:
                        args[field] = q[field]
                observed = getattr(v, operation)(**args, journal_v2=store)
                result = expected["result"]
                compare(result["verdict"], observed.verdict, cid)
                compare(result.get("refusal_code", ""), observed.refusal_code or "", cid)
                compare(result["journal_writes"], observed.journal_writes, cid)
                compare(expected["after"], actual_snapshot(store), cid)


def product_controls(suite: J) -> None:
    """Confirm valid but unrelated signatures, plus unchanged PR 4B verdicts and CAS effects."""
    v = sv.Tier1Verifier(*core.SCOPE, enabled_profiles=frozenset({"seallink_v2"}), enabled_modules=ALL)
    product_freeze_controls(suite, v)
    for alg in (ML, SLH):
        request, expected, _ = sample(suite, f"A1-{alg}-unrelated")
        q = dispatch(request["inputs"], unwrap=True)
        act, = q["acts"]
        observed = v.verify_notary_act_v2(**act, chain=q["chain"])
        assert observed.verdict == "ADMIT" and observed.details["target_sha256"] == OTHER
        assert expected["result"]["refusal_code"] == DENY

    public = {RELEASE: v.verify_release_v2, STRICT: v.verify_notarized_release_v2, HARD: v.verify_hardened_gatekeeper_v2}
    # The strict product API stops at the first item error. Only the Curator
    # observation additionally reports the independent, authenticated target.
    for label, expected_code in (("active", DENY), ("gap", DOWN), ("revoked", REVOKED)):
        request, expect, _ = sample(suite, "B2-local-veto-" + label, 2)
        args = dispatch(request["inputs"])
        assert args.pop("verification") == STRICT and args.pop("artifact_identity") == PAIR
        journal = sv.FencedJournalV2(JID, chain_scope=core.SCOPE, enabled_modules=ALL)
        before = actual_snapshot(journal)
        out = v.verify_notarized_release_v2(**args, journal_v2=journal, expected_target_sha256=TARGET)
        assert out.verdict == "REFUSE" and out.refusal_code == expected_code
        assert not out.journal_writes and before == actual_snapshot(journal)
        assert expect["result"]["refusal_code"] == DENY
    for cid in ("A2-no-acts", "A1-ml-dsa-65-package", "B1-hardened", "B2-absent-veto",
                "C2-plain", "C3-reinstatement"):
        case = next(c for c in suite["cases"] if c["id"] == cid)
        journal = sv.FencedJournalV2(JID, chain_scope=core.SCOPE, enabled_modules=ALL)
        for i, call in enumerate(case["steps"]):
            req, want, _ = sample(suite, cid, i)
            args = dispatch(req["inputs"], unwrap=True)
            op = args.pop("verification")
            assert args.pop("artifact_identity") == PAIR
            if op == RELEASE:
                args["acts"] = []
            if call.get("restart"):
                journal = modules._reopen(journal, ALL)
            out = public[op](**args, journal_v2=journal, expected_target_sha256=TARGET)
            result = want["result"]
            compare(result["verdict"], out.verdict, cid)
            compare(result.get("refusal_code", ""), out.refusal_code or "", cid)
            compare(result["journal_writes"], out.journal_writes, cid)
            compare(want["after"], actual_snapshot(journal), cid)



def consumer_closure_control(recorded: dict[tuple[str, str], J]) -> None:
    """A local deny set is an input to this consumer expectation. No Curator process runs here."""
    def subject(act: J) -> tuple[str, ...]:
        return ("seallink-ledger", "act", MAPPING, "seallink_v2", act["act_id"], act["content_addr"])

    def external(step_id: str) -> dict[tuple[str, ...], str]:
        result = recorded["C3-reinstatement", step_id]
        observation = result["diagnostics"] if result["verdict"] == "REFUSE" else result["evidence"]
        return {subject(a): a["withdrawal_status"] for a in observation["presented_acts"]}

    initial = external("active")
    blocked = frozenset(k for k, status in initial.items() if status == "log_revoked")
    assert len(blocked) == 1 and len(initial) == 2 and initial == external("disabled")
    restored = external("restored")
    assert initial.keys() == restored.keys() and set(restored.values()) == {"none"}
    # The same item is externally clear in both controls. A stored local closure still excludes it.
    def eligible(closures):
        return {key for key, state in restored.items() if state == "none" and key not in closures}

    assert eligible(frozenset()) == set(initial)
    assert eligible(blocked) == {key for key, state in initial.items() if state == "none"}


def handoff(suite: J, raw: bytes, recorded: dict[tuple[str, str], J]) -> J:
    """Project the checked response, keeping the exact signed input and prefix in the suite."""
    rows = []
    for case in suite["cases"]:
        for call in case["steps"]:
            req = modules.unpack(call["request"], suite["objects"])
            args = req["inputs"]
            result = recorded[case["id"], call["id"]]
            algorithms = set()
            for node, key, _ in signed_fields(args):
                env = node[key]
                if "raw_hex" in env:
                    env = json.loads(bytes.fromhex(env["raw_hex"]))
                algorithms.add(env["policy"]["alg"])
            policy = dict(enabled_modules=req["enabled_modules"], min_depth=1,
                          heartbeat_max_blocks=144, allow_reinstatement=False,
                          required_veto_authorities=[], log_pins={})
            policy.update({k: v for k, v in args.items() if k in {
                "verification", "policy_cfg", "expected_log_id", "trusted_epoch_anchor",
                "min_depth", "eval_height", "horizon_height", "heartbeat_max_blocks",
                "allow_reinstatement", "required_veto_authorities", "log_pins"}})
            rows.append(dict(case_id=case["id"], step_id=call["id"],
                             profile="seallink_v1" if call.get("disabled") else "seallink_v2",
                             algorithms=sorted(algorithms), input_policy=policy, request=call["request"],
                             expectation=call["expect"], result=result,
                             journal_delta=len(result["journal_writes"])))
    return dict(format="seallink-joint-interop-v2-evidence/1",
                status="converged_evidence_handoff_not_live_curator_qualification",
                source_suite=dict(path="vectors/" + SUITE_NAME, sha256=hashlib.sha256(raw).hexdigest()),
                verification_profile="seallink-artifact-v1", artifact_identity=PAIR, target_sha256=TARGET,
                subject_mapping_version=MAPPING, observations=rows)


def export_bytes(export: J) -> bytes:
    # A complete observation per line permits reviewing a diff without expanding the corpus.
    header = encoded(core.without(export, "observations"))[:-1]
    rows = b",\n".join(b"    " + encoded(item) for item in export["observations"])
    return header + b',\n  "observations": [\n' + rows + b"\n  ]\n}\n"


def consume_links(data: bytes, suite_bytes: bytes) -> None:
    """Independent link reader for the two files after bounded table admission.

    Uses only stdlib JSON and SHA-256. It checks byte and subject bindings, never
    repeats the producer's cryptographic verification or makes a policy decision.
    """
    def check(ok: bool, label: str) -> None:
        if not ok:
            raise ValueError(label)

    def encode(obj):
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, sort_keys=True, allow_nan=False).encode()

    def sha(raw):
        return hashlib.sha256(raw).hexdigest()

    def oid(obj):
        return sha(encode(obj))

    def tag(label, raw):
        h = hashlib.sha256(label.encode()).digest()
        return sha(h + h + raw)

    export = json.loads(data)
    origin = export["source_suite"]
    check(origin == {"path": "vectors/curator-interop-v2.json", "sha256": sha(suite_bytes)}, "source digest")
    pair = export["artifact_identity"]
    target = tag("seallink-artifact-id/1", encode(pair))
    check(target == export["target_sha256"], "package binding")
    check(export["subject_mapping_version"] == "seallink-payload-sha256", "subject mapping")
    suite = json.loads(suite_bytes)
    calls = [(case["id"], call) for case in suite["cases"] for call in case["steps"]]
    rows = export["observations"]
    check(len(rows) == len(calls), "observation count")
    cache = {}

    def expand(value):
        if isinstance(value, list):
            return [expand(v) for v in value]
        if not isinstance(value, dict):
            return value
        if "$object" not in value:
            return {k: expand(v) for k, v in value.items()}
        ref = value["$object"]
        if ref not in cache:
            node = expand(suite["objects"][ref])
            check(oid(node) == ref, "input digest")
            cache[ref] = node
        return cache[ref]

    for row, (cid, call) in zip(rows, calls):
        check((row["case_id"], row["step_id"]) == (cid, call["id"]), "observation order")
        check(row["request"] == call["request"] and row["expectation"] == call["expect"], "packet binding")
        req = expand(row["request"])
        expected = expand(row["expectation"])
        args = req["inputs"]
        chain = args["chain"]
        result = row["result"]
        check(row["journal_delta"] == len(result["journal_writes"]) ==
              expected["after"]["witness"]["pos"] - expected["before"]["witness"]["pos"], "journal delta")
        check(row["input_policy"]["enabled_modules"] == req["enabled_modules"]
              and row["input_policy"]["verification"] == args["verification"], "policy binding")
        facts = result.get("evidence", result.get("diagnostics", {}))
        release = facts if "release_id" in facts else facts.get("release")
        items, proofs = {}, {}

        def index(node):
            if isinstance(node, list):
                for value in node:
                    index(value)
            elif isinstance(node, dict):
                if set(node) == {"raw_hex"}:
                    raw = bytes.fromhex(node["raw_hex"])
                    items[sha(raw)] = json.loads(raw)
                elif {"payload", "policy", "sigs"} <= node.keys():
                    items[oid(node)] = node
                elif "key_str" in node or "leaf_digest" in node:
                    proofs[oid(node)] = node
                else:
                    for value in node.values():
                        index(value)

        index(args)
        addresses = {oid(env["payload"]): addr for addr, env in items.items()}
        if release:
            payload = items[release["content_addr"]]["payload"]
            check(oid(payload) == release["release_id"], "release subject")
            check(payload["target_sha256"] == release["target_sha256"] == target and
                  {k: payload["artifact"][k] for k in pair} == pair, "release package")
            check(all(payload[k] == release["issuer"][k] for k in
                      ("actor_id", "controller_epoch", "role_policy_sha256")), "issuer binding")
        if "evidence" in result:
            check(facts["subject_mapping_version"] == export["subject_mapping_version"]
                  and facts["artifact_identity"] == pair, "evidence mapping")
            check((facts["evidence_mode"] == "seallink_transparency") ==
                  ("per_authority_status" in facts), "direct presence")
        else:
            check("evidence_mode" not in facts, "refusal presence")

        def anchored(anchor, opcode, addr):
            tx = chain["txs"][anchor["txid"]]
            check(tx["block_hash"] == anchor["block_hash"] and
                  tx["confirmed_height"] == anchor["block_height"] == chain["blocks"][anchor["block_hash"]],
                  "block binding")
            prefix = "6a05534c4e4b" + opcode + "2201" + addr
            check(any(out["script_pubkey_hex"].startswith(prefix) for out in tx["outputs"].values()), "anchor binding")

        def checkpoint(cp):
            env = items[cp["content_addr"]]
            p = env["payload"]
            state = {k: v for k, v in p.items() if k != "prev_log_outpoint"}
            check(oid(state) == cp["checkpoint_state_id"] and oid(p) == cp["checkpoint_id"], "checkpoint identity")
            check(all(cp[k] == p[k] for k in ("log_id", "seq", "batch_count", "cumulative_entries_count",
                                             "batch_root", "denials_root", "checkpoints_root")), "checkpoint fields")
            check(all(i in addresses for i in cp["lineage"]["checkpoint_ids"]), "checkpoint lineage")
            anchored(cp, "14", cp["content_addr"])
            return p

        if "release_anchor" in facts:
            anchored(facts["release_anchor"], "09", facts["content_addr"])
        for name in ("publisher_head", "release_checkpoint"):
            if name in facts:
                checkpoint(facts[name])
        for act in facts.get("presented_acts", []):
            p = items[act["content_addr"]]["payload"]
            check(oid(p) == act["act_id"], "act subject")
            check(p["target_sha256"] == act["target_sha256"] == target and
                  p["actor_id"] == act["notary_actor_id"] and p["controller_epoch"] == act["notary_controller_epoch"]
                  and all(p[k] == act[k] for k in ("role_policy_sha256", "claims", "lifecycle", "act_kind")),
                  "act binding")
            if "prior_content_addr" in act:
                prior = items[act["prior_content_addr"]]["payload"]
                check(oid(prior) == p["withdrawn_act_id"] == act["withdrawn_act_id"]
                      and prior["actor_id"] == p["actor_id"] and prior["target_sha256"] == target, "prior subject")
            anchor = act["anchor"]
            if anchor["opcode"] == "0x04":
                anchored(anchor, "04", act["content_addr"])
            else:
                anchored(anchor, "14", anchor["checkpoint_content_addr"])
                proof = proofs[anchor["batch_proof_sha256"]]
                check(proof["leaf_digest"] == tag("seallink-log-entry/2", b"\x01" + bytes.fromhex(act["content_addr"])),
                      "batch issuance")
        for authority in facts.get("per_authority_status", []):
            head = authority["head"]
            p = checkpoint(head)
            check(p["actor_id"] == authority["authority_actor_id"] and p["role"] == authority["role"]
                  and p["log_id"] == authority["log_id"], "authority binding")
            for sub in authority["subjects"]:
                if "issuance" in sub:
                    checkpoint(sub["issuance"])
                if "proof_sha256" in sub:
                    proof = proofs[sub["proof_sha256"]]
                    check(proof["root"] == head["denials_root"] and proof["key_str"] == sub["key"]
                          and sub["status_checkpoint_id"] == head["checkpoint_id"], "status binding")
                    check((proof["state"] == "included") == ("denial_state_seq" in sub), "record presence")
                    if "denial_state_seq" in sub:
                        record = items[sub["record_content_addr"]]["payload"]
                        check(record["state_seq"] == sub["denial_state_seq"], "record sequence")
        check(encode(expected["result"]) == encode(result), "response binding")
    check(len(cache) == len(suite["objects"]), "unused references")



def require_bytes(actual: bytes, target: bytes) -> None:
    if actual != target:
        raise ValueError("non-reproducible joint export")


def handoff_controls(data: bytes, raw: bytes) -> None:
    """Positive and targeted negative offline reads use the same reader as the canonical export."""
    consume_links(data, raw)
    rejected("non-reproducible joint export", lambda: require_bytes(data[:-1] + b" ", data))
    export = json.loads(data)
    rows = export["observations"]
    stale = dict(export, source_suite=dict(export["source_suite"], sha256="f" * 64))
    rejected("source digest", lambda: consume_links(export_bytes(stale), raw))
    skipped = dict(export, observations=rows[1:])
    rejected("observation count", lambda: consume_links(export_bytes(skipped), raw))
    duplicate = dict(export, observations=[rows[1], rows[1], *rows[2:]])
    rejected("observation order", lambda: consume_links(export_bytes(duplicate), raw))
    ev = next(r["result"]["evidence"] for r in rows if r["case_id"] == "A1-ml-dsa-65-package"
              and r["step_id"] == "reviewed")
    ev["presented_acts"][0]["act_id"] = ev["release_id"]
    rejected("act subject", lambda: consume_links(export_bytes(export), raw))


def checked_export(suite: J, raw: bytes, contracts: set[str], recorded: dict[tuple[str, str], J]) -> bytes:
    compare(sorted(map(path_name, signed_paths())), sorted(contracts), "paired signed slots")
    table_controls()
    checker_controls(suite)
    product_controls(suite)
    consumer_closure_control(recorded)
    data = export_bytes(handoff(suite, raw, recorded))
    handoff_controls(data, raw)
    return data


def replay(raw: bytes) -> bytes:
    suite = strict_load(raw)
    validate_table(suite)
    recorded: dict[tuple[str, str], J] = {}
    contracts: set[str] = set()
    for case in suite["cases"]:
        actual = execute_case(case, suite, contracts=contracts, recorded=recorded)
        compare((case["expected_verdict"], case["expected_refusal"]), actual, case["id"])
    return checked_export(suite, raw, contracts, recorded)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the deterministic suite and handoff")
    args = parser.parse_args()
    path, output = ROOT / "vectors" / SUITE_NAME, ROOT / HANDOFF
    raw = modules.serialize(build_suite()).encode("utf-8") if args.write else path.read_bytes()
    data = replay(raw)
    if args.write:
        path.write_bytes(raw)
        output.write_bytes(data)
    else:
        require_bytes(output.read_bytes(), data)
    for name, blob in ((SUITE_NAME, raw), (HANDOFF, data)):
        print(name, len(blob), hashlib.sha256(blob).hexdigest())


if __name__ == "__main__":
    main()
