"""Joint ADRs 1 and 5. Producer, provider frame and locked consumer are separate boundaries."""

from __future__ import annotations

import copy
import csv
import fcntl
import json
import sys
from dataclasses import dataclass
from pathlib import Path

import build_curator_interop_v2_suite as suite16
import seallink_ref as sl
import seallink_verifier as sv
from joint_common import (
    MAPPING,
    ROOT,
    Invalid,
    J,
    Results,
    decision,
    digest,
    encoded,
    equal,
    local,
    observed,
    read,
    require,
    sha,
    upstream,
    write,
)
from joint_host import Host
from joint_pins import ISSUER_POLICIES, suite_issuer

PACKAGE = {
    "scheme": "works.relux.curator/dir-tree-sha256",
    "digest": "82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d",
}
TARGET = "3b94482f20c10578d806133b1824239dc4bc604da81bb1728db25132e22d3105"
PUBLICATION = "A1-ml-dsa-65-package/published"
HARDENED = "B1-hardened/three-heads"
PERMANENT = "TRUST_REVOKED_PERMANENT"
DENIED = "ARTIFACT_POLICY_DENIED"
STRICT = dict(require_complete_veto=True, notary_quorum=2, claims=["reproducible", "audited"])
ORACLE = Path(__file__).with_name("joint_suite16.tsv")


def family(case: str) -> str:
    if case in (
        "A1-byte-pair",
        "A1-registered-params",
        "A1-sha512-local",
        "A1-short",
        "A1-params",
        "A1-unregistered",
        "A1-mismatch",
        "A1-inconsistent",
    ):
        return "F1"
    return {"A": "F2", "B": "F3", "C": "F4", "D": "F4"}[case[0]]


def plan():
    """Preflight independent-store expectations. Explicit heights are tested separately too."""
    with ORACLE.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    require(len(rows) == len({(r["case_id"], r["step_id"]) for r in rows}) == 470, "Suite 16 plan")
    for row in rows:
        a = row["producer"]
        b = row["consumer_code"]
        expected = dict(
            A=upstream("" if a == "ADMIT" else a, int(row["producer_writes"])),
            B=local("" if b == "-" else b, int(row["consumer_writes"]), verdict=row["consumer"]),
        )
        kinds = row["kinds"]
        yield (row["case_id"], row["step_id"]), expected, ([] if kinds == "-" else kinds.split(","))


# Bind all 470 case/step pairs from the pinned plan before any producer call.
SUITE_PINS = {case + "/" + step: suite_issuer(case) for (case, step), _, _ in plan()}
SUITE_PINS.update({"wire/" + code: SUITE_PINS[PUBLICATION] for code in ("WIRE_MEMBER", "WIRE_TYPE")})


def _env(value):
    return json.loads(bytes.fromhex(value["raw_hex"])) if "raw_hex" in value else value


def _producer(result: J) -> J:
    return decision(result["verdict"], result.get("refusal_code"), len(result["journal_writes"]))


@dataclass
class Observation:
    name: str
    q: J
    result: J
    algorithms: list[str]
    before: J
    after: J
    source: str = "suite"

    @property
    def issuer_pin(self):
        return ISSUER_POLICIES["trace11"] if self.source == "trace" else SUITE_PINS[self.name]

    @property
    def data(self):
        return self.result.get("evidence", self.result.get("diagnostics", {}))

    @property
    def historical(self):
        return any(k in self.q for k in ("eval_height", "horizon_height"))

    def verify(self) -> None:
        r = self.result
        if r["verdict"] == "ADMIT":
            equal(sorted(r), ["evidence", "journal_writes", "operation", "verdict"], self.name + " shape")
            ev, env = r["evidence"], _env(self.q["raw_or_env"])
            p = env["payload"]
            equal(ev["subject_mapping_version"], MAPPING, "payload mapping")
            equal(
                [ev[k] for k in ("product", "version", "sequence", "target_sha256")],
                [p[k] for k in ("product", "version", "sequence", "target_sha256")],
                self.name + " publication",
            )
            equal(
                ev["issuer"],
                dict(
                    name=self.q["name"], **{k: p[k] for k in ("actor_id", "controller_epoch", "role_policy_sha256")}
                ),
                self.name + " issuer",
            )
            equal(
                [ev["artifact_identity"], ev["target_sha256"], ev["release_id"], ev["content_addr"]],
                [PACKAGE, TARGET, sha(sl.jcs_encode(p)), sha(sl.jcs_encode(env))],
                self.name + " release",
            )
            acts = {_env(a["raw_or_env"])["payload"]["actor_id"]: [] for a in self.q["acts"]}
            for a in self.q["acts"]:
                signed = _env(a["raw_or_env"])
                acts[signed["payload"]["actor_id"]].append(
                    (sha(sl.jcs_encode(signed["payload"])), sha(sl.jcs_encode(signed)))
                )
            for a in ev["presented_acts"]:
                require((a["act_id"], a["content_addr"]) in acts[a["notary_actor_id"]], self.name + " act IDs")
                equal(a["target_sha256"], TARGET, "act target")
            if ev["evidence_mode"] == "seallink_direct_release":
                require(
                    ev["veto_coverage"] in ("none", "presented_only")
                    and not {"per_authority_status", "publisher_head", "release_checkpoint"}.intersection(ev),
                    self.name + " invented coverage",
                )
        else:
            allowed = {"verdict", "operation", "refusal_code", "journal_writes"}
            if "diagnostics" in r:
                allowed.add("diagnostics")
                equal(r["diagnostics"]["reason"], r["refusal_code"], self.name + " diagnostics")
            equal(sorted(r), sorted(allowed), self.name + " refusal shape")
            require(
                all(
                    e["kind"] in ("log-freeze", "log-compromised", "controller-closure", "item-withdrawal")
                    for e in r["journal_writes"]
                ),
                self.name + " provisional refusal write",
            )
        if self.data:
            equal(self.data["observation_point"], suite16.observation(self.q), self.name + " pinned ledger")
        if self.source == "suite" and self.historical:
            equal(self.before, self.after, self.name + " historical producer write")


def produce():
    raw = (ROOT / "vectors/curator-interop-v2.json").read_bytes()
    corpus = suite16.strict_load(raw)
    handoff = read(ROOT / "conformance/joint-interop-v2-evidence.json")
    rows = list(plan())
    equal([len(corpus["cases"]), len(handoff["observations"])], [191, 470], "Suite 16 inventory")
    outputs, snapshots = {}, {}
    for case in corpus["cases"]:
        store = None
        for call in case["steps"]:
            request = suite16.modules.unpack(call["request"], corpus["objects"])
            expected = suite16.modules.unpack(call["expect"], corpus["objects"])
            enabled = request["enabled_modules"]
            if store is None:
                store = sv.FencedJournalV2(suite16.JID, chain_scope=suite16.core.SCOPE, enabled_modules=enabled)
            if call.get("restart"):
                store = suite16.modules._reopen(store, enabled)
            require(frozenset(enabled) == store.enabled_modules, "module change without restart")
            # Only the published disabled-profile isolation control selects the legacy reader.
            profiles = frozenset({"seallink_v1" if call.get("disabled") else "seallink_v2"})
            reader = sv.Tier1Verifier(*suite16.core.SCOPE, enabled_profiles=profiles, enabled_modules=enabled)
            key = case["id"], call["id"]
            before = suite16.actual_snapshot(store)
            outputs[key] = suite16.check_step(reader, store, request, expected, call)
            snapshots[key] = before, suite16.actual_snapshot(store)
        result = outputs[key]
        equal(
            ("PASS" if result["verdict"] == "ADMIT" else "REFUSE", result.get("refusal_code", "")),
            (case["expected_verdict"], case["expected_refusal"]),
            case["id"],
        )
    # Compare every producer byte, the signed-field links, and not just the final decisions.
    rebuilt = suite16.handoff(corpus, raw, outputs)
    require(
        suite16.export_bytes(rebuilt) == (ROOT / "conformance/joint-interop-v2-evidence.json").read_bytes(),
        "Suite 16 producer handoff",
    )
    equal(list(outputs), [k for k, _, _ in rows], "Suite 16 case order")
    cases = {(c["id"], s["id"]): s for c in corpus["cases"] for s in c["steps"]}
    observations = {}
    for (key, expected, _), exported in zip(rows, handoff["observations"], strict=True):
        call = cases[key]
        request = suite16.modules.unpack(call["request"], corpus["objects"])
        name = "/".join(key)
        equal([exported["case_id"], exported["step_id"]], key, name + " link")
        measured = outputs[key]
        equal(_producer(measured), expected["A"], name + " producer")
        equal(measured, exported["result"], name + " handoff")
        item = Observation(name, request["inputs"], measured, exported["algorithms"], *snapshots[key])
        item.verify()
        observations[name] = item
    refusals = [o.result for o in observations.values() if o.result["verdict"] == "REFUSE"]
    equal(
        [
            len(refusals),
            sum("diagnostics" not in r for r in refusals),
            sum(bool(r["journal_writes"]) for r in refusals),
            sum(len(r["journal_writes"]) for r in refusals),
        ],
        [304, 30, 66, 73],
        "Suite 16 refusal inventory",
    )
    return observations


def _fact_id(change: J):
    kind = change["kind"]
    keys = {
        "log-freeze": ("log_id", "break_id"),
        "item-withdrawal": ("act_id",),
        "controller-closure": ("break_id",),
        "log-compromised": ("log_id",),
    }
    return (kind, *(change[k] for k in keys[kind]))


class IssuerMismatch(Invalid):
    """The adapter evaluated a valid publication outside the host's configured trust."""

    def __init__(self, request, frame, answer):
        super().__init__("release issuer policy mismatch")
        self.request, self.frame, self.answer = request, frame, answer


class Store:
    """One file per policy lane. Reopen and re-read under the same lock on every call."""

    def __init__(self, directory: Path, name: str, closures=()):
        self.path = directory / (name + ".json")
        self.lock = directory / (name + ".lock")
        require(not self.path.exists(), "refuse to reinitialize local trust state")
        write(self.path, encoded(dict(facts=[], heads=[], closures=list(closures))))

    def call(
        self,
        host: Host,
        obs: Observation,
        expected: J,
        *,
        explicit=False,
        policy=None,
        cli=False,
        identity=PACKAGE,
        header=None,
        issuer_pin=None,
    ):
        with self.lock.open("a+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            before = read(self.path)
            configured = obs.issuer_pin if issuer_pin is None else issuer_pin
            request, payload = provider_request(obs, before, policy or {}, explicit, identity, header, configured)
            require(
                host.api("schema", dict(name="TrustVerifierVerifyArtifactRequest", value=payload)),
                obs.name + " original request schema",
            )
            answer = host.api("artifact", request)
            equal(observed(answer), expected, obs.name + " Curator decision")
            if cli:
                equal(host.cli("consume-artifact-v2", request), answer, obs.name + " consumer API/CLI")
            frame = host.api("project", {k: request[k] for k in ("result", "algorithms", "context")})
            check_frame(obs, frame, request["context"])
            out = answer["outputs"]
            delta = out.get("delta", [])
            equal(len(delta), out["writes"], obs.name + " authorized writes")
            if "producer_verdict" in out:
                equal(out["producer_verdict"], obs.result["verdict"], obs.name + " projected verdict")
            if explicit:
                equal(delta, [], obs.name + " read-only consumer")
            if answer["verdict"] != "admit":
                require(all(e["kind"] != "log-head" for e in delta), "provisional head on refusal")
            # Curator sees the request digest. Only the host can check its original trust anchor.
            # Reject a mismatch while holding the lock, before applying even one proposed head.
            if obs.result["verdict"] == "ADMIT":
                env = _env(obs.q["raw_or_env"])
                signed = sha(sl.jcs_encode(env["policy"]))
                issued = frame["payload"]["issuer"]["role_policy_sha256"]
                equal([issued, env["payload"]["role_policy_sha256"]], [signed, signed], "signed issuer policy")
                (anchor,) = payload["trust_anchors"]
                equal(anchor["roles"], ["release_issuer"], "release issuer role")
                if anchor["policy_sha256"] != configured or issued != configured:
                    raise IssuerMismatch(request, frame, answer)
            heads = {h["log_id"]: h for h in before["heads"]}
            facts = {_fact_id(f): f for f in before["facts"]}
            for change in delta:
                if change["kind"] == "log-head":
                    head = change["head"]
                    heads[head["log_id"]] = head
                else:
                    facts[_fact_id(change)] = change
            after = dict(before, heads=list(heads.values()), facts=list(facts.values()))
            if delta:
                require(before != after, obs.name + " redundant write")
                write(self.path, encoded(after))
            equal(read(self.path), after, obs.name + " consumer reopen")
        return request, frame, answer, before, after


def provider_request(obs, stored, policy, explicit, identity, header, issuer_pin=None):
    # Build the authenticated request exclusively from operator policy and input ChainView.
    # No issuer, request digest, time, or peer decision is copied from a provider response.
    pin = obs.issuer_pin if issuer_pin is None else issuer_pin
    anchors = [dict(key_id="release-signing", roles=["release_issuer"], policy_sha256=pin)]
    state = dict(
        type="curator-trust-state/2",
        durable_closures=stored["closures"],
        log_high_water_marks=stored["heads"],
        anchor_set_digest="sha256:" + sha(b"curator-anchor-set-digest/2\0" + encoded(anchors)),
    )
    q = obs.q
    chain = q["chain"]
    payload = dict(
        artifact_identity=identity,
        trust_anchors=anchors,
        trust_state=state,
        crypto_policy={"min_suite": "pqc-only"},
        now_utc=chain["now"],
    )
    ctx = dict(
        authenticated=True,
        provider_id="sl-ver",
        operation_id=sha(obs.name.encode())[:32],
        request_digest="sha256:" + digest(dict(operation="verify-artifact", payload=payload)),
        network=chain["network"],
        genesis=chain["genesis"],
        now_utc=chain["now"],
    )
    if explicit:
        horizon = q.get("horizon_height", chain["tip_height"])
        ctx.update(eval_height=q.get("eval_height", horizon), horizon_height=horizon)
    if header is not None:
        ctx["authenticated_header"] = header
    return dict(
        artifact_identity=identity,
        result=obs.result,
        context=ctx,
        algorithms=obs.algorithms,
        policy=policy,
        facts=stored["facts"],
        trust_state=state,
    ), payload


def check_frame(obs: Observation, frame: J, ctx: J) -> None:
    equal(frame["binding"], {"request_digest": ctx["request_digest"]}, "provider binding")
    equal(
        [frame[k] for k in ("type", "role", "operation", "direction", "operation_id", "provider_id")],
        [
            "curator-provider-envelope/2",
            "trust-verifier/1",
            "verify-artifact",
            "response",
            ctx["operation_id"],
            ctx["provider_id"],
        ],
        "full frame",
    )
    payload = frame["payload"]
    if obs.result["verdict"] == "REFUSE":
        equal(payload, {"diagnostics": obs.data} if obs.data else {}, "closed refusal projection")
        return
    equal({k: payload[k] for k in obs.data}, obs.data, obs.name + " lossy mapping")
    equal(
        [payload["witness_verified"], payload["witness_key_ids"], payload["algorithms_used"]],
        [False, [], obs.algorithms],
        "unwarranted witness or scheme",
    )
    if "publisher_head" in payload:
        head = payload["publisher_head"]
        equal(
            [payload["checkpoint_digest"], payload["tree_size"], payload["checkpoint_seq"]],
            ["sha256:" + head["content_addr"], head["seq"] - 1, head["seq"]],
            "checkpoint fields",
        )
        require(head["checkpoint_state_id"] != head["content_addr"], "checkpoint identity collision")
        for row in payload["per_authority_status"]:
            equal(row["log_id"], row["head"]["log_id"], "authority log binding")
            for subject in row["subjects"]:
                equal("denial_state_seq" in subject, "record_content_addr" in subject, "denial sequence presence")
                if "denial_state_seq" in subject:
                    require(subject["denial_state_seq"] > 0, "nonpositive denial sequence")
    if "authenticated_header" not in ctx:
        require("checkpoint_age_seconds" not in payload, "unauthenticated checkpoint age")


def _record(results, group, name, obs, expected, event, *, detailed=False):
    request, frame, response, before, after = event
    payload = frame["payload"]
    out = response["outputs"]
    context = request["context"]
    proof = dict(
        source=obs.name,
        input_sha256=digest(obs.q),
        result_sha256=digest(obs.result),
        policy=request["policy"],
        context=context,
        frame_sha256=digest(frame),
        frame_bytes=len(encoded(frame)),
        response_sha256=digest(response),
        producer_delta=[
            dict(kind=e["kind"], pos=e["pos"], entry_sha256=digest(e)) for e in obs.result["journal_writes"]
        ],
        consumer_delta=out.get("delta", []),
        obligations=out.get("obligations", []),
        producer_before=digest(obs.before),
        producer_after=digest(obs.after),
        consumer_before=digest(before),
        consumer_after=digest(after),
        observation_point=obs.data.get("observation_point"),
        ledger=obs.source,
    )
    if detailed:
        proof.update(
            original={k: v for k, v in obs.data.items() if k not in ("observation_point", "issues")},
            mapped={k: v for k, v in payload.items() if k not in obs.data and k != "diagnostics"},
            closure_facts=after["facts"],
        )
    results.add(group, name, expected, dict(A=_producer(obs.result), B=observed(response)), **proof)


def baseline(host, results, observations):
    for i, ((case, step), expected, kinds) in enumerate(plan()):
        name = case + "/" + step
        obs = observations[name]
        # The preflight also used E == H to request a separate current evaluation.
        # Distinguish that experiment from the explicit time supplied by the original host.
        point = obs.data.get("observation_point", {})
        same_height = bool(point) and point["eval_height"] == point["block_height"]
        if obs.historical and same_height:
            control = Store(host.work, f"current-{i}").call(host, obs, expected["B"])
            _record(results, family(case), "current/" + name, obs, expected, control)
            prior = expected["B"]
            expected = dict(
                expected,
                B=local(
                    prior["refusal_code"],
                    verdict="pending_close" if prior["verdict"] == "close" else prior["verdict"],
                ),
            )
            kinds = []
        event = Store(host.work, f"independent-{i}").call(
            host, obs, expected["B"], explicit=obs.historical, cli=True
        )
        equal([e["kind"] for e in event[2]["outputs"].get("delta", [])], kinds, name + " projected delta")
        _record(
            results,
            family(case),
            "suite16/" + name,
            obs,
            expected,
            event,
            detailed=name in (PUBLICATION, HARDENED, "A1-sha512-local/invalid", "D2-retain-cross-height/live"),
        )


def _ordered_policy(obs):
    actors = obs.q["required_veto_authorities"]
    pinned = sorted(a["authority_actor_id"] for a in actors)
    require(len(set(pinned)) == 2 and all(a["role"] == "notary" for a in actors), "notary pins")
    return dict(STRICT, required_notaries=pinned, veto_authorities=pinned)


def _three_heads(obs):
    rows = obs.data["per_authority_status"]
    equal(sorted(r["role"] for r in rows), ["notary", "notary", "release"], "authority grouping")
    require(all(r["fresh"] for r in rows) and len({r["log_id"] for r in rows}) == 3, "independent fresh heads")
    actual = sorted(
        (r["authority_actor_id"], r["log_id"])
        for r in rows
        if r["role"] == "notary"
        and "target" in r["coverage"]
        and any(s["key"] == "target:" + TARGET + "|*" and s["status"] == "clear" for s in r["subjects"])
    )
    equal(
        actual,
        sorted((a["authority_actor_id"], a["log_id"]) for a in obs.q["required_veto_authorities"]),
        "complete target coverage",
    )
    equal(obs.data["veto_coverage"], "complete", "veto coverage")


def _issuer_control(host, results, hard):
    """The same three proposed heads must stay uncommitted under a different issuer pin."""
    wrong = ISSUER_POLICIES["slh-dsa-sha2-192s"]
    require(wrong != hard.issuer_pin, "ineffective issuer control")
    expected = dict(A=upstream(writes=3), B=local(writes=3))
    store = Store(host.work, "issuer-mismatch")
    before = store.path.read_bytes()
    try:
        store.call(host, hard, expected["B"], issuer_pin=wrong, cli=True)
    except IssuerMismatch as mismatch:
        after = store.path.read_bytes()
        require(before == after, "mismatched issuer advanced trust")
        answer = mismatch.answer
        results.add(
            "F2",
            "issuer/policy-mismatch",
            expected,
            dict(A=_producer(hard.result), B=observed(answer)),
            source=hard.name,
            result_sha256=digest(hard.result),
            context=mismatch.request["context"],
            frame_sha256=digest(mismatch.frame),
            response_sha256=digest(answer),
            configured_policy_sha256=wrong,
            issuer_policy_sha256=mismatch.frame["payload"]["issuer"]["role_policy_sha256"],
            proposed_delta=answer["outputs"]["delta"],
            host_rejection=str(mismatch),
            consumer_delta=[],
            consumer_before=sha(before),
            consumer_after=sha(after),
        )
    else:
        raise Invalid("host accepted a mismatched issuer")


def _local_policies(host, results, observations):
    """Change only local reliance on identical admitted evidence with independent empty stores."""
    single = observations["B1-batch-2-to-0/two"]
    hard = observations[HARDENED]
    policy = _ordered_policy(hard)
    extra = sha(b"Independent review extra required notary")
    require(extra not in policy["veto_authorities"], "veto authority already present")
    missing = dict(policy, veto_authorities=policy["veto_authorities"] + [extra])
    unavailable = "TRUST_VERIFICATION_UNAVAILABLE"
    for name, obs, count, trust, code in (
        ("publication", single, 1, {}, ""),
        ("complete-veto", single, 1, dict(require_complete_veto=True), unavailable),
        ("two-notaries", hard, 3, policy, ""),
        ("extra-veto", hard, 3, missing, unavailable),
        ("quorum-three", hard, 3, dict(policy, notary_quorum=3), DENIED),
    ):
        expected = dict(A=upstream(writes=count), B=local(code, 0 if code else count))
        store = Store(host.work, "local-" + name)
        before = store.path.read_bytes()
        event = store.call(host, obs, expected["B"], policy=trust, cli=True)
        equal(store.path.read_bytes() == before, bool(code), "local trust file change")
        _record(results, "F3", "local/" + name, obs, expected, event)


def ordered(host, results, observations):
    # Counts name only newly committed local facts. A repeated obligation can have delta zero.
    updates = {
        "B1-batch-2-to-0": [1, 1],
        "B1-hardened": [3, 0],
        "B1-omitted": [0],
        "C2-upgrade": [1, 0, 1, 0, 0, 0, 0],
        "C3-reinstatement": [0, 0, 2],
        "D2-retain-cross-height": [2] + [0] * 8,
    }
    for case, counts in updates.items():
        store = Store(host.work, case)
        expected_rows = [(step, exp) for (cid, step), exp, _ in plan() if cid == case]
        for (step, pair), count in zip(expected_rows, counts, strict=True):
            obs = observations[case + "/" + step]
            policy = _ordered_policy(obs) if case == "B1-hardened" else {}
            expected = dict(pair, B=dict(pair["B"], writes=count))
            event = store.call(host, obs, expected["B"], explicit=obs.historical, policy=policy, cli=True)
            frame, response, after = event[1], event[2], event[4]
            if case == "B1-batch-2-to-0":
                data = frame["payload"]
                seq = 1 if step == "two" else 2
                equal(
                    [
                        data["checkpoint_seq"],
                        data["tree_size"],
                        data["publisher_head"]["batch_count"],
                        data["publisher_head"]["cumulative_entries_count"],
                        len(data["per_authority_status"]),
                        data["veto_coverage"],
                    ],
                    [seq, seq - 1, 2 if seq == 1 else 0, 2, 1, "none"],
                    "heartbeat",
                )
            if case == "B1-hardened":
                _three_heads(obs)
                equal(len(after["heads"]), 3, "three marks after restart")
            if case == "C2-upgrade":
                (fact,) = after["facts"]
                equal(fact["cause_verified"], step not in ("pending", "mismatch"), "cause attribution")
                equal(fact["kind"], "item-withdrawal", "act-scoped closure")
                if step == "pending":
                    original = [fact[k] for k in ("act_id", "spend_txid", "cause_commitment")]
                equal([fact[k] for k in ("act_id", "spend_txid", "cause_commitment")], original, "changed spend")
                require(
                    all(o["closure_scope"].startswith("act:") for o in response["outputs"]["obligations"]),
                    "global ban from act withdrawal",
                )
            if case == "D2-retain-cross-height":
                if step == "live":
                    equal(obs.data["break_status"], "none", "freeze vs release break")
                    require("break_details" not in obs.data, "invented role break")
                    ids = {
                        f["break_id"]: (f["cutoff_height"], f["confirmation_height"])
                        for f in obs.data["log_failures"]
                    }
                    equal(sorted(ids.values()), [(104, 109), (105, 108)], "two independent freezes")
                equal(
                    {f["break_id"]: (f["cutoff_height"], f["confirmation_height"]) for f in after["facts"]},
                    ids,
                    "persist paired freeze heights",
                )
            _record(results, family(case), "ordered/" + obs.name, obs, expected, event, detailed=True)
            if not obs.historical:
                # Re-evaluate the very same producer bytes under a read-only consumer clock.
                code = pair["B"]["refusal_code"]
                verdict = "pending_close" if pair["B"]["verdict"] == "close" else pair["B"]["verdict"]
                dry = dict(pair, B=local(code, verdict=verdict))
                check = Store(host.work, "explicit-" + case + "-" + step)
                probe = check.call(host, obs, dry["B"], explicit=True, policy=policy)
                equal(probe[0]["result"], event[0]["result"], "consumer time changed producer")
                _record(results, family(case), "explicit/" + obs.name, obs, dry, probe)


def _frame_controls(host, results, pub, hard, bare):
    # Vary the message after the authenticated host has constructed its request.
    def probe(group, name, obs, request, code, *, size=0):
        expected = dict(
            A=upstream("WIRE_MEMBER") if obs is bare else upstream(writes=3 if obs is hard else 0), B=local(code)
        )
        wire = request.get("envelope", request.get("result"))
        reply = host.api("artifact", request)
        equal(host.cli("consume-artifact-v2", request), reply, name + " CLI")
        if size:
            equal(len(encoded(wire)), size, name + " complete response size")
        results.add(
            group,
            name,
            expected,
            dict(A=_producer(obs.result), B=observed(reply)),
            source=obs.name,
            request_digest=request["context"]["request_digest"],
            frame_bytes=len(encoded(wire)),
            outer_bytes=len(encoded(request)),
            input_sha256=digest(wire),
            response=reply,
        )

    empty = dict(heads=[], facts=[], closures=[])
    for obs in (pub, hard, bare):
        q, _ = provider_request(obs, empty, {}, False, PACKAGE, None)
        frame = host.api("project", {k: q[k] for k in ("result", "algorithms", "context")})
        original = {k: v for k, v in q.items() if k not in ("result", "algorithms")}
        if obs is pub:
            require(
                host.api("schema", dict(name="TrustVerifierVerifyArtifactResponse", value=frame["payload"])),
                "response schema",
            )
            probe(
                "F2",
                "frame/unexpected-member",
                obs,
                dict(original, envelope=dict(frame, payload=dict(frame["payload"], extra=True))),
                "WIRE_MEMBER",
            )
            probe(
                "F2",
                "frame/request-binding",
                obs,
                dict(original, envelope=dict(frame, binding={"request_digest": "sha256:" + "0" * 64})),
                "PROVIDER_PROTOCOL_ERROR",
            )
            probe(
                "F2",
                "frame/unauthenticated",
                obs,
                dict(original, envelope=frame, context=dict(q["context"], authenticated=False)),
                "TRUST_VERIFICATION_UNAVAILABLE",
            )
            for size, code in ((4194304, ""), (4194305, "WIRE_SIZE")):
                groups = {str(i): ["x" * 4096] * (64 if i < 15 else 62) for i in range(16)}
                groups["tail"] = ""
                full = dict(frame, extensions={"non_critical": {"curator.example/padding": groups}})
                tail = size - len(encoded(full))
                require(0 <= tail <= 4096, "invalid frame padding")
                groups["tail"] = "x" * tail
                probe("F2", f"frame/{size}", obs, dict(original, envelope=full), code, size=size)
        elif obs is hard:
            probe(
                "F3",
                "frame/false-witness",
                obs,
                dict(original, envelope=dict(frame, payload=dict(frame["payload"], witness_verified=True))),
                "WIRE_MEMBER",
            )
        else:
            require("diagnostics" not in obs.result, "bare refusal expected")
            for key, value in (
                ("diagnostics", None),
                ("evidence", pub.data),
                ("evidence_mode", "seallink_direct_release"),
            ):
                probe("F4", "refusal/" + key, obs, dict(q, result=dict(obs.result, **{key: value})), "WIRE_MEMBER")


def controls(host, results, observations):
    pub, hard, bare = (observations[k] for k in (PUBLICATION, HARDENED, "A1-sha512-local/invalid"))
    # Validate parameters locally. A different algorithm cannot be squeezed into a 32-byte target.
    for item, accepted in (("A1-registered-params/pair-only", True), ("A1-sha512-local/invalid", False)):
        obs = observations[item]
        pair = obs.q["artifact_identity"]
        expected = dict(A=upstream("" if accepted else "WIRE_MEMBER"), B=local("" if accepted else "WIRE_MEMBER"))
        valid = host.api("target", dict(artifact_identity=pair))
        equal(observed(valid), local(), "Curator local identity")
        boundary = host.api("target", dict(artifact_identity=pair, boundary="seallink"))
        if accepted:
            equal(sl.artifact_target_id(pair), TARGET, "producer tagged target")
            equal(valid["outputs"]["target_sha256"], TARGET, "local tagged target")
            equal(boundary["outputs"]["target_sha256"], TARGET, "interchange target")
        else:
            equal([pair["scheme"], len(pair["digest"])], ["works.relux.curator/dir-tree-sha512", 128], "SHA512")
            require(
                "diagnostics" not in obs.result and not obs.result["journal_writes"], "early refusal leaked facts"
            )
            for changed in (dict(pair, digest=pair["digest"][:64]), dict(PACKAGE, digest=pair["digest"])):
                equal(
                    observed(host.api("target", dict(artifact_identity=changed))),
                    local("WIRE_MEMBER"),
                    "truncation or relabeling",
                )
        results.add(
            "F1",
            "identity/" + item,
            expected,
            dict(A=_producer(obs.result), B=observed(boundary)),
            original=pair,
            curator_local=valid,
            interchange=boundary,
            producer_sha256=digest(obs.result),
        )
    for group, label, options, code in (
        ("F1", "local-target", dict(identity=dict(PACKAGE, digest="1" * 64)), "TICKET_PROOF_INVALID"),
        ("F3", "direct-strict", dict(policy={"require_complete_veto": True}), DENIED),
        (
            "F3",
            "bound-consent",
            dict(
                policy=dict(
                    requires_consent=True,
                    granted_digest="sha256:" + TARGET,
                    granted_subject_id=pub.data["release_id"],
                )
            ),
            "",
        ),
        (
            "F3",
            "wrong-subject",
            dict(
                policy=dict(
                    requires_consent=True,
                    granted_digest="sha256:" + TARGET,
                    granted_subject_id=pub.data["content_addr"],
                )
            ),
            "INTERACTION_REQUIRED",
        ),
    ):
        expected = dict(A=upstream(), B=local(code))
        event = Store(host.work, label).call(host, pub, expected["B"], **options)
        _record(results, group, label, pub, expected, event, detailed=True)

    # Native release wire refusals and the consumer's mapped surface are distinct contracts.
    modules = suite16.ALL
    verifier = sv.Tier1Verifier(
        *suite16.core.SCOPE, enabled_modules=modules, enabled_profiles=frozenset({"seallink_v2"})
    )
    for change, a, b in (
        ({"type": "seallink-notary/2"}, "WIRE_TYPE", DENIED),
        ({"extra": True}, "WIRE_MEMBER", "WIRE_MEMBER"),
    ):
        expected = dict(A=upstream(a), B=local(b))
        q = copy.deepcopy(pub.q)
        env = q["raw_or_env"]
        env["payload"].update(change)
        equal(verifier.verify_wire_v2(sl.jcs_encode(env), expected_type="seallink-release/2"), [False, a], "wire")
        journal = sv.FencedJournalV2(suite16.JID, chain_scope=suite16.core.SCOPE, enabled_modules=modules)
        before = suite16.actual_snapshot(journal)
        answer = verifier.build_curator_artifact_evidence_v2(**suite16.dispatch(q), journal_v2=journal)
        result = dict(
            operation=suite16.OP,
            verdict=answer.verdict,
            refusal_code=answer.refusal_code,
            journal_writes=answer.journal_writes,
            **answer.details,
        )
        obs = Observation("wire/" + a, q, result, pub.algorithms, before, suite16.actual_snapshot(journal))
        equal(obs.before, obs.after, a + " partial write")
        obs.verify()
        event = Store(host.work, a).call(host, obs, expected["B"], cli=True)
        equal(
            event[2]["outputs"],
            dict(writes=0, obligations=[], delta=[], producer_verdict="REFUSE", producer_refusal_code=a),
            a + " full consumer response",
        )
        _record(results, "F2", obs.name, obs, expected, event)
    _frame_controls(host, results, pub, hard, bare)
    _equivocation(host, results, observations)
    _issuer_control(host, results, hard)
    _local_policies(host, results, observations)


def _equivocation(host, results, observations):
    first, second = (observations["B1-batch-2-to-0/" + s] for s in ("two", "heartbeat"))
    original = Store(host.work, "fork-original").call(host, first, local(writes=1))[4]["heads"][0]
    for name, obs, patch in (
        ("conflict-root", first, dict(denials_root="1" * 64)),
        ("conflict-state", first, dict(checkpoint_state_id="2" * 64)),
        ("same-root", second, dict(checkpoints_root=second.data["publisher_head"]["checkpoints_root"])),
        ("total-shrink", second, dict(cumulative_entries_count=3)),
        ("total-growth", second, dict(cumulative_entries_count=1)),
    ):
        expected = dict(A=upstream(writes=1), B=local("TRUST_LOG_COMPROMISED", 1, verdict="close"))
        store = Store(host.work, "fork-" + name)
        write(store.path, encoded(dict(heads=[dict(original, **patch)], facts=[], closures=[])))
        event = store.call(host, obs, expected["B"])
        equal(event[4]["heads"], event[3]["heads"], "provisional fork mark")
        equal(event[4]["facts"][0]["kind"], "log-compromised", "fork fact")
        _record(results, "F3", "equivocation/" + name, obs, expected, event, detailed=True)


# Three ordered stores. A current request has no consumer height selectors even
# though the recorded producer invocation contains its two exact heights.
TRACE = (
    ("direct", 1446, 1446, "", 0, "", "admit"),
    ("withheld", 1447, 1447, "", 1, "", "admit"),
    ("attributed", 1447, 1447, "", 1, "", "admit"),
    ("retry", 1447, 1447, "", 0, "", "admit"),
    ("strict", 1447, 1447, "CRED_REVOKED_FOR_CAUSE", 0, PERMANENT, "close"),
    ("batch", 1448, 1448, "", 1, "", "admit"),
    ("heartbeat", 1449, 1449, "", 1, "", "admit"),
    ("hardened", 1450, 1450, "", 3, "", "admit"),
    ("veto", 1451, 1451, DENIED, 0, DENIED, "refuse"),
    ("reinstated", 1452, 1452, "", 1, "", "admit"),
    ("freeze", 1454, 1454, "CRED_ISSUER_CLOSED", 1, PERMANENT, "close"),
    ("retry-freeze", 1454, 1454, "CRED_ISSUER_CLOSED", 0, PERMANENT, "close"),
    ("before-cutoff", 1452, 1452, "", 0, "", "admit"),
    ("before-confirmation", 1453, 1453, "", 0, "", "admit"),
    ("historical", 1452, 1454, "", 0, "", "admit"),
)


def trace(host: Host, results: Results):
    sys.path.insert(0, str(ROOT / "conformance/traces-regtest"))
    import run_traces_regtest as rt

    capture = json.loads((ROOT / "conformance/traces-regtest/observed-traces.json").read_bytes())[rt.TRACE11]
    rt._check_trace_11(capture)
    a_stores = {}
    b_stores = [Store(host.work, f"trace-{n}") for n in range(3)]
    for index, (step, entry) in enumerate(zip(capture["steps"], TRACE, strict=True)):
        name, evaluation, horizon, a, count, b, verdict = entry
        expected = dict(A=upstream(a, count), B=local(b, count, verdict=verdict))
        lane = 0 if index < 5 else 1 if index < 7 else 2
        q = step["request"]
        view = capture["views"][step["view"]]
        equal((step["id"], q["eval_height"], q["horizon_height"]), (name, evaluation, horizon), "Trace 11 order")
        actual = rt._t11_observe(name, view, copy.deepcopy(q), a_stores)
        equal(actual, {k: step[k] for k in ("before", "after", "result")}, "Trace 11 producer replay " + name)
        algorithms = sorted({row["raw_or_env"]["policy"]["alg"] for row in (q, *q.get("acts", []))})
        item = Observation(
            "trace11/" + name,
            dict(q, chain=view),
            actual["result"],
            algorithms,
            actual["before"],
            actual["after"],
            "trace",
        )
        item.verify()
        policy = STRICT if lane == 2 else {}
        explicit = index >= 12
        if explicit:
            equal(actual["before"], actual["after"], "Trace 11 historical producer state")
        event = b_stores[lane].call(host, item, expected["B"], policy=policy, explicit=explicit, cli=True)
        equal(
            ("eval_height" in event[0]["context"], "horizon_height" in event[0]["context"]),
            (explicit, explicit),
            "Trace 11 consumer clock",
        )
        _record(results, "F4", item.name, item, expected, event, detailed=True)

        if name == "hardened":
            _three_heads(item)
            # The trace records median time on the transaction. The separately
            # authenticated tip header supplies the timestamp for the age control.
            head = item.data["publisher_head"]
            tx = view["txs"][head["txid"]]
            header = dict(
                block_height=view["tip_height"], block_hash=view["tip_hash"], timestamp=view["tip_header_time"]
            )
            equal(
                [tx["block_hash"], tx["confirmed_height"], tx["block_time"]],
                [header["block_hash"], header["block_height"], view["tip_median_time_past"]],
                "header clock",
            )
            age = view["now"] - header["timestamp"]
            for label, source, code in (
                ("authenticated", header, ""),
                ("omitted", None, "TRUST_VERIFICATION_UNAVAILABLE"),
            ):
                store = Store(host.work, "age-" + label)
                pair = dict(A=upstream(writes=3), B=local(code, 0 if code else 3))
                timed = store.call(host, item, pair["B"], header=source, policy=dict(STRICT, max_age_seconds=age))
                equal(timed[1]["payload"].get("checkpoint_age_seconds"), None if code else age, "age provenance")
                _record(results, "F3", "age/" + label, item, pair, timed, detailed=True)
        if name == "reinstated":
            closure = dict(
                closure_scope="target:" + TARGET,
                committed_at_unix=1,
                reason="artifact_revoked_for_cause",
                refusal_code=PERMANENT,
            )
            store = Store(host.work, "permanent", [closure])
            pair = dict(A=upstream(writes=1), B=local(PERMANENT, verdict="close"))
            closed = store.call(host, item, pair["B"], policy=policy, cli=True)
            equal(closed[4]["closures"], [closure], "external reinstatement erased local closure")
            _record(results, "F4", "permanent/reinstated", item, pair, closed, detailed=True)
    equal(
        [a_stores[k]["witness"]["pos"] for k in ("direct", "counter", "three")],
        [2, 2, 5],
        "Trace 11 final journal positions",
    )
    equal(len({s["journal_id"] for s in a_stores.values()}), 3, "Trace 11 journal isolation")
    equal(
        [len(read(s.path)["heads"]) + len(read(s.path)["facts"]) for s in b_stores],
        [1, 1, 4],
        "Trace 11 retained facts",
    )


def run(host: Host, results: Results):
    observations = produce()
    baseline(host, results, observations)
    ordered(host, results, observations)
    controls(host, results, observations)
    trace(host, results)
