"""Closed informative handoff. No Curator, Go or live verifier import is needed by standard CI."""

from __future__ import annotations

import csv
import json

from joint_common import (
    COMPONENT,
    DOMAIN,
    FAMILIES,
    FORMAT,
    MAPPING,
    PENDING,
    QUALIFIED,
    ROOT,
    SSH,
    Invalid,
    changes,
    digest,
    encoded,
    equal,
    local,
    parse,
    read,
    require,
    sha,
    upstream,
)
from joint_pins import FIXED, INITIAL_B, ISSUER_POLICIES, B, inputs, suite_issuer

# Stable ID order from the frozen source suites, explicit host controls and the recovery plan.
# Counts alone would allow an unrelated case to replace a required negative.
PLAN = {
    "P1": (92, "ffd78ffd86259ce82574811fb61ac28fac240f40b864f4a74f34714690925740"),
    "P2": (35, "935bd9169b6915df8bfa289f3a3f26ad12dd97cf015e0dfa3e210dbde0f5c6ae"),
    "F1": (11, "97aa148d2bd4ffa937ffbcdd8fc418517131636c2cd6b672f31d84e566997d5d"),
    "F2": (61, "8b02a41383b43c30cb3274b416e26636a257039154eab6142699e96e91234a79"),
    "F3": (93, "51274e9ae8b560123ce72734b5691fd4791fe9565154110a11f1e57f2f1fe65f"),
    "F4": (414, "479c88b96e68cc4b5f43a41c9f91b29931c3bcb71dd3d693ea1a0cb4b0359a94"),
    "F5": (28, "0c80e74a7dc23fa3bf9eb5a3f9453261dd7a64aa9fd0091c650bb1ae9682aeeb"),
    "F6": (23, "ff5f2cfd3e6f77f6a2ff25aa896b0a8b44b4ca6399eee83308f2e1f018e45475"),
    "F7": (112, "4f1d1cb3f8bf21bd1a67c82b04e52cffc17a8cad5f163be667f5c69b9eefcf74"),
}
SCOPE = dict(
    qualification="offline_reference_interoperability",
    seal="Tier1Verifier and FencedJournalV2",
    curator="14B adapter CLI and provider API",
    independent="F7 recovery only",
    ledger=["deterministic ChainViews with comparison-peer fixtures", "recorded two-node regtest Trace 11"],
    transport="local operator UDS, Seatbelt client, capability and advisory peer PID",
    provider_transport="local stdio to pinned Curator API and CLI, no external provider network",
    protocol_inputs="operator request and ChainView pins bound separately from the producer response",
    trust="operator fixture anchors and authenticated host context, separate from provider output",
    fresh_signing="disposable custody keys, public samples in separate replay evidence",
    fresh_mining=False,
    production_ipc=False,
    live_network=False,
    rc1_dual_impl=False,
    low_1="SPEC-06 section 6. Session activity counts. In-place recovery preserves an earlier loss cutoff.",
    deferred=["slip-spv", "slip-civil", "slip-arbitration"],
)
DECISION = dict(
    option=1,
    reference="PR 5B v1.2.1 section 2.3 option 1, owner-confirmed Curator PR #238 on 2026-12-31",
    approved_successor=B["commit"],
    signed_ssh_bytes=5833,
    ssh_content_addr="613396782ad39e3d902b5a93b1418077782e523624e3799cf1d62507fb6d8fd5",
    field="verify-v2.ctx_hex",
    scope="SSH verification metadata and expected vector only",
    prior_pin=INITIAL_B,
    prior_matches=17,
    prior_total=18,
    prior_seallink_hex=COMPONENT,
    prior_curator_hex=DOMAIN,
    component="COMPSIG-MLDSA44-Ed25519-SHA512",
    signing=["ml-dsa-65", "slh-dsa-sha2-192s"],
)


def _suite_request(pin):
    """Reconstruct the initial verify-artifact request without using adapter code or output."""
    anchors = [dict(key_id="release-signing", roles=["release_issuer"], policy_sha256=pin)]
    payload = dict(
        artifact_identity=dict(
            scheme="works.relux.curator/dir-tree-sha256",
            digest="82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d",
        ),
        trust_anchors=anchors,
        trust_state=dict(
            type="curator-trust-state/2",
            durable_closures=[],
            log_high_water_marks=[],
            anchor_set_digest="sha256:" + sha(b"curator-anchor-set-digest/2\0" + encoded(anchors)),
        ),
        crypto_policy={"min_suite": "pqc-only"},
        now_utc=1765756800,
    )
    return "sha256:" + digest(dict(operation="verify-artifact", payload=payload))


def coverage(rows):
    golden = [r["evidence"] for r in rows["P2"] if "curator_id" in r["evidence"]]
    suite = [x for f in FAMILIES for x in rows[f] if x["id"].startswith("suite16/")]
    refused = [x for x in suite if x["measured"]["A"]["verdict"] == "REFUSE"]
    admitted = [
        x["evidence"]["context"]["request_digest"] for x in suite if x["measured"]["A"]["verdict"] == "ADMIT"
    ]
    return dict(
        cases={k: len(v) for k, v in rows.items()},
        suite16_histories=len({r["id"].split("/")[1] for r in suite}),
        suite16_observations=len(suite),
        suite16_admitted_issuers={
            k: admitted.count(_suite_request(v)) for k, v in ISSUER_POLICIES.items() if k != "trace11"
        },
        suite16_refusals=len(refused),
        suite16_without_diagnostics=sum(r["evidence"]["observation_point"] is None for r in refused),
        suite16_durable_refusals=sum(bool(r["measured"]["A"]["writes"]) for r in refused),
        suite16_durable_entries=sum(r["measured"]["A"]["writes"] for r in refused),
        trace11=sum(r["id"].startswith("trace11/") for r in rows["F4"]),
        signatures=len(golden),
        context_matches=sum(x["seal"]["ctx_hex"] == x["curator"]["ctx_hex"] for x in golden),
        go_positive=sum("C" in r["measured"] and r["measured"]["C"]["verdict"] == "ADMIT" for r in rows["P2"]),
        go_negative=sum("C" in r["measured"] and r["measured"]["C"]["verdict"] == "REFUSE" for r in rows["P2"]),
        go_recovery=sum("C" in r["measured"] for r in rows["F7"]),
        recovery_images=sum("comparison" in r["measured"] for r in rows["F7"]),
    )


def build(results, captures, pins):
    return dict(
        format=FORMAT,
        status=PENDING if B == INITIAL_B else QUALIFIED,
        subject_mapping_version=MAPPING,
        inputs=pins,
        scope=SCOPE,
        decision=DECISION,
        captures=captures,
        capture_sha256={k: digest(v) for k, v in captures.items()},
        coverage=coverage(results.rows),
        families=results.rows,
    )


def serialize(report):
    """One observation per line so a reviewer can inspect and diff a single case."""
    header = {k: v for k, v in report.items() if k not in ("families", "captures")}
    out = [b"{", *(b"  " + encoded(k) + b": " + encoded(v) + b"," for k, v in sorted(header.items()))]
    out.append(b'  "captures": {')
    out.append(
        b",\n".join(b"    " + encoded(k) + b": " + encoded(v) for k, v in sorted(report["captures"].items()))
    )
    out.append(b'  },\n  "families": {')
    for i, f in enumerate(FAMILIES):
        out.append(b"    " + encoded(f) + b": [")
        out.append(b",\n".join(b"      " + encoded(row) for row in report["families"][f]))
        out.append(b"    ]" + (b"," if i + 1 < len(FAMILIES) else b""))
    return b"\n".join([*out, b"  }", b"}", b""])


def _keys(obj, fields, error):
    require(isinstance(obj, dict) and set(obj) == set(fields.split()), error)


def _participants(family, name):
    """Expected independent surfaces. Some provider-only controls have no SealLink write operation."""
    if family == "P2":
        if name.startswith("custody/"):
            return {"B"}
        return {"A", "B", "C"} if name.startswith(("B-", "E-ml-", "E-slh-")) else {"A", "B"}
    if family == "F6":
        if name in ("trust-only", "authority-only"):
            return {"artifact", "invocation"}
        if name in ("reservation", "executor-settlement"):
            return {"A"}
        return {"A", "B"} if name == "reserved-executor" else {"B"}
    if family == "F7":
        if name.endswith("images"):
            return {"comparison"}
        if name.startswith("reference/") or name.endswith(("/reopened", "/signed-close")):
            return {"A", "B"}
        return {"C"}
    return {"A", "B"}


def _recovery_result(name, c, data):
    _keys(
        c,
        "verdict refusal_code writes counters status wal_completed idempotent_replay allow_resubmit "
        "quota_buckets_delta closures_preserved",
        "open Go verdict",
    )
    _keys(
        data,
        "mode apply operation_id selectors receipt_sha256 now_unix before after changed journal_pos "
        "journal_commitment result_sha256",
        "open recovery evidence",
    )
    dc, effects, settlements = c["counters"]
    require(
        all(type(v) is int and v in (0, 1) for v in c["counters"]) and effects <= dc and settlements <= dc,
        "recovery counters",
    )
    require(c["allow_resubmit"] is False, "resubmission")
    equal(changes(data["before"], data["after"]), data["changed"], "false file delta")
    require("executor/effects.json" not in data["changed"], "effect ledger changed")
    if not data["apply"] or (c["refusal_code"] and not c["wal_completed"]):
        require(not data["changed"], "unexpected durable write")
    if c["idempotent_replay"] or not c["writes"]:
        require(not c["quota_buckets_delta"], "repeated credit")
    if c["wal_completed"]:
        require("seallink/wal.json" in data["changed"] and not c["writes"], "incorrect WAL count")
    if name in ("L1/inspect", "L2/inspect", "ack/inspect"):
        equal(
            c["counters"],
            {"L1/inspect": [1, 0, 0], "L2/inspect": [1, 1, 0], "ack/inspect": [1, 1, 1]}[name],
            "loss point counters",
        )
    if name == "ack/repair":
        equal(data["changed"], ["curator/seallink-invocations.json"], "repair scope")
    raw = {
        k: c[k]
        for k in (
            "verdict",
            "wal_completed",
            "idempotent_replay",
            "allow_resubmit",
            "quota_buckets_delta",
            "closures_preserved",
        )
    }
    raw.update(
        dispatch_count=dc,
        effect_count=effects,
        settlement_count=settlements,
        new_journal_writes=c["writes"],
        journal_pos=data["journal_pos"],
        journal_commitment=data["journal_commitment"],
    )
    for k in ("status", "refusal_code"):
        if c[k] is not None:
            raw[k] = c[k]
    equal(digest(raw), data["result_sha256"], "unbound Go result")


def _rows(report):
    groups = report["families"]
    _keys(groups, " ".join(FAMILIES), "missing or unexpected family")
    index = {}
    for f in FAMILIES:
        cases = groups[f]
        require(isinstance(cases, list), "family shape")
        ids = [row["id"] for row in cases]
        require(len(set(ids)) == len(ids), "duplicate qualification case")
        equal([len(ids), digest(ids)], PLAN[f], "case inventory or order " + f)
        index[f] = {row["id"]: row for row in cases}
        for row in cases:
            _keys(row, "id expected measured evidence evidence_sha256", "open qualification row")
            expected, actual = row["expected"], row["measured"]
            require(
                isinstance(expected, dict)
                and expected
                and isinstance(actual, dict)
                and set(actual) == set(expected),
                "missing paired outcome",
            )
            equal(actual, expected, "contradictory outcome")
            evidence = row["evidence"]
            require(
                isinstance(evidence, dict) and evidence and digest(evidence) == row["evidence_sha256"],
                "unbound case evidence " + f + "/" + row["id"],
            )
            require(set(actual) == _participants(f, row["id"]), "missing paired outcome")
            for side, verdict in actual.items():
                if side == "comparison":
                    require(verdict == "byte_equal", "file comparison")
                    equal(evidence["python_and_curator"], evidence["go"], "divergent recovery images")
                    continue
                native = (
                    ("admit", "refuse", "close", "pending_close")
                    if side in ("B", "artifact", "invocation")
                    else ("ADMIT", "REFUSE")
                )
                require(
                    verdict["verdict"] in native and type(verdict["writes"]) is int and verdict["writes"] >= 0,
                    "non-native outcome",
                )
                require(
                    (verdict["refusal_code"] is None) == (verdict["verdict"] in ("admit", "ADMIT")),
                    "inconsistent refusal code",
                )
            if "C" in actual and f == "F7":
                _recovery_result(row["id"], actual["C"], evidence)
    return index


def _signatures(report, index, root, initial):
    signed = read(root / "conformance/joint-interop-v2-signer.json")
    suite = json.loads((root / "vectors/pqc-wire-v2.json").read_bytes())
    for case in signed["golden_envelopes"] + suite["hybrid_envelopes"]:
        name = case["id"]
        row = index["P2"][name]
        facts = row["evidence"]
        for key in ("object_id", "content_addr", "signing_digest_hex", "ctx_hex"):
            equal(facts["seal"][key], case[key], "original signed field " + key)
        equal(facts["seal"]["role_policy_sha256"], digest(case["envelope"]["policy"]), "original signing policy")
        expected = dict(facts["seal"])
        if initial and name == SSH:
            expected["ctx_hex"] = DOMAIN
        equal(facts["curator"], expected, "raw context or identity mismatch")
        if case["alg"] in DECISION["signing"]:
            equal(row["measured"], dict(A=upstream(), B=local(), C=upstream()), "missing Go signer result")
        else:
            equal(facts["component_preimage_hex"], case["component_preimage_hex"], "hybrid component")
    for item in signed["signer_cases"]:
        if item["expected_refusal"] == "WIRE_SIGNATURE":
            equal(
                index["P2"][item["id"]]["measured"],
                dict(
                    A=upstream("WIRE_SIGNATURE"), B=local("CRYPTO_SIGNATURE_INVALID"), C=upstream("WIRE_SIGNATURE")
                ),
                "Go context controls",
            )
    captures = report["captures"]
    _keys(captures, "grant invocation uncertain refuse admit", "signed capture inventory")
    equal(report["capture_sha256"], {k: digest(v) for k, v in captures.items()}, "capture digest")
    operation = index["F6"]["prepare"]["evidence"]["operation"]
    inv = captures["invocation"]
    equal(
        [operation["invocation_id"], operation["invocation_content_addr"], operation["grant_id"]],
        [digest(inv["payload"]), digest(inv), inv["payload"]["grant_id"]],
        "signed operation binding",
    )
    for key, env in captures.items():
        _keys(env, "payload policy sigs", "unexpected signed field")
        _keys(env["policy"], "alg m pks" if key == "grant" else "alg pk", "unexpected capture policy")
        equal([s["i"] for s in env["sigs"]], [0], "capture signer index")
        p = env["payload"]
        if key == "grant":
            equal(digest(p), operation["grant_id"], "grant binding")
            equal(p["affiliation_ref"], operation["affiliation_ref"], "signed affiliation")
            equal(
                p["executor"]["policy_sha256"], operation["executor_ref"]["role_policy_sha256"], "executor policy"
            )
            equal(p["recipient"]["policy_sha256"], inv["payload"]["caller_policy_sha256"], "recipient policy")
        elif key == "invocation":
            equal(digest(env["policy"]), p["caller_policy_sha256"], "caller binding")
        else:
            equal(
                [
                    p["verdict"],
                    p["invocation_id"],
                    p["grant_id"],
                    p["executor_policy_sha256"],
                    digest(env["policy"]),
                ],
                [
                    key.upper(),
                    operation["invocation_id"],
                    operation["grant_id"],
                    operation["executor_ref"]["role_policy_sha256"],
                    operation["executor_ref"]["role_policy_sha256"],
                ],
                "receipt binding",
            )
            for line in p["settlements"]:
                require(
                    int(line["settled"]) + int(line["released"]) == int(line["reserved"]), "receipt conservation"
                )
                if key == "uncertain":
                    equal(line["released"], "0", "uncertain released units")
    settled = index["F6"]["settled"]["evidence"]
    equal(settled["receipt_sha256"], digest(captures["admit"]), "lost receipt")
    _keys(settled["custody"], "invocation admit uncertain refuse", "custody event inventory")
    for label, event in settled["custody"].items():
        equal(event["operation_id"], operation["operation_id"], "custody operation binding")
        equal(event["content_addr"], digest(captures[label]), "custody envelope bytes")
        outputs = event["response"]["outputs"]
        equal(
            [outputs["profile"], outputs["preimage_bytes"], outputs["alg"], outputs["sign_admitted"]],
            ["seallink_v2", 64, captures[label]["policy"]["alg"], True],
            "custody projection",
        )


def _artifacts(index, root):
    handoff = read(root / "conformance/joint-interop-v2-evidence.json")
    suite = {
        name.removeprefix("suite16/"): row
        for f in ("F1", "F2", "F3", "F4")
        for name, row in index[f].items()
        if name.startswith("suite16/")
    }
    with (root / "tools/joint_suite16.tsv").open(encoding="utf-8", newline="") as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    equal(len(suite), 470, "missing observation")
    for item, oracle in zip(handoff["observations"], table, strict=True):
        name = item["case_id"] + "/" + item["step_id"]
        equal(name, oracle["case_id"] + "/" + oracle["step_id"], "oracle order")
        row = suite[name]
        r, policy = item["result"], item["input_policy"]
        info = row["evidence"]
        equal(info["result_sha256"], digest(r), "stale handoff")
        equal(info["source"], name, "unbound observation link")
        explicit = bool(set(policy) & {"eval_height", "horizon_height"})
        ctx = info["context"]
        pin = suite_issuer(item["case_id"])
        equal([ctx["now_utc"], ctx["request_digest"]], [1765756800, _suite_request(pin)], "issuer request binding")
        if r["verdict"] == "ADMIT":
            equal(r["evidence"]["issuer"]["role_policy_sha256"], pin, "untrusted release issuer")
        equal(["eval_height" in ctx, "horizon_height" in ctx], [explicit, explicit], "historical mode")
        verdict, code = oracle["consumer"], oracle["consumer_code"]
        b = local(
            "" if code == "-" else code,
            0 if explicit else int(oracle["consumer_writes"]),
            verdict="pending_close" if explicit and verdict == "close" else verdict,
        )
        equal(
            row["measured"],
            dict(A=upstream(r.get("refusal_code"), len(r["journal_writes"])), B=b),
            "wrong interop pair",
        )
        stage = r.get("evidence", r.get("diagnostics", {}))
        equal(info["observation_point"], stage.get("observation_point"), "producer point")
        equal(len(info["consumer_delta"]), b["writes"], "consumer write count")
        if explicit:
            equal(info["consumer_before"], info["consumer_after"], "historical consumer write")
            equal(info["producer_before"], info["producer_after"], "historical producer write")
    hard = next(
        x for x in handoff["observations"] if (x["case_id"], x["step_id"]) == ("B1-hardened", "three-heads")
    )
    _local_trust(index, suite, hard["input_policy"]["required_veto_authorities"])
    trace = json.loads((root / "conformance/traces-regtest/observed-traces.json").read_bytes())
    ordered = [r for k, r in index["F4"].items() if k.startswith("trace11/")]
    for n, (step, row) in enumerate(
        zip(trace["trace_11_draft29_v2_curator_artifact_live_mined"]["steps"], ordered, strict=True)
    ):
        facts = row["evidence"]
        equal(
            [row["id"], facts["result_sha256"], facts["producer_before"], facts["producer_after"]],
            ["trace11/" + step["id"], digest(step["result"]), digest(step["before"]), digest(step["after"])],
            "Trace 11 attribution",
        )
        equal(
            ["eval_height" in facts["context"], "horizon_height" in facts["context"]],
            [n >= 12] * 2,
            "Trace 11 consumer clock",
        )
        equal(row["measured"]["B"]["writes"], len(step["result"]["journal_writes"]), "Trace 11 state")


def _local_trust(index, suite, authorities):
    hard = "B1-hardened/three-heads"
    single = "B1-batch-2-to-0/two"
    positive = suite[hard]["evidence"]
    wrong = ISSUER_POLICIES["slh-dsa-sha2-192s"]
    row = index["F2"]["issuer/policy-mismatch"]
    mismatch = row["evidence"]
    # Both providers admitted. The host must withhold all three proposed marks.
    equal(row["measured"], suite[hard]["measured"], "issuer control provider verdict")
    equal(
        [mismatch[k] for k in ("source", "result_sha256", "response_sha256", "proposed_delta")],
        [hard, positive["result_sha256"], positive["response_sha256"], positive["consumer_delta"]],
        "issuer control changed provider outcome",
    )
    equal(
        [mismatch["configured_policy_sha256"], mismatch["issuer_policy_sha256"], mismatch["context"]],
        [wrong, suite_issuer(hard), dict(positive["context"], request_digest=_suite_request(wrong))],
        "issuer control binding",
    )
    require(mismatch["frame_sha256"] != positive["frame_sha256"], "issuer control reused the original frame")
    empty = digest(dict(heads=[], facts=[], closures=[]))
    equal(
        [mismatch[k] for k in ("host_rejection", "consumer_delta", "consumer_before", "consumer_after")],
        ["release issuer policy mismatch", [], empty, empty],
        "issuer mismatch committed trust",
    )
    pins = sorted(a["authority_actor_id"] for a in authorities)
    strict = dict(
        require_complete_veto=True,
        notary_quorum=2,
        claims=["reproducible", "audited"],
        required_notaries=pins,
        veto_authorities=pins,
    )
    extra = dict(strict, veto_authorities=pins + [sha(b"Independent review extra required notary")])
    unavailable = "TRUST_VERIFICATION_UNAVAILABLE"
    for name, source, policy, code in (
        ("publication", single, {}, ""),
        ("complete-veto", single, dict(require_complete_veto=True), unavailable),
        ("two-notaries", hard, strict, ""),
        ("extra-veto", hard, extra, unavailable),
        ("quorum-three", hard, dict(strict, notary_quorum=3), "ARTIFACT_POLICY_DENIED"),
    ):
        row = index["F3"]["local/" + name]
        data, original = row["evidence"], suite[source]["evidence"]
        count = 1 if source == single else 3
        equal(row["measured"], dict(A=upstream(writes=count), B=local(code, 0 if code else count)), "local verdict")
        equal(data["policy"], policy, "local veto policy")
        for key in ("source", "input_sha256", "result_sha256", "frame_sha256", "context", "producer_delta"):
            equal(data[key], original[key], "changed local veto input")
        equal(
            [data["consumer_before"], data["consumer_after"], data["consumer_delta"]],
            [empty, empty if code else original["consumer_after"], [] if code else original["consumer_delta"]],
            "local veto state",
        )


def _settlement(index):
    broker, recovery = index["F6"], index["F7"]
    executor = broker["executor-settlement"]["evidence"]
    state = "curator/seallink-invocations.json"
    equal(broker["executor-settlement"]["measured"], dict(A=upstream(writes=1)), "executor settlement")
    equal(executor["before"], recovery["L2/inspect"]["evidence"]["before"], "lost L2 cut")
    equal(executor["after"], recovery["ack/inspect"]["evidence"]["before"], "lost acknowledgement cut")
    equal(
        changes(executor["before"], executor["after"]),
        ["seallink/journal.ndjson", "seallink/witness.json"],
        "executor settlement scope",
    )
    equal(executor["hold"], dict(broker["reservation"]["evidence"]["hold"], effect_count=1), "effect binding")
    reserved = broker["admit_and_reserve_v2"]["evidence"]
    equal(executor["after"][state], reserved["after"][state], "pending state changed")
    pending = reserved["operation"]
    recorded = dict(pending, effect_count=1)
    receipt = executor["receipt_sha256"]
    terminal = dict(
        recorded, state="settled_admit", settlement_count=1, receipt_content_addr=receipt, receipt_verdict="ADMIT"
    )
    refusal = local("DELEGATION_VERIFICATION_FAILED", reason="f7_recovery_incomplete")
    previous = executor["after"]
    for name, phase, verdict, operation in (
        ("settle-without-effect", "settle_invocation_v2", refusal, pending),
        ("record_effect", "record_effect", local(writes=1), recorded),
        ("settled", "settle_invocation_v2", local(writes=1), terminal),
    ):
        row = broker[name]
        data = row["evidence"]
        equal(row["measured"], dict(B=verdict), "Curator settlement verdict")
        equal(data["before"], previous, "discontinuous Curator settlement")
        equal(changes(previous, data["after"]), [state] if verdict["writes"] else [], "Curator settlement scope")
        equal(data["after"][state], digest(data["state"]), "unbound Curator state")
        equal(data["state"]["operations"], [operation], "Curator settlement counters")
        equal(
            [data["phase"], data["dispatch"], data["reservation_sha256"]],
            [phase, False, digest(executor["hold"])],
            "Curator settlement inputs",
        )
        if phase == "settle_invocation_v2":
            equal(data["receipt_sha256"], receipt, "changed settlement receipt")
        previous = data["after"]
    equal(previous, recovery["L2/settled-images"]["evidence"]["go"], "settled image mismatch")
    equal(previous["executor/effects.json"], digest(broker["settled"]["evidence"]["effects"]), "changed effects")


def _session_rollover(recovery):
    timed = recovery["session-60s/reopened"]["evidence"]["hold"]
    own, debit = timed["buckets"]
    equal(
        [own["account"], own["window"], debit["account"], debit["window"], debit["bucket_id"], debit["amount"]],
        ["own", "term", "session", "seconds:60", "sec:1765756800", "1"],
        "session debit window",
    )
    close = recovery["session-60s/signed-close"]
    equal(close["measured"], dict(A=upstream(writes=1), B=local()), "signed session close")
    equal(
        recovery["session-60s/authorized"]["evidence"]["selectors"],
        ["--action", "session_close", "--grant-id", timed["grant_id"], "--session-id", debit["session_id"]],
        "authenticated session selector",
    )
    post = recovery["session-60s/post-close"]
    equal(post["evidence"]["now_unix"], 1765756920, "session settlement time")
    refunds = []
    for bucket in timed["buckets"]:
        refund = dict(bucket, grant_id=timed["grant_id"])
        refund["released"] = refund.pop("amount")
        refunds.append(refund)
    c = post["measured"]["C"]
    equal(
        [c["verdict"], c["writes"], c["counters"], c["quota_buckets_delta"]],
        ["ADMIT", 1, [1, 0, 1], refunds],
        "session rollover credit",
    )
    retry = recovery["session-60s/retry"]
    equal(post["evidence"]["after"], recovery["session-60s/post-close-images"]["evidence"]["go"], "session images")
    equal(retry["evidence"]["before"], post["evidence"]["after"], "session retry input")
    equal(retry["evidence"]["receipt_sha256"], post["evidence"]["receipt_sha256"], "session retry receipt")
    equal(retry["measured"]["C"]["writes"], 0, "session retry write")


def _invariants(index):
    # Independent byte limits and negative controls have normative oracles even
    # when someone changes both the expected and measured columns together.
    names = index["P1"]
    require(len({r["evidence"]["raw_sha256"] for r in names.values()}) == 92, "repeated name bytes")
    for name, row in names.items():
        facts = row["evidence"]
        if name.startswith("A-fold-"):
            a, b = "WIRE_DUPLICATE", "WIRE_DUPLICATE"
        else:
            size = int(name.split("-")[-1])
            equal(facts["size"], size, "name byte limit")
            a, b = {98: ("", "WIRE_MEMBER"), 521: ("NAME_VALUE_INVALID", "WIRE_SIZE")}.get(size, ("", ""))
            if not a:
                equal(
                    [facts["legacy_schema"], facts["legacy_reader"]],
                    ["WIRE_MEMBER", "NAME_VALUE_INVALID"],
                    "legacy rejection",
                )
            if not b:
                equal(
                    facts["consumer"],
                    dict(
                        controller_id=facts["link"]["ctrl"],
                        manifest_sha256=facts["manifest"]["h"],
                        sequence=facts["manifest"]["s"],
                        writes=0,
                    ),
                    "name resolution binding",
                )
        equal(row["measured"], dict(A=upstream(a), B=local(b)), "name verdict pair")
    for limit, code in ((4194304, ""), (4194305, "WIRE_SIZE")):
        row = index["F2"]["frame/" + str(limit)]
        equal(row["measured"], dict(A=upstream(), B=local(code)), "provider limit verdict")
        data = row["evidence"]
        require(data["frame_bytes"] == limit < data["outer_bytes"] <= 16777216, "provider size includes wrapper")
    for name, count in (("three-heads", 3), ("reverse", 0)):
        for mode in ("explicit", "ordered"):
            expected = dict(A=upstream(writes=count), B=local(writes=count if mode == "ordered" else 0))
            equal(index["F3"][mode + "/B1-hardened/" + name]["measured"], expected, "consumer-only historical mode")
    for name in ("7a-internal", "7b-transfer", "8-recover-earlier"):
        row = index["F5"]["B-ml-dsa-65-" + name]
        equal(
            row["measured"]["B"],
            local("DELEGATION_VERIFICATION_FAILED", reason="epoch_changed_reauth_required"),
            "stale authority",
        )
    dispatch = [r["id"] for r in index["F6"].values() if r["evidence"].get("dispatch") is True]
    equal(dispatch, ["admit_and_reserve_v2"], "one broker dispatch")
    for phase, state, counts in (
        ("prepare", "pending_dispatch", (0, 0, 0)),
        ("admit_and_reserve_v2", "reserved_or_unknown", (1, 0, 0)),
    ):
        row = index["F6"][phase]["evidence"]["operation"]
        equal(
            [row["state"], [row[k] for k in ("dispatch_count", "effect_count", "settlement_count")]],
            [state, counts],
            "broker transition",
        )
    for name in ("custody-signer-v1", "service-broker-v1"):
        row = index["F6"]["prepare/without-" + name]
        equal(row["measured"]["B"], local("MODULE_UNSUPPORTED", reason="module_disabled"), "module admission")
        equal(row["evidence"]["before"], row["evidence"]["after"], "disabled module wrote state")
    _settlement(index)
    _session_rollover(index["F7"])
    for name in (
        "L1/held-retry",
        "L1/terminal-retry",
        "L2/retry",
        "ack/retry",
        "row/retry",
        "session/retry",
        "session-60s/retry",
    ):
        row = index["F7"][name]
        require(
            row["measured"]["C"]["idempotent_replay"] is True and not row["evidence"]["changed"], "retry effect"
        )


def validate(report, root=ROOT, *, final=True):
    _keys(
        report,
        "format status subject_mapping_version inputs scope decision captures capture_sha256 coverage families",
        "open qualification document",
    )
    initial = B == INITIAL_B
    if final:
        require(not initial and report["status"] == QUALIFIED, "unresolved P2 or provisional status")
    equal(report["status"], PENDING if initial else QUALIFIED, "qualification status")
    equal([report["format"], report["subject_mapping_version"]], [FORMAT, MAPPING], "qualification identity")
    equal(report["scope"], SCOPE, "qualification scope")
    equal(report["decision"], DECISION, "P2 ruling")
    equal(report["inputs"], inputs(root), "stale qualification inputs")
    for rel, expected in FIXED.items():
        equal(sha((root / rel).read_bytes()), expected, "stale input " + rel)
    index = _rows(report)
    _invariants(index)
    _signatures(report, index, root, initial)
    _artifacts(index, root)
    equal(report["coverage"], coverage(report["families"]), "false coverage")
    equal(
        report["coverage"],
        dict(
            cases={k: n for k, (n, _) in PLAN.items()},
            suite16_histories=191,
            suite16_observations=470,
            suite16_admitted_issuers={"ml-dsa-65": 157, "slh-dsa-sha2-192s": 3, "ml-dsa-65-2-of-3": 6},
            suite16_refusals=304,
            suite16_without_diagnostics=30,
            suite16_durable_refusals=66,
            suite16_durable_entries=73,
            trace11=15,
            signatures=18,
            context_matches=17 if initial else 18,
            go_positive=16,
            go_negative=4,
            go_recovery=96,
            recovery_images=9,
        ),
        "incomplete qualification",
    )


def controls(report, root=ROOT, *, final=True):
    """Use the validated report as positive control. Each plant must reach its named invariant."""
    import copy

    # A real external witness object mutates in place on a subsequent close.
    from joint_common import Results

    scratch = Results()
    witness = {"pos": 3}
    scratch.add("F7", "witness-snapshot", dict(A=upstream()), dict(A=upstream()), after=witness)
    witness["pos"] += 1
    (frozen,) = scratch.rows["F7"]
    equal(frozen["evidence"]["after"], {"pos": 3}, "witness changed retroactively")
    equal(digest(frozen["evidence"]), frozen["evidence_sha256"], "snapshot digest")

    def reject(reason, mutate):
        bad = copy.deepcopy(report)
        mutate(bad)
        try:
            validate(bad, root, final=final)
        except Invalid as exc:
            if str(exc).split(" (got ", 1)[0] == reason:
                return
            raise
        raise Invalid("negative control escaped: " + reason)

    def case(doc, family, name):
        return next(row for row in doc["families"][family] if row["id"] == name)

    def tamper(family, name, edit):
        def apply(doc):
            row = case(doc, family, name)
            edit(row["evidence"])
            row["evidence_sha256"] = digest(row["evidence"])

        return apply

    def changed_reason(doc):
        row = case(doc, "F6", "settle-without-effect")
        for side in ("expected", "measured"):
            row[side]["B"]["reason"] = "settlement_replay_or_orphan"

    def changed_context(doc):
        row = case(doc, "P2", SSH)
        row["evidence"]["curator"]["ctx_hex"] = COMPONENT if B == INITIAL_B else DOMAIN
        row["evidence_sha256"] = digest(row["evidence"])

    def second_dispatch(doc):
        row = case(doc, "F6", "repeat-dispatch")
        row["evidence"]["dispatch"] = True
        row["evidence_sha256"] = digest(row["evidence"])

    def wrong_size(doc):
        row = case(doc, "F2", "frame/4194304")
        row["evidence"]["frame_bytes"] -= 1
        row["evidence_sha256"] = digest(row["evidence"])

    def fake_repair(doc):
        row = case(doc, "F7", "ack/repair")
        row["evidence"]["changed"].append("seallink/journal.ndjson")
        row["evidence_sha256"] = digest(row["evidence"])

    def extra_send(doc):
        row = case(doc, "F7", "L2/retry")
        for side in ("expected", "measured"):
            row[side]["C"]["allow_resubmit"] = True

    def wrong_verdict(doc):
        row = case(doc, "F2", "suite16/A1-ml-dsa-65-package/published")
        for side in ("expected", "measured"):
            row[side]["B"] = local("ARTIFACT_POLICY_DENIED")

    # Unknown fields, missing cases and a second occurrence of an otherwise valid pair all fail.
    reject("open qualification document", lambda d: d.update(candidate_commit="0" * 40))
    reject("missing or unexpected family", lambda d: d["families"].pop("F7"))
    reject("duplicate qualification case", lambda d: d["families"]["P1"].append(d["families"]["P1"][0]))
    reject("case inventory or order F4", lambda d: d["families"]["F4"].pop())
    reject("missing paired outcome", lambda d: d["families"]["P1"][0]["measured"].pop("B"))
    reject("unbound case evidence P1/A-name-98", lambda d: d["families"]["P1"][0]["evidence"].update(size=97))
    reject("contradictory outcome", lambda d: d["families"]["P1"][0]["measured"]["A"].update(writes=2))
    # These controls change both sides or recompute a digest. Internal equality is insufficient.
    reject("raw context or identity mismatch", changed_context)
    reject("wrong interop pair", wrong_verdict)
    reject("false file delta", fake_repair)
    reject("one broker dispatch", second_dispatch)
    # Restore the previous state span or substitute a different write-free refusal.
    reject(
        "discontinuous Curator settlement",
        tamper(
            "F6",
            "settled",
            lambda e: e.update(before=case(report, "F6", "executor-settlement")["evidence"]["before"]),
        ),
    )
    reject("Curator settlement verdict", changed_reason)
    # Replay the single-ML issuer pin against SLH and group requests, including a refused release.
    for name in ("A1-slh-dsa-sha2-192s-package/published", "A3-subsets/signed-01", "A3-release-subset/unanchored"):
        reject(
            "issuer request binding",
            tamper(
                "F2",
                "suite16/" + name,
                lambda e: e["context"].update(request_digest=_suite_request(ISSUER_POLICIES["ml-dsa-65"])),
            ),
        )
    reject(
        "issuer mismatch committed trust",
        tamper("F2", "issuer/policy-mismatch", lambda e: e.update(consumer_delta=e["proposed_delta"])),
    )
    # A missing veto must keep the producer bytes and trust file intact.
    reject("changed local veto input", tamper("F3", "local/extra-veto", lambda e: e.update(result_sha256="0" * 64)))
    reject("local veto state", tamper("F3", "local/complete-veto", lambda e: e.update(consumer_after="0" * 64)))
    # A term debit or a settlement in the opening window does not demonstrate rollover.
    reject(
        "session debit window",
        tamper(
            "F7", "session-60s/reopened", lambda e: e["hold"]["buckets"][1].update(window="term", bucket_id="term")
        ),
    )
    reject(
        "session settlement time", tamper("F7", "session-60s/post-close", lambda e: e.update(now_unix=1765756800))
    )
    reject("provider size includes wrapper", wrong_size)
    reject("resubmission", extra_send)
    reject("capture digest", lambda d: d["captures"]["admit"]["sigs"][0].update(sig="AA"))
    reject("stale qualification inputs", lambda d: d["inputs"]["curator"].update(commit="0" * 40))
    reject("stale qualification inputs", lambda d: d["inputs"]["harness_sha256"].clear())
    reject("qualification scope", lambda d: d["scope"].update(rc1_dual_impl=True))
    reject("P2 ruling", lambda d: d["decision"].update(option=2))
    reject("false coverage", lambda d: d["coverage"].update(go_negative=0))
    if final:
        reject("unresolved P2 or provisional status", lambda d: d.update(status=PENDING))
    else:
        reject("qualification status", lambda d: d.update(status=QUALIFIED))
    try:
        parse(b'{"format":"first","format":"second"}')
    except Invalid as exc:
        equal(str(exc), "duplicate JSON member", "JSON duplicate test")
    else:
        raise Invalid("accepted duplicate JSON members")
