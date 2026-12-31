"""A single authorized host submission and three separately recoverable durable images."""

from __future__ import annotations

import copy
import subprocess
import sys
from pathlib import Path

import build_core_authority_v2_suite as core
import seallink_ref as sl
import seallink_verifier as sv
from joint_authority import MODULES, actor_ref, admission, bilateral, blocked, verifier
from joint_common import (
    Results,
    decision,
    digest,
    encoded,
    equal,
    image,
    local,
    observed,
    read,
    require,
    sha,
    upstream,
    write,
)
from joint_custody import BROKER, CUSTODY, DISABLED, Signer, authorize, broker_request, signer_request, wire
from joint_exchange import (
    BLOCKS,
    EFFECTS,
    OP,
    RETAINED,
    SETTLE_AT,
    credits,
    cut,
    invocation_inputs,
    new_bundle,
    recovered,
    reopen,
    settle,
    snapshot,
    transition,
)
from joint_transport import broker_peer, deliver

REPLAY = "settlement_replay_or_orphan"
WORKER = Path(__file__).with_name("joint_executor.py")
DEBITS = [
    dict(core.INPUT, amount="10", window="blocks:2"),
    dict(core.INPUT, amount="8", scope="capability", window="seconds:60"),
]


def fixture(policies):
    """Only the signed issuer grant determines the permitted devices and meters."""
    f = core.Fixture()
    f.executor["policy_sha256"] = digest(policies["receipt"])
    recipient = dict(f.recipient, policy_sha256=digest(policies["invocation"]))
    cap = dict(action="agent/brief", target=core.TARGET, quotas=[dict(core.QUOTA, max="8", window="seconds:60")])
    grant = f.grant(
        affiliated=True,
        recipient=recipient,
        capabilities=[cap],
        quotas=[dict(core.QUOTA, max="10", window="blocks:2")],
        not_after_height=119,
    )
    payload = dict(
        f.member.common,
        type="seallink-invocation/2",
        caller_policy_sha256=recipient["policy_sha256"],
        grant_id=digest(grant["payload"]),
        action="agent/brief",
        target=core.TARGET,
        arguments=core.ARGUMENTS,
        arguments_sha256=digest(core.ARGUMENTS),
        nonce=core.h("joint-invoke"),
        issued_at=core.NOW - 10,
        expires_at=core.NOW + 100,
        executor_actor_id=f.executor["actor_id"],
        requested_debits=DEBITS[::-1],
    )
    return core.request(f, grant, invocation={"payload": payload})


def local_grant(q, policies):
    proofs = bilateral(q)
    gp, ip, chain = q["grant"]["payload"], q["invocation"]["payload"], q["chain"]
    equal(
        [gp["recipient"]["policy_sha256"], gp["executor"]["policy_sha256"]],
        [digest(policies["invocation"]), digest(policies["receipt"])],
        "granted signer policy",
    )
    equal(
        [ip["grant_id"], ip["caller_policy_sha256"], ip["executor_actor_id"]],
        [digest(gp), gp["recipient"]["policy_sha256"], gp["executor"]["actor_id"]],
        "invocation pins",
    )
    equal(gp["executor"], q["executor_cfg"]["executor"], "executor configuration")
    require(
        gp["not_before_height"] <= chain["tip_height"] <= gp["not_after_height"]
        and ip["issued_at"] <= chain["now"] < ip["expires_at"],
        "expired grant or invocation",
    )
    require(
        any((a["target"], a["action"]) == (ip["target"], ip["action"]) for a in gp["capabilities"]),
        "no matching capability",
    )
    equal(proofs["caller_actor"], {k: ip[k] for k in ("actor_id", "controller_epoch")}, "caller identity")
    ref = gp["affiliation_ref"]
    for party, identity in (("member", "member_entry_id"), ("reciprocal", "reciprocal_statement_id")):
        side = proofs[party]
        require(
            side["active"] and side[identity] == ref[identity] and set(ref["required_roles"]) <= set(side["roles"]),
            "missing active membership",
        )
        equal(
            {k: side[k] for k in ("org_actor_id", "org_controller_epoch")},
            {k: ref[k] for k in ("org_actor_id", "org_controller_epoch")},
            "organization binding",
        )
        equal({k: side[k] for k in proofs["caller_actor"]}, proofs["caller_actor"], "reciprocal actor")
    peers = chain["comparison_peers"]
    require(
        any(
            p["healthy"] and (p["height"], p["hash_at_tip"]) == (chain["tip_height"], chain["tip_hash"])
            for p in peers
        ),
        "missing comparison peer",
    )
    return proofs


def scope(q, role):
    gp = q["grant"]["payload"]
    if role == "invocation":
        (cap,) = gp["capabilities"]
        return dict(subject=gp["recipient"]["actor_id"], audience=cap["target"], action=cap["action"])
    return dict(subject=gp["executor"]["actor_id"], audience=gp["recipient"]["actor_id"], action="settle")


def custody_controls(host, results, q, signer):
    policy = signer.policies["invocation"]
    payload = q["invocation"]["payload"]
    req = signer_request(payload, policy, OP, "invocation", scope(q, "invocation"))
    for name, update, code, reason in (
        ("disabled", dict(modules=["core"]), DISABLED, "module_disabled"),
        ("not-authorized", dict(allowed=False), CUSTODY, "signer_policy_unauthorized"),
        ("unbound", dict(peer=False), CUSTODY, "caller_peer_cred_mismatch"),
    ):
        expected = dict(B=local(code, reason=reason))
        args = dict(dict(peer=True, allowed=True), **update)
        answer = authorize(host, req, policy, "invocation", **args)
        if name == "disabled":
            equal(observed(wire(host, req, ["core"])), expected["B"], "disabled custody wire")
        results.add(
            "P2",
            "custody/" + name,
            expected,
            dict(B=observed(answer)),
            operation_id=OP,
            signing_calls=signer.calls,
            dispatch_count=0,
        )
    for alg in ("p256+ml-dsa-65", "ssh-mldsa44-ed25519", "bip340"):
        expected = dict(B=local(CUSTODY, reason="signer_profile_role_mismatch"))
        other = dict(policy, alg=alg)
        test = signer_request(payload, other, OP, "invocation", scope(q, "invocation"))
        reply = authorize(host, test, other, "invocation", peer=True, allowed=True)
        results.add(
            "P2",
            "custody/deny-" + alg,
            expected,
            dict(B=observed(reply)),
            operation_id=OP,
            signing_calls=signer.calls,
            dispatch_count=0,
        )
    equal(signer.calls, 0, "signing before custody admission")


def _acquire(host, results, q):
    request = broker_request(q["grant"], OP)
    for module in ("service-broker-v1", "custody-signer-v1", "seallink-authority-v1"):
        modules = [m for m in MODULES if m != module]
        expected = dict(B=local(DISABLED, reason="" if module == "service-broker-v1" else "module_disabled"))
        answer = wire(host, request, modules)
        results.add(
            "F6",
            "acquire/without-" + module,
            expected,
            dict(B=observed(answer)),
            operation_id=OP,
            request_sha256=digest(request),
            dispatch_count=0,
            effect_count=0,
        )
    expected = dict(B=local())
    answer = wire(host, request)
    equal(observed(answer), local(), "acquire-endpoint")
    role = host.api(
        "profile",
        dict(
            op="service_broker",
            action="authorize_broker",
            enabled_modules=MODULES,
            broker_id=BROKER,
            allowed_service_brokers=[BROKER],
        ),
    )
    equal(observed(role), local(), "broker allowlist")
    refused = local("AUTH_PEER_ANCESTRY_MISMATCH", reason="peer_endpoint_unbound")
    negative = broker_peer(host, request, wrong=True)
    results.add(
        "F6",
        "peer/unbound",
        dict(B=refused),
        dict(B=observed(negative)),
        operation_id=OP,
        dispatch_count=0,
        effect_count=0,
    )
    peer = broker_peer(host, request)
    results.add(
        "F6",
        "peer/bound",
        expected,
        dict(B=observed(peer)),
        operation_id=OP,
        request_sha256=digest(request),
        provider=role,
        wire=answer,
        transport="uds",
        checks=["seatbelt_endpoint", "unregistered_endpoint_denied", "LOCAL_PEERPID", "capability_sha256"],
    )
    return peer["outputs"]["broker_admitted"]


def _prepare(host, results, q, folder, args):
    before = image(folder)
    for module in ("custody-signer-v1", "service-broker-v1"):
        expected = local(DISABLED, reason="module_disabled")
        reply = transition(
            host, folder, args, "prepare", expected, enabled_modules=[m for m in MODULES if m != module]
        )
        results.add(
            "F6",
            "prepare/without-" + module,
            dict(B=expected),
            dict(B=observed(reply)),
            before=before,
            after=image(folder),
            dispatch_count=0,
        )
    for name, update, reason in (
        ("membership", dict(member=dict(args["member"], active=False)), "affiliation_revoked_or_invalid"),
        ("executor", dict(executor_ref=dict(args["executor_ref"], actor_id="1" * 64)), "receipt_executor_mismatch"),
        (
            "caller",
            dict(caller_actor=dict(args["caller_actor"], controller_epoch=2)),
            "epoch_changed_reauth_required",
        ),
        ("authority", dict(locally_authorized=False), "delegation_missing"),
        ("proof", dict(proof_verified=False), "controller_proof_unavailable"),
    ):
        expected = blocked(reason)
        reply = transition(host, folder, args, "prepare", expected, **update)
        results.add(
            "F6",
            "prepare/invalid-" + name,
            dict(B=expected),
            dict(B=observed(reply)),
            before=before,
            after=image(folder),
            dispatch_count=0,
        )
    # A legitimate alternate key for the same actor cannot inherit this signed grant.
    other = core.Fixture().invoke(q["grant"], caller="other")
    required = dict(A=upstream("DEVICE_UNAUTHORIZED"), B=blocked("delegation_missing"))
    alt = admission(dict(q, invocation=other), reopen(folder))
    denied = transition(host, folder, args, "prepare", required["B"], invocation=other)
    results.add(
        "F5",
        "incompatible-policy",
        required,
        dict(A=decision(alt.verdict, alt.refusal_code, len(alt.journal_writes)), B=observed(denied)),
        grant_policy=args["current_ref"]["role_policy_sha256"],
        other_policy=digest(other["policy"]),
        before=before,
        after=image(folder),
    )
    equal(image(folder), before, "a denied preparation leaked state")
    for phase, state in (("prepare", "pending_dispatch"), ("admit_and_reserve_v2", "reserved_or_unknown")):
        expected = local(writes=1)
        answer = transition(host, folder, args, phase, expected)
        (row,) = snapshot(folder)["operations"]
        count = int(phase != "prepare")
        equal(
            [row["state"], row["dispatch_count"], row["effect_count"], row["settlement_count"]],
            [state, count, 0, 0],
            phase + " counters",
        )
        equal(
            [row["operation_id"], row["invocation_id"], row["invocation_content_addr"], row["grant_id"]],
            [OP, digest(q["invocation"]["payload"]), digest(q["invocation"]), args["grant_id"]],
            phase + " pins",
        )
        require("receipt" not in answer["outputs"], "premature receipt")
        results.add(
            "F6",
            phase,
            dict(B=expected),
            dict(B=observed(answer)),
            before=before,
            after=image(folder),
            operation=row,
            dispatch=answer["outputs"].get("dispatch", False),
        )
        before = image(folder)
    expected = blocked(REPLAY)
    retry = transition(host, folder, args, "admit_and_reserve_v2", expected)
    results.add(
        "F6",
        "repeat-dispatch",
        dict(B=expected),
        dict(B=observed(retry)),
        before=before,
        after=image(folder),
        dispatch_count=1,
    )


def receipt_payload(q, hold, verdict, result):
    ip = q["invocation"]["payload"]
    executor = q["grant"]["payload"]["executor"]
    lines = []
    for debit in reversed(hold["buckets"]):
        amount = int(debit["amount"])
        if verdict == "UNCERTAIN":
            count = amount
        elif verdict == "REFUSE":
            count = 0
        else:
            count = {"grant": 4, "capability": 3}[debit["scope"]]
        lines.append(
            dict(
                core.without(debit, "amount", "bucket_id"),
                reserved=str(amount),
                settled=str(count),
                released=str(amount - count),
            )
        )
    data = dict(
        type="seallink-receipt/2",
        **core.COMMON,
        **actor_ref(executor),
        grant_id=ip["grant_id"],
        invocation_id=digest(ip),
        verdict=verdict,
        result_sha256=result,
        issued_at=q["chain"]["now"],
        settlements=lines,
        tip_hash=q["chain"]["tip_hash"],
        tip_height=q["chain"]["tip_height"],
    )
    # This fixture signs after observing its tip. The journal independently
    # uses the executor recording time even for an earlier signed receipt.
    require(q["chain"]["tip_header_time"] <= data["issued_at"] <= SETTLE_AT, "fixture receipt clock")
    data["executor_policy_sha256"] = data.pop("role_policy_sha256")
    if verdict == "REFUSE":
        data["refusal_code"] = "ACTION_UNSUPPORTED"
    return data


def _reply(signer, q, hold, label, verdict, result):
    body = receipt_payload(q, hold, verdict, result)
    allowed = (
        body["invocation_id"] == hold["invocation_id"]
        and body["grant_id"] == hold["grant_id"]
        and hold["executor_ref"] == actor_ref(q["grant"]["payload"]["executor"])
        and body["executor_policy_sha256"] == digest(signer.policies["receipt"])
    )
    return signer.envelope(label, "receipt", body, scope(q, "receipt"), peer=True, allowed=allowed)


def _effect(folder, q, hold, signer):
    # The worker publishes the effect, the designated executor custody then signs that exact result.
    with subprocess.Popen(
        [sys.executable, "-IB", WORKER, "effect"], cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as child:
        require(child.stdout.readline() == b"durable\n", "no durable effect")
        (effect,) = read(folder / EFFECTS)["effects"]
        equal(
            effect,
            dict(
                operation_id=OP,
                invocation_id=hold["invocation_id"],
                effect_seq=1,
                result_sha256=sha(b"completed local qualification job"),
            ),
            "durable effect",
        )
        signed = _reply(signer, q, hold, "admit", "ADMIT", effect["result_sha256"])
        child.stdin.write(sl.jcs_encode(signed))
        child.stdin.close()
        equal(child.wait(timeout=20), 72, "L2 interruption")
        require(child.stdout.read() == b"", "unexpected acknowledgement at L2")
    require(
        (folder / RETAINED / (digest(signed) + ".json")).read_bytes() == sl.jcs_encode(signed),
        "lost receipt at cut",
    )
    return signed


def _cut_ack(folder, receipt, chain):
    proc = subprocess.run(
        [sys.executable, "-IB", WORKER, "ack"],
        cwd=folder,
        timeout=60,
        input=encoded(dict(receipt=receipt, chain=chain)),
        stdout=subprocess.PIPE,
    )
    require(proc.returncode == 73 and not proc.stdout, "expected acknowledgement loss after settlement")


def _pending_effect(host, results, folder, args, hold, receipt):
    """A durable executor effect alone cannot authorize a Curator settlement."""
    pending = image(folder)
    retry = cut(folder, "settle-without-effect")
    expected = blocked("f7_recovery_incomplete")
    denied = transition(host, retry, args, "settle_invocation_v2", expected, reservation=hold, receipt=receipt)
    equal(image(retry), pending, "direct settlement changed pending state")
    results.add(
        "F6",
        "settle-without-effect",
        dict(B=expected),
        dict(B=observed(denied)),
        phase="settle_invocation_v2",
        before=pending,
        after=image(retry),
        state=snapshot(retry),
        dispatch=denied["outputs"].get("dispatch", False),
        reservation_sha256=digest(hold),
        receipt_sha256=digest(receipt),
    )


def complete(host, folder, args, receipt, q, *, modules=("core",), when=SETTLE_AT, results=None):
    hold = recovered(folder, args, modules)
    expected, lines = credits(hold, receipt)
    start = image(folder)
    result = settle(folder, receipt, q["chain"], modules=modules, when=when)
    equal([result.verdict, result.refusal_code, len(result.journal_writes)], ["ADMIT", None, 1], "A settlement")
    if results is not None:
        results.add(
            "F6",
            "executor-settlement",
            dict(A=upstream(writes=1)),
            dict(A=decision(result.verdict, result.refusal_code, len(result.journal_writes))),
            before=start,
            after=image(folder),
            hold=hold,
            receipt_sha256=digest(receipt),
            recorded_at=when,
        )
        _pending_effect(host, results, folder, args, hold, receipt)
    if hold["effect_count"] and snapshot(folder)["operations"][0]["effect_count"] == 0:
        pending = image(folder)
        recorded = transition(host, folder, args, "record_effect", local(writes=1), reservation=hold)
        if results is not None:
            results.add(
                "F6",
                "record_effect",
                dict(B=local(writes=1)),
                dict(B=observed(recorded)),
                phase="record_effect",
                before=pending,
                after=image(folder),
                state=snapshot(folder),
                dispatch=recorded["outputs"].get("dispatch", False),
                reservation_sha256=digest(hold),
            )
    before = image(folder)
    out = transition(host, folder, args, "settle_invocation_v2", local(writes=1), reservation=hold, receipt=receipt)
    applied = out["outputs"]
    equal(applied["settlements"], lines[::-1], "receipt order, complete meter keys and original buckets")
    equal(applied["released"], str(sum(int(d["released"]) for d in expected)), "aggregate check only")
    (row,) = snapshot(folder)["operations"]
    equal(row["receipt_content_addr"], digest(receipt), "receipt content address")
    equal(row["recorded_at_unix"], args["now_utc"], "broker clock changed")
    return before, hold, out


def run(host, results: Results, signer: Signer):
    q = fixture(signer.policies)
    if signer.saved is not None:
        equal(q["grant"], signer.saved["grant"], "signed grant replay")
        q["grant"] = signer.saved["grant"]
    signer.captures["grant"] = q["grant"]
    proofs = local_grant(q, signer.policies)
    authorized = _acquire(host, results, q)
    custody_controls(host, results, q, signer)
    q["invocation"] = signer.envelope(
        "invocation",
        "invocation",
        q["invocation"]["payload"],
        scope(q, "invocation"),
        peer=authorized,
        allowed=bool(proofs),
    )
    args = invocation_inputs(q, **proofs)
    base = host.work / "reserved"
    new_bundle(base, sv.FencedJournalV2(core.JOURNAL_ID, chain_scope=core.SCOPE), q["chain"])
    independent_policies(host, results, base, args)
    _prepare(host, results, q, base, args)
    before = image(base)
    deliver(host, base, sl.jcs_encode(q["invocation"]), OP, dict(request=core.without(q, "invocation")))
    hold = recovered(base, args)
    equal(
        hold["buckets"],
        [dict(d, account="own", bucket_id=k) for d, k in zip(DEBITS, ("blk:110", "sec:1765756800"))],
        "Phase 1 bucket identities",
    )
    require(
        snapshot(base)["operations"][0]["dispatch_count"] == 1 and not read(base / EFFECTS)["effects"],
        "effect before reservation",
    )
    observation = read(host.work / "phase1.json")
    equal(
        observation.pop("details"),
        dict(invocation_id=hold["invocation_id"], debits=hold["buckets"]),
        "Phase 1 response without receipt",
    )
    results.add(
        "F6",
        "reservation",
        dict(A=upstream(writes=1)),
        dict(A=observation),
        before=before,
        after=image(base),
        hold=hold,
        observation=q["chain"]["comparison_peers"],
        proof_sha256=digest(q["presentation"]),
        chain_sha256=digest(q["chain"]),
        interruption=71,
    )
    l1 = cut(base, "L1")
    # Two continuations of the same cut. Neither submits a new invocation.
    uncertain = _reply(signer, q, hold, "uncertain", "UNCERTAIN", sha(b"status unconfirmed"))
    refusal = _reply(signer, q, hold, "refuse", "REFUSE", sha(b"no effect"))
    # The terminal receipt binds a later authenticated tip. Both the time
    # window and the two-block window now differ from their Phase 1 values.
    later = copy.deepcopy(q["chain"])
    later["now"] = SETTLE_AT
    for height in range(111, 115):
        later["blocks"][core.cv.h(f"block{height}")] = height
    core.matrix.sync_chain_tip(later, 114, core.cv.h("block114"))
    later.update(tip_header_time=SETTLE_AT - 10, tip_median_time_past=SETTLE_AT - 15, tip_first_sight=SETTLE_AT - 5)
    q = dict(q, chain=later)
    write(base / BLOCKS, encoded(dict(blocks=later["blocks"])))
    approved = _effect(base, q, hold, signer)
    l2 = cut(base, "L2")
    ack = cut(l2, "lost-ack")
    _cut_ack(ack, approved, q["chain"])
    before, reservation, b = complete(host, base, args, approved, q, results=results)
    results.add(
        "F6",
        "settled",
        dict(B=local(writes=1)),
        dict(B=observed(b)),
        phase="settle_invocation_v2",
        before=before,
        after=image(base),
        state=snapshot(base),
        dispatch=b["outputs"].get("dispatch", False),
        reservation_sha256=digest(reservation),
        effects=read(base / EFFECTS),
        settlements=b["outputs"]["settlements"],
        receipt_sha256=digest(approved),
        recorded_at=SETTLE_AT,
        interruption=72,
        ack_interruption=73,
        custody=signer.authorizations,
        chain_tip=[later["tip_height"], later["tip_hash"]],
    )
    return q, args, base, l1, l2, ack, uncertain, refusal, approved


def fresh(host, results, signer):
    """Check two new signatures for one key and message separately from exact capture replay."""
    keys = signer.keys
    policies = {role: key.policy for role, key in keys.items()}
    q = fixture(policies)
    proofs = local_grant(q, policies)
    # This is a signing control only. No fresh request may reach the dispatcher.
    for role in ("invocation", "receipt"):
        key = keys[role]
        if role == "invocation":
            body = q["invocation"]["payload"]
        else:
            body = receipt_payload(
                q, dict(buckets=[dict(d, account="own") for d in DEBITS]), "REFUSE", sha(b"fixture declined")
            )
        frame = signer_request(body, key.policy, OP, role, scope(q, role))
        expected = dict(A=upstream(), B=local())
        samples = []
        for _ in range(2):
            equal(observed(wire(host, frame)), local(), role + " fresh custody wire")
            outcome = authorize(host, frame, key.policy, role, peer=True, allowed=bool(proofs))
            equal(observed(outcome), local(), role + " fresh custody")
            sample = signer._sign(key, body)
            equal([sample["payload"], sample["policy"]], [body, key.policy], role + " fresh policy")
            signer.check(sample, role)
            equal(outcome["outputs"]["signing_digest_hex"], sl.signing_digest_v2(body).hex(), "fresh preimage")
            samples.append(sample)
        from joint_prerequisites import verify_a

        measured = dict(A=verify_a(verifier(), samples[1]), B=observed(host.cli("verify-v2", samples[1])))
        same_payload = sl.jcs_encode(samples[0]["payload"]) == sl.jcs_encode(samples[1]["payload"])
        require(same_payload, role + " fresh payload differs")
        results.add(
            "P2",
            "fresh/" + role,
            expected,
            measured,
            alg=key.policy["alg"],
            signings=len(samples),
            same_payload=same_payload,
            same_policy=samples[0]["policy"] == samples[1]["policy"],
            same_signed_bytes=encoded(samples[0]) == encoded(samples[1]),
            dispatch_count=0,
            ctx_hex=outcome["outputs"]["ctx_hex"],
            envelope_sizes=[len(encoded(s)) for s in samples],
        )
        signer.fresh[role] = samples
        if role == "invocation":
            q["invocation"] = samples[0]


def independent_policies(host, results, base, args):
    """Change only the two local permissions. Neither supplies the other's decision."""
    from joint_artifacts import DENIED, PUBLICATION, Observation, Store, suite16

    corpus = suite16.strict_load((suite16.ROOT / "vectors/curator-interop-v2.json").read_bytes())
    case = next(c for c in corpus["cases"] if c["id"] == PUBLICATION.split("/")[0])
    outputs = {}
    suite16.execute_case(case, corpus, recorded=outputs)
    call = case["steps"][0]
    inputs = suite16.modules.unpack(call["request"], corpus["objects"])["inputs"]
    result = outputs[case["id"], call["id"]]
    publication = Observation(PUBLICATION, inputs, result, [inputs["raw_or_env"]["policy"]["alg"]], {}, {})
    publication.verify()
    for label, trust, permit, code in (
        ("trust-only", {}, False, ""),
        ("authority-only", dict(require_complete_veto=True), True, DENIED),
    ):
        expected = dict(
            artifact=local(code), invocation=local(writes=1) if permit else blocked("delegation_missing")
        )
        event = Store(host.work, "independent-" + label).call(host, publication, expected["artifact"], policy=trust)
        control = cut(base, label)
        answer = transition(host, control, args, "prepare", expected["invocation"], locally_authorized=permit)
        require(not any(r["dispatch_count"] for r in snapshot(control)["operations"]), "cross-policy dispatch")
        results.add(
            "F6",
            label,
            expected,
            dict(artifact=observed(event[2]), invocation=observed(answer)),
            publication_sha256=digest(result),
            artifact_policy=trust,
            policy_authorized=permit,
            dispatch_count=0,
            before=image(base),
            after=image(control),
        )
