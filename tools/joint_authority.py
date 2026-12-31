"""F5. Feed only current proofs, signed pins and independently durable barriers to Curator."""

from __future__ import annotations

import copy
import json

import build_controller_continuity_v2_suite as history
import build_core_authority_v2_suite as core
import seallink_ref as sl
import seallink_verifier as sv
from joint_common import (
    ROOT,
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
    upstream,
    write,
)
from joint_host import Host
from joint_prerequisites import PROFILE

DELEGATION = "DELEGATION_VERIFICATION_FAILED"
EPOCH = "epoch_changed_reauth_required"
AFFILIATION = "affiliation_revoked_or_invalid"
UNAVAILABLE = "controller_proof_unavailable"
BROKEN = "scoped_role_broken"
MODULES = ["core", "custody-signer-v1", "service-broker-v1", "seallink-authority-v1"]


def principal(row):
    return {k: row[k] for k in ("actor_id", "controller_epoch")}


def actor_ref(row):
    return dict(principal(row), role_policy_sha256=row["policy_sha256"])


def blocked(reason):
    return local(DELEGATION, reason=reason)


def _continuity(host: Host, **inputs):
    query = dict(action="v2_continuity_eval", enabled_modules=MODULES, **inputs)
    answer = host.cli("eval-authority-v2", query)
    equal(answer, host.api("authority", query), "continuity API/CLI")
    if answer["verdict"] == "admit":
        equal(answer["outputs"]["caller_actor"], inputs["caller_actor"], "actor projection")
    return answer


def _walk(case, suite, path):
    # One persisted witness per history, including the prior observations of recovery.
    calls = [case]
    while "prior" in calls[-1]:
        calls.append(calls[-1]["prior"])
    prior = {}
    for entry in reversed(calls):
        prior = read(path) if path.is_file() else {}
        if not prior:
            sv.FencedJournal(history.h("controller-journal"), chain_scope=core.SCOPE, external_witness=prior)
        witness = copy.deepcopy(prior)
        q = history.unpack(entry, suite)
        code, state, facts = history.observe(q, witness)
        equal(code, entry["expected_refusal"], case["id"] + " history")
        equal(facts, entry["expected_closures"], case["id"] + " authenticated closures")
        for k, value in entry["expected_state"].items():
            equal(state[k], value, case["id"] + " " + k)
        if code == history.MISSING:
            equal(witness, prior, "proof gap changed history")
        if witness != prior:
            write(path, encoded(witness))
    return q, code, state, facts, prior.get("controller_closures_v2", {})


def controller(host: Host, results: Results):
    suite = json.loads((ROOT / "vectors/controller-continuity-v2.json").read_bytes())
    cases = {c["id"]: c for c in suite["cases"]}
    for suffix, epoch, role, reason in (
        ("1a", 1, "grant", ""),
        ("2-renew", 1, "grant", ""),
        ("4-rotate", 1, "grant", ""),
        ("7a-internal", 2, "grant", EPOCH),
        ("7b-transfer", 2, "grant", EPOCH),
        ("8-recover-earlier", 2, "grant", EPOCH),
        ("6-close-release", 1, "release", BROKEN),
        ("6-isolate-release", 1, "grant", ""),
        ("6-reopen-new-release", 1, "release", ""),
        ("4-missing", 1, "grant", UNAVAILABLE),
        ("9-retain-other", 1, "grant", UNAVAILABLE),
    ):
        name = "B-ml-dsa-65-" + suffix
        case = cases[name]
        expected = dict(A=upstream(case["expected_refusal"]), B=blocked(reason) if reason else local())
        q, code, state, facts, prior = _walk(case, suite, host.work / (name + ".json"))
        if suffix == "1a":
            first = state
        binding = principal(first)
        current = state or first
        equal(principal(current), dict(binding, controller_epoch=epoch), name + " stable identity")
        if suffix in ("2-renew", "4-rotate"):
            equal(state["role_policies"]["grant"], first["role_policies"]["grant"], "compatible grant policy")
            equal(
                state["controller_policy_sha256"] == first["controller_policy_sha256"],
                suffix == "2-renew",
                "control rotation",
            )
        closures = [dict(f, closure_kind="role_broken") for f in facts.values() if f.get("role") == "release"]
        inputs = dict(
            caller_actor=binding,
            role=role,
            controller_closures=closures,
            current_ref=dict(principal(current), role_policy_sha256=current["role_policies"][role]),
            proof_verified=code != history.MISSING,
        )
        if suffix == "4-missing":
            del inputs["current_ref"]
        reply = _continuity(host, **inputs)
        if suffix.startswith("6-"):
            (fact,) = closures
            equal(
                [fact["role"], fact["broken_policy_sha256"], fact["actor_id"], fact["cutoff_height"]],
                ["release", first["role_policies"]["release"], first["actor_id"], 100],
                "scoped 0x0b",
            )
        if reason == UNAVAILABLE:
            equal(reply["outputs"]["observation"], "unavailable", "proof gap")
            if suffix == "9-retain-other":
                require(prior and closures, "lost prior closure")
                # A known closure wins over a missing proof only for that exact role and policy.
                hit = closures[0]
                retained = _continuity(
                    host,
                    **dict(
                        inputs,
                        role=hit["role"],
                        current_ref=dict(binding, role_policy_sha256=hit["broken_policy_sha256"]),
                    ),
                )
                equal(observed(retained), blocked(BROKEN), "proof gap erased authenticated closure")
        results.add(
            "F5",
            name,
            expected,
            dict(A=upstream(code), B=observed(reply)),
            chain_sha256=digest(q["chain"]),
            proofs_sha256=digest(q["proof_bundle"]),
            clock=q["chain"]["now"],
            binding=binding,
            current=state,
            input=inputs,
            prior_closures=prior,
            closures=facts,
            response=reply,
        )


def verifier(modules=("core",)):
    return sv.Tier1Verifier(*core.SCOPE, enabled_profiles=PROFILE, enabled_modules=modules)


def admission(q: J, journal, modules=("core",)):
    return verifier(modules).admit_and_reserve_v2(
        sl.jcs_encode(q["invocation"]),
        q["grant"],
        q["presentation"],
        sv.ChainView(q["chain"]),
        q["executor_cfg"],
        journal,
    )


def bilateral(q: J, *, linked=True):
    """Authenticate both proofs separately. Never copy the grant's expected IDs into their results."""
    v = verifier()
    chain = sv.ChainView(q["chain"])
    pres, grant = q["presentation"], q["grant"]
    issuer = v.verify_v2_role_authority(grant, chain=chain, role="grant", **pres["issuer"])
    require(issuer.verdict == "ADMIT", "unauthenticated grant")
    journal = sv.FencedJournalV2(core.h("qualification-proofs"), chain_scope=core.SCOPE)
    membership = v.verify_set_entry_v2(
        pres["member_entry_proof"], chain=chain, journal=journal, **pres["organization"]
    )
    selection = v.verify_statement_v2(
        pres["reciprocal_statement"],
        chain=chain,
        cert_proof=pres["cert_proof"],
        require_current_cert=True,
        **pres["recipient"],
    )
    for item in (membership, selection):
        require(item.verdict == "ADMIT" or item.refusal_code == "SEAL_SPENT", "unusable membership evidence")
    if selection.verdict == "ADMIT":
        equal(selection.details["selection_status"], "current", "reciprocal selection")
    entry = pres["member_entry_proof"]["entry"]
    statement = pres["reciprocal_statement"]["payload"]
    subject = statement["subject"]
    require(subject["relation"] == "member-of", "reciprocal direction")
    if membership.verdict == "ADMIT":
        equal(membership.details["entry_id"], digest(entry), "member proof")
    member = dict(
        actor_id=entry["member_actor_id"],
        controller_epoch=entry["member_controller_epoch"],
        org_actor_id=entry["org_actor_id"],
        org_controller_epoch=entry["org_controller_epoch"],
        active=membership.verdict == "ADMIT",
        member_entry_id=digest(entry),
        roles=entry["roles"],
    )
    reciprocal = dict(
        principal(statement),
        org_actor_id=subject["peer_actor_id"],
        org_controller_epoch=subject["peer_controller_epoch"],
        active=selection.verdict == "ADMIT",
        reciprocal_statement_id=digest(statement),
        roles=subject["roles"],
    )
    same_entry = subject["member_entry_id"] == member["member_entry_id"]
    equal(same_entry, linked, "reciprocal entry link")
    # A live statement about a different enrollment supplies no active
    # reciprocal proof for the requested member entry.
    reciprocal["active"] &= same_entry
    return dict(
        caller_actor=principal(grant["payload"]["recipient"]),
        current_ref=actor_ref(grant["payload"]["recipient"]),
        role="invocation",
        proof_verified=True,
        affiliation_ref=grant["payload"]["affiliation_ref"],
        member=member,
        reciprocal=reciprocal,
    )


def membership(host, results):
    suite = json.loads((ROOT / "vectors/core-authority-v2.json").read_bytes())
    cases = {c["id"]: c for c in suite["cases"]}
    for name in (
        "D-refresh-after-restart",
        "D-reenrollment-clean",
        "D-reenrollment-closed",
        "D-member-roles",
        "D-spliced-roles",
        "D-invalid-required-roles",
        "D-invalid-member-entry-id",
        "D-invalid-reciprocal-statement-id",
        "D-invalid-org-actor-id",
        "D-invalid-org-controller-epoch",
        "D-spent-statement",
    ):
        j = sv.FencedJournalV2(core.JOURNAL_ID, chain_scope=core.SCOPE)
        for index, call in enumerate(cases[name]["steps"]):
            key = f"{name}/{index}"
            if call["operation"] == "restart":
                file = host.work / (name + "-restart.json")
                write(file, encoded(dict(witness=j.external_witness, entries=j.entries)))
                disk = read(file)
                j = sv.FencedJournalV2.replay_persisted_entries(
                    core.JOURNAL_ID,
                    [encoded(e) for e in disk["entries"]],
                    chain_scope=core.SCOPE,
                    external_witness=disk["witness"],
                    store_commitment=disk["witness"]["commitment"],
                )
                equal(j.entries, disk["entries"], "membership restart")
                continue
            # D-spent-statement's separate retry carries an unspent view. Preserve the
            # authenticated closure, exercised by D-reenrollment-closed after restart.
            if name == "D-spent-statement" and index:
                break
            require(call["operation"] == "reserve", "unexpected membership operation")
            expected = dict(
                A=upstream(call["code"], int(bool(call["write"]))),
                B=blocked(AFFILIATION) if call["code"] else local(),
            )
            q = core.unpack(call, suite)
            inputs = bilateral(q, linked=name != "D-member-roles")
            before = copy.deepcopy(j.external_witness)
            response = admission(q, j)
            reply = _continuity(host, **inputs)
            measured = dict(
                A=decision(response.verdict, response.refusal_code, len(response.journal_writes)), B=observed(reply)
            )
            if not response.journal_writes:
                equal(j.external_witness, before, key + " partial write")
            else:
                equal(response.journal_writes[0]["kind"], call["write"], "membership write")
            ref = inputs["affiliation_ref"]
            if not call["code"]:
                for side, field in (("member", "member_entry_id"), ("reciprocal", "reciprocal_statement_id")):
                    fact = inputs[side]
                    equal(principal(fact), inputs["caller_actor"], side + " actor")
                    for k in ("org_actor_id", "org_controller_epoch", field):
                        equal(fact[k], ref[k], side + " affiliation")
                    require(fact["active"] and set(ref["required_roles"]) <= set(fact["roles"]), side + " roles")
                proof = digest(q["presentation"]["member_entry_proof"]["proof"])
                if not index:
                    original = (ref, proof)
                else:
                    require(ref == original[0] and proof != original[1], "refreshed path changed enrollment")
            if name == "D-reenrollment-closed" and index:
                equal(j.entries[0]["body"]["reason"], "affiliation_revoked", "lost grant closure")
                equal(j.pos, 1, "new enrollment revived old grant")
            results.add(
                "F5",
                key,
                expected,
                measured,
                input=inputs,
                response=reply,
                grant_id=digest(q["grant"]["payload"]),
                chain_sha256=digest(q["chain"]),
                proofs_sha256=digest(q["presentation"]),
                before=before,
                after=j.external_witness,
                delta=response.journal_writes,
            )


def compatible_grants(host, results):
    """The same signed grant survives renewal and Row 4 only while its issuer role is compatible."""
    from joint_exchange import invocation_inputs, new_bundle, transition

    fixture = core.Fixture()
    grant = fixture.grant(affiliated=True)
    actor = principal(grant["payload"])
    before = grant["payload"]["role_policy_sha256"]
    controls = (
        ("renew", "", ""),
        ("new-control", "", ""),
        ("rotate-grant", "WIRE_SIGNATURE", "delegation_missing"),
    )
    for event, code, reason in controls:
        expected = dict(A=upstream(code, 0 if code else 1), B=blocked(reason) if reason else local(writes=1))
        f = copy.deepcopy(fixture)
        proof = core.certify(f.member, [f.reciprocal])[0]
        if event == "renew":
            f.issuer.previous_pins.append(f.issuer.pin)
        view = f.view(issuer="" if event == "renew" else event)
        view["presentation"]["cert_proof"] = proof
        q = core.request(f, grant, view=view)
        v = verifier()
        state, error = v.resolve_controller_v2(chain=sv.ChainView(q["chain"]), **q["presentation"]["issuer"])
        require(not error and len(q["chain"]["names"][f.issuer.name]["updates"]) == 2, "grant issuer history")
        equal(principal(state), actor, "grant epoch")
        current = dict(actor, role_policy_sha256=state["role_policies"]["grant"])
        continuity = _continuity(host, caller_actor=actor, role="grant", current_ref=current, proof_verified=True)
        equal(observed(continuity), local(), "same-epoch continuity")
        # Identity continuity and authorization under the actual role key are independent checks.
        compatible = current["role_policy_sha256"] == before
        equal(compatible, event != "rotate-grant", "policy compatibility")
        issuer = v.verify_v2_role_authority(
            grant, chain=sv.ChainView(q["chain"]), role="grant", **q["presentation"]["issuer"]
        )
        equal(issuer.refusal_code or "", code, event + " signed authority")
        inputs = invocation_inputs(q, **bilateral(q)) if compatible else invocation_inputs(q)
        folder = host.work / ("grant-" + event)
        journal = sv.FencedJournalV2(core.JOURNAL_ID, chain_scope=core.SCOPE)
        new_bundle(folder, journal, q["chain"])
        authorized = compatible and issuer.verdict == "ADMIT"
        response = transition(host, folder, inputs, "prepare", expected["B"], locally_authorized=authorized)
        outcome = admission(q, journal)
        results.add(
            "F5",
            "grant/" + event,
            expected,
            dict(
                A=decision(outcome.verdict, outcome.refusal_code, len(outcome.journal_writes)), B=observed(response)
            ),
            grant_id=digest(grant["payload"]),
            signed_address=digest(grant),
            actor=actor,
            original_policy=before,
            current=current,
            continuity=continuity,
            chain_sha256=digest(q["chain"]),
            proof_sha256=digest(q["presentation"]),
            dispatch_count=0,
        )


def run(host: Host, results: Results):
    controller(host, results)
    membership(host, results)
    compatible_grants(host, results)
