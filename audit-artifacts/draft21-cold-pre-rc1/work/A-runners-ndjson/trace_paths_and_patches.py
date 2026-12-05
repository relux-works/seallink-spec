#!/usr/bin/env python3
"""Task 6: trace manifests (RUNNERS.md §6.1-§6.4) vs vector key paths, digests, and chain_patch semantics.

 (a) every vector key path referenced by §6.1-§6.4 exists with the exact spelling;
 (b) expected fields named by the manifests are present;
 (c) digests: trace-01 mime, trace-03 raw_input_hex vs arguments.input_sha256 (PROFILE-agent-v1 §4 line 50),
     trace-04 raw_message_utf8 vs arguments.message_sha256 (PROFILE-agent-v1 §5 line 96);
 (d) chain_patch: for every patch, apply (i) RFC 7396 MergePatch exactly as RFC 7396 §2 pseudo-code and
     (ii) the RUNNERS §6 prose algorithm ("else replace target[k] with a deep copy of v"), and report whether
     the two differ; also report every list-valued patch member (wholesale replacement) and whether the
     replaced target list is a prefix of the patch list (i.e. no data loss) and every nested null.
Run from repo root. Prints a report; exit 0.
"""
import copy
import hashlib
import json

T = {n: json.load(open("vectors/%s.json" % n, encoding="utf-8")) for n in (
    "trace-01-mail-offline-revoke", "trace-02-guardian-succession-assent",
    "trace-03-delegation-pool-single-use", "trace-04-agent-guardian-intake")}


def get(doc, path):
    cur = doc
    for p in path.split("."):
        if isinstance(cur, list):
            cur = cur[int(p)]
        else:
            if p not in cur:
                return KeyError
            cur = cur[p]
    return cur


PATHS = {
    "trace-01-mail-offline-revoke": [
        "initial_chain_state", "initial_journal_state", "ledger_state.mime_bytes_hex",
        "steps.0.result_object.object.size_bytes", "steps.0.result_object.object.mime_sha256",
        "steps.0.invocation", "steps.1.invocation", "steps.3.invocation", "steps.0.actual_message_meta",
        "steps.0.receipt", "steps.0.journal_write", "steps.0.settlement_journal_write",
        "steps.2.expected_seal_refusal", "steps.2.journal_write",
        "grant.object.payload.revocation.seal", "grant.object_id", "executor_config"],
    "trace-02-guardian-succession-assent": [
        "origin", "origin_anchor_txid", "name_binding", "name_binding_txid",
        "stage_0_initial_activation.guardian_record", "stage_0_initial_activation.guardian_assent",
        "stage_1_appointment.guardian_record", "stage_1_appointment.guardian_assent",
        "roster_transition.roster_record", "initial_guardian_1_disclosure", "majority_disclosure",
        "assent_verdicts.0", "assent_verdicts.1", "assent_verdicts.2", "contract", "chain_state",
        "assent_verdicts.2.verified_slots", "assent_verdicts.2.verified_revision", "assent_verdicts.2.derived_event_class",
        "co_tenant_same_role_contract.contract", "co_tenant_same_role_contract.assents",
        "co_tenant_same_role_contract.expected_covered_party_ids",
        "name_recovery_positive_traces.branch_a_timely_0x10_cancel_restores_b1.chain_state",
        "name_recovery_positive_traces.branch_a_timely_0x10_cancel_restores_b1.expected_active_binding_id",
        "name_recovery_positive_traces.branch_a_timely_0x10_cancel_restores_b1.expected_active_recovery_seal",
        "name_recovery_positive_traces.branch_a_timely_0x10_cancel_restores_b1.expected_cancelled_b2_refusal",
        "name_recovery_positive_traces.branch_b_post_delay_recovery_promotes_b3.chain_state",
        "name_recovery_positive_traces.branch_b_post_delay_recovery_promotes_b3.expected_active_binding_id",
        "name_recovery_positive_traces.branch_b_post_delay_recovery_promotes_b3.expected_active_recovery_seal",
        "name_recovery_positive_traces.branch_b_post_delay_recovery_promotes_b3.expected_superseded_b1_refusal",
        "name_recovery_positive_traces.candidate_b2", "name_recovery_positive_traces.candidate_b3",
        "trusted_origin_issuer_pins"],
    "trace-03-delegation-pool-single-use": [
        "r85_aggregate_budget", "r85_negative_parent", "r86_negative_parent",
        "child_1_trace.raw_input_hex", "atomic_quota_rollback.raw_input_hex",
        "child_1_trace.step_a_mempool_unconfirmed", "child_1_trace.use_txid_wrapper", "child_1_trace.actual_quota_usage",
        "confirm_use_tx_patch", "child_1_trace.step_b_crash_in_effect_window", "station_a_crash_journal_id",
        "child_1_trace.step_b_crash_in_effect_window.expected_verdict_after_restart",
        "child_1_trace.step_c_confirmed_execute", "station_a_journal_id",
        "child_1_trace.step_c_confirmed_execute.journal_chain", "child_1_trace.step_c_confirmed_execute.expected_settled_balances",
        "child_1_trace.step_d_unauthenticated_replay_rejected", "child_1_trace.step_e_authenticated_replay_same_invocation_id",
        "child_1_trace.step_f_new_nonce_replay", "child_1_trace.step_f_new_nonce_replay.chain_patch",
        "atomic_quota_rollback", "station_a_rollback_journal_id",
        "child_2_issuer_revocation.first_invocation", "station_b_config", "station_b_journal_id",
        "child_2_issuer_revocation.closure_journal_write", "child_2_issuer_revocation.subsequent_invocation",
        "station_a_config", "initial_chain_state", "parent_grant", "child_1_single_use"],
    "trace-04-agent-guardian-intake": [
        "executor_config.pinned_ward_origin_id", "raw_message_utf8", "initial_chain_state", "initial_journal_state",
        "origin", "origin_anchor_txid", "name_binding", "name_binding_txid", "guardian_records", "guardian_assents",
        "initial_guardian_disclosures", "trusted_origin_issuer_pins",
        "steps.3.derived_event_class", "steps.3.verified_slots", "steps.3.verified_guardians",
        "steps.3.journal_write", "steps.3.settlement_journal_write"],
}

# Paths that §6 names with a shorthand that does NOT exist verbatim in the vector
SHORTHAND = {
    "trace-01-mail-offline-revoke": ["grant.payload.revocation.seal"],
    "trace-03-delegation-pool-single-use": ["ch_a", "jr_a", "rb2", "use_txid"],
}


def rfc7396(target, patch):
    if isinstance(patch, dict):
        if not isinstance(target, dict):
            target = {}
        else:
            target = dict(target)
        for k, v in patch.items():
            if v is None:
                target.pop(k, None)
            else:
                target[k] = rfc7396(target.get(k), v)
        return target
    return copy.deepcopy(patch)


def runners_prose(target, patch):
    # "For every key (k, v) in patch: if v is null, delete key k from target (if present) at ANY nesting depth;
    #  else if both target[k] and v are JSON objects, recursively merge v into target[k];
    #  else replace target[k] with a deep copy of v."
    target = dict(target)
    for k, v in patch.items():
        if v is None:
            target.pop(k, None)
        elif isinstance(target.get(k), dict) and isinstance(v, dict):
            target[k] = runners_prose(target[k], v)
        else:
            target[k] = copy.deepcopy(v)
    return target


def lists_and_nulls(patch, target, path, out):
    if isinstance(patch, dict):
        for k, v in patch.items():
            p = path + "." + k
            t = target.get(k) if isinstance(target, dict) else None
            if v is None:
                out["nulls"].append((p, "target-present" if isinstance(target, dict) and k in target else "target-absent"))
            elif isinstance(v, list):
                prefix = isinstance(t, list) and v[:len(t)] == t
                out["lists"].append((p, len(t) if isinstance(t, list) else None, len(v), "prefix-preserved" if prefix else ("new" if t is None else "REPLACES-DIFFERENT")))
            elif isinstance(v, dict):
                if not isinstance(t, dict):
                    # nested nulls under an absent/non-object target are where prose != RFC 7396
                    def has_null(o):
                        return o is None or (isinstance(o, dict) and any(has_null(x) for x in o.values())) or \
                            (isinstance(o, list) and False)
                    if any(has_null(x) for x in v.values()):
                        out["nulls_under_new_object"].append(p)
                lists_and_nulls(v, t if isinstance(t, dict) else {}, p, out)


def main():
    missing = []
    for t, paths in PATHS.items():
        for p in paths:
            if get(T[t], p) is KeyError:
                missing.append((t, p))
    print("(a/b) referenced key paths checked: %d, missing: %d %s" % (sum(len(v) for v in PATHS.values()), len(missing), missing))
    for t, ps in SHORTHAND.items():
        for p in ps:
            print("     shorthand in RUNNERS (not a vector key) %s: %s exists=%s" % (t, p, get(T[t], p) is not KeyError))
    # (c) digests
    t1 = T["trace-01-mail-offline-revoke"]
    mb = bytes.fromhex(t1["ledger_state"]["mime_bytes_hex"])
    ro = t1["steps"][0]["result_object"]["object"]
    print("(c) trace-01 mime: size_bytes (Uint64Str) %s==%d %s, sha256 %s" % (ro["size_bytes"], len(mb), int(ro["size_bytes"]) == len(mb),
                                                        ro["mime_sha256"] == hashlib.sha256(mb).hexdigest()))
    t3 = T["trace-03-delegation-pool-single-use"]
    for lab, inv, rh in (("child_1_trace.invocation", t3["child_1_trace"]["invocation"], t3["child_1_trace"]["raw_input_hex"]),
                         ("atomic_quota_rollback.invocation", t3["atomic_quota_rollback"]["invocation"], t3["atomic_quota_rollback"]["raw_input_hex"]),
                         ("child_2.first_invocation", t3["child_2_issuer_revocation"]["first_invocation"], t3["child_2_issuer_revocation"]["raw_input_hex"])):
        a = inv["object"]["payload"]["arguments"]
        print("(c) trace-03 %s: SHA256(raw_input_hex bytes)==arguments.input_sha256: %s" % (lab, hashlib.sha256(bytes.fromhex(rh)).hexdigest() == a["input_sha256"]))
    t4 = T["trace-04-agent-guardian-intake"]
    for st in t4["steps"]:
        a = st["invocation"]["object"]["payload"]["arguments"]
        print("(c) trace-04 step-%d: SHA256(raw_message_utf8)==arguments.message_sha256: %s" % (st["step"], hashlib.sha256(t4["raw_message_utf8"].encode()).hexdigest() == a["message_sha256"]))
    # (d) patches
    patches = []
    for i, st in enumerate(t1["steps"]):
        if "chain_patch" in st:
            patches.append(("trace-01 step-%d" % (i + 1), "initial_chain_state", st["chain_patch"]))
    patches.append(("trace-03 confirm_use_tx_patch", "initial_chain_state", t3["confirm_use_tx_patch"]))
    patches.append(("trace-03 step_f chain_patch", "initial_chain_state", t3["child_1_trace"]["step_f_new_nonce_replay"]["chain_patch"]))
    for i, st in enumerate(t4["steps"]):
        if "chain_patch" in st:
            patches.append(("trace-04 step-%d" % (i + 1), "initial_chain_state", st["chain_patch"]))
    # apply sequentially per trace (trace-01 cumulative; trace-03 patches cumulative on ch_a; trace-04 cumulative)
    state = {"trace-01": copy.deepcopy(t1["initial_chain_state"]), "trace-03": copy.deepcopy(t3["initial_chain_state"]),
             "trace-04": copy.deepcopy(t4["initial_chain_state"])}
    state2 = copy.deepcopy(state)
    for lab, _, p in patches:
        key = lab.split()[0]
        out = {"lists": [], "nulls": [], "nulls_under_new_object": []}
        lists_and_nulls(p, state[key], "", out)
        a = rfc7396(state[key], p)
        b = runners_prose(state2[key], p)
        same = a == b
        print("(d) %-30s top-keys=%s RFC7396==RUNNERS-prose: %s; list members: %s; null members: %s; nulls under new objects: %s" % (
            lab, sorted(p), same, out["lists"], out["nulls"], out["nulls_under_new_object"]))
        state[key], state2[key] = a, b


if __name__ == "__main__":
    main()
