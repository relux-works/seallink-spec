#!/usr/bin/env python3
"""PoC B (trace contracts, RUNNERS §6): mechanical check of the four trace manifests.

 (a) every key path named in §6.1-§6.4 resolves in the trace vector (exact spelling);
 (b) digests asserted by §6 (trace-01 MIME size/sha256, trace-03 SHA256(raw_input_hex)==arguments.input_sha256,
     trace-04 SHA256(raw_message_utf8)==arguments.message_sha256) hold;
 (c) chain_patch: RFC 7396 (§2 pseudo-code) vs the §6 prose algorithm on every patch, nested nulls, list members;
 (d) trace-02 branch verdicts pinned (draft.21 A-06);
 (e) FINDING check: vector members that the trace steps NEED but §6 never names (origin-bundle assembly inputs):
     `trusted_origin_issuer_pins` (trace-02/04), trace-04 `grant_ref`, the `initial_guardian_disclosures` slot key and
     `majority_disclosure` -> `opened_majority_unix`/`majority_salt_hex` mapping, extra `commitment_hex` members.
CONFIRMED iff (e) finds outcome-relevant members not named by §6 while (a)-(d) hold.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import copy
import hashlib
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402


def get(doc, path):
    cur = doc
    for p in path.split("."):
        if isinstance(cur, list):
            try:
                cur = cur[int(p)]
            except (ValueError, IndexError):
                return KeyError
        elif isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return KeyError
    return cur


PATHS = {  # every vector path §6 names (draft.22 text), normalised to dotted form
    0: ["initial_chain_state", "initial_journal_state", "ledger_state.mime_bytes_hex",
        "steps.0.result_object.object.size_bytes", "steps.0.result_object.object.mime_sha256",
        "steps.0.invocation", "steps.1.invocation", "steps.3.invocation", "steps.0.actual_message_meta",
        "steps.0.receipt", "steps.0.journal_write", "steps.0.settlement_journal_write",
        "steps.2.expected_seal_refusal", "steps.2.journal_write", "grant.object.payload.revocation.seal", "grant.object_id"],
    1: ["origin", "origin_anchor_txid", "name_binding", "name_binding_txid",
        "stage_0_initial_activation.guardian_record", "stage_0_initial_activation.guardian_assent",
        "stage_1_appointment.guardian_record", "stage_1_appointment.guardian_assent",
        "roster_transition.roster_record", "initial_guardian_1_disclosure", "majority_disclosure",
        "assent_verdicts.0", "assent_verdicts.1", "assent_verdicts.2", "contract", "chain_state",
        "assent_verdicts.2.verified_slots", "assent_verdicts.2.verified_revision", "assent_verdicts.2.derived_event_class",
        "co_tenant_same_role_contract.contract", "co_tenant_same_role_contract.assents",
        "co_tenant_same_role_contract.expected_covered_party_ids",
        "name_recovery_positive_traces.branch_a_timely_0x10_cancel_restores_b1.chain_state",
        "name_recovery_positive_traces.branch_a_timely_0x10_cancel_restores_b1.expected_verdict",
        "name_recovery_positive_traces.branch_a_timely_0x10_cancel_restores_b1.expected_active_binding_id",
        "name_recovery_positive_traces.branch_a_timely_0x10_cancel_restores_b1.expected_active_recovery_seal",
        "name_recovery_positive_traces.branch_a_timely_0x10_cancel_restores_b1.expected_cancelled_b2_refusal",
        "name_recovery_positive_traces.branch_b_post_delay_recovery_promotes_b3.chain_state",
        "name_recovery_positive_traces.branch_b_post_delay_recovery_promotes_b3.expected_verdict",
        "name_recovery_positive_traces.branch_b_post_delay_recovery_promotes_b3.expected_active_binding_id",
        "name_recovery_positive_traces.branch_b_post_delay_recovery_promotes_b3.expected_active_recovery_seal",
        "name_recovery_positive_traces.branch_b_post_delay_recovery_promotes_b3.expected_superseded_b1_refusal",
        "name_recovery_positive_traces.candidate_b2", "name_recovery_positive_traces.candidate_b3"],
    2: ["r85_aggregate_budget", "r85_negative_parent", "r86_negative_parent",
        "child_1_trace.raw_input_hex", "atomic_quota_rollback.raw_input_hex", "child_2_issuer_revocation.raw_input_hex",
        "child_1_trace.step_a_mempool_unconfirmed", "child_1_trace.use_txid_wrapper", "child_1_trace.actual_quota_usage",
        "initial_chain_state", "confirm_use_tx_patch", "station_a_journal_id",
        "child_1_trace.step_b_crash_in_effect_window", "station_a_crash_journal_id",
        "child_1_trace.step_c_confirmed_execute", "child_1_trace.step_c_confirmed_execute.journal_chain",
        "child_1_trace.step_c_confirmed_execute.expected_settled_balances",
        "child_1_trace.step_d_unauthenticated_replay_rejected", "child_1_trace.step_e_authenticated_replay_same_invocation_id",
        "child_1_trace.step_f_new_nonce_replay", "child_1_trace.step_f_new_nonce_replay.chain_patch",
        "atomic_quota_rollback", "station_a_rollback_journal_id", "child_2_issuer_revocation.first_invocation",
        "station_b_config", "station_b_journal_id", "child_2_issuer_revocation.closure_journal_write",
        "child_2_issuer_revocation.subsequent_invocation"],
    3: ["executor_config", "executor_config.pinned_ward_origin_id", "raw_message_utf8", "steps.3.derived_event_class",
        "steps.3.verified_slots", "steps.3.verified_guardians", "steps.3.journal_write", "steps.3.settlement_journal_write"],
}


def rfc7396(target, patch):  # RFC 7396 §2 pseudo-code
    if isinstance(patch, dict):
        target = dict(target) if isinstance(target, dict) else {}
        for k, v in patch.items():
            if v is None:
                target.pop(k, None)
            else:
                target[k] = rfc7396(target.get(k), v)
        return target
    return copy.deepcopy(patch)


def runners_prose(target, patch):  # RUNNERS §6 draft.22 bullet, transcribed literally
    target = dict(target)
    for k, v in patch.items():
        if v is None:
            target.pop(k, None)
        elif isinstance(v, dict):
            target[k] = runners_prose(target[k] if isinstance(target.get(k), dict) else {}, v)
        else:
            target[k] = copy.deepcopy(v)
    return target


def walk_nulls(o, path, out):
    if isinstance(o, dict):
        for k, v in o.items():
            if v is None:
                out.append(path + "." + k)
            walk_nulls(v, path + "." + k, out)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk_nulls(v, path + "[%d]" % i, out)


def main():
    try:
        T = [B.load(p) for p in B.TRACES]
        md = B.runners_lines()
        s6 = "\n".join(md[B.find_line("## 6. Sequential", md) - 1:B.find_line("## 7. Canonical", md) - 1])
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    miss = [(i, p) for i, ps in PATHS.items() for p in ps if get(T[i], p) is KeyError]
    print("(a) §6 key paths checked: %d, missing: %d %s" % (sum(len(v) for v in PATHS.values()), len(miss), miss))
    # (b) digests
    t1, t2, t3, t4 = T
    mb = bytes.fromhex(t1["ledger_state"]["mime_bytes_hex"])
    ro = t1["steps"][0]["result_object"]["object"]
    dig = [int(ro["size_bytes"]) == len(mb), ro["mime_sha256"] == hashlib.sha256(mb).hexdigest()]
    for inv, rh in ((t3["child_1_trace"]["invocation"], t3["child_1_trace"]["raw_input_hex"]),
                    (t3["atomic_quota_rollback"]["invocation"], t3["atomic_quota_rollback"]["raw_input_hex"]),
                    (t3["child_2_issuer_revocation"]["first_invocation"], t3["child_2_issuer_revocation"]["raw_input_hex"]),
                    (t3["child_2_issuer_revocation"]["subsequent_invocation"], t3["child_2_issuer_revocation"]["raw_input_hex"])):
        dig.append(hashlib.sha256(bytes.fromhex(rh)).hexdigest() == inv["object"]["payload"]["arguments"]["input_sha256"])
    for st in t4["steps"]:
        dig.append(hashlib.sha256(t4["raw_message_utf8"].encode()).hexdigest() ==
                   st["invocation"]["object"]["payload"]["arguments"]["message_sha256"])
    print("(b) digest bindings hold: %d/%d" % (sum(dig), len(dig)))
    # (c) chain patches
    patches = [("trace-01", s["chain_patch"]) for s in t1["steps"] if "chain_patch" in s]
    patches += [("trace-03", t3["confirm_use_tx_patch"]), ("trace-03", t3["child_1_trace"]["step_f_new_nonce_replay"]["chain_patch"])]
    patches += [("trace-04", s["chain_patch"]) for s in t4["steps"] if "chain_patch" in s]
    st_a = {"trace-01": t1["initial_chain_state"], "trace-03": t3["initial_chain_state"], "trace-04": t4["initial_chain_state"]}
    st_b = dict(st_a)
    same, nulls = 0, []
    for lab, p in patches:
        a, b = rfc7396(st_a[lab], p), runners_prose(st_b[lab], p)
        same += (a == b)
        walk_nulls(p, lab, nulls)
        st_a[lab], st_b[lab] = a, b
    print("(c) chain_patch: %d patches, RFC 7396 == §6 prose on %d, null members in patches: %d %s"
          % (len(patches), same, len(nulls), nulls))
    nested = {"a": {"x": {"y": None, "z": 1}}}
    print("    synthetic nested-null patch {'a':{'x':{'y':null,'z':1}}} onto {}: RFC7396=%s prose=%s"
          % (rfc7396({}, nested), runners_prose({}, nested)))
    # (d) trace-02 verdict pinning
    nr = t2["name_recovery_positive_traces"]
    pinned = [nr[b].get("expected_verdict") for b in ("branch_a_timely_0x10_cancel_restores_b1", "branch_b_post_delay_recovery_promotes_b3")]
    print("(d) trace-02 branch expected_verdict: %s" % pinned)
    # (e) members needed by the trace steps but not named anywhere in §6
    need = []
    for i, label in ((1, "trace-02"), (3, "trace-04")):
        pins = T[i].get("trusted_origin_issuer_pins")
        if pins and "trusted_origin_issuer_pins" not in s6:
            need.append("%s.trusted_origin_issuer_pins=%s (origin verification of steps %s; §2 default `[]` = none trusted)"
                        % (label, [p["name"] for p in pins], "5,7" if i == 1 else "1-4"))
    if "grant_ref" in str(t4["steps"]) and "grant_ref" not in s6:
        need.append("trace-04.steps[].grant_ref=%s (selects the grant; never mentioned in §6.4)" % [s["grant_ref"] for s in t4["steps"]])
    if not re.search(r"initial_guardian_1_disclosure[^\n]*slot", s6):
        need.append("trace-02.initial_guardian_1_disclosure -> initial_guardian_disclosures slot key not stated (vector name implies \"1\")")
    if "opened_majority_unix" not in s6:
        need.append("trace-02.majority_disclosure{%s} -> OriginBundle{opened_majority_unix, majority_salt_hex} mapping not stated"
                    % ",".join(sorted(t2["majority_disclosure"])))
    extra = [k for k in t2["initial_guardian_1_disclosure"] if k not in ("salt_hex", "name_pin")]
    extra4 = sorted({k for v in t4["initial_guardian_disclosures"].values() for k in v if k not in ("salt_hex", "name_pin")})
    if extra or extra4:
        need.append("guardian disclosures carry members outside RUNNERS §3.1 shape {salt_hex, name_pin?}: trace-02 %s, trace-04 %s"
                    % (extra, extra4))
    for n in need:
        print("(e) " + n)
    clean = not miss and all(dig) and same == len(patches) and pinned == ["ADMIT_WARD", "ADMIT_WARD"]
    if need and clean:
        print("RESULT: CONFIRMED §6 paths/digests/patches/pinning hold, but %d trace-step inputs are needed yet unnamed by §6 "
              "(incl. trusted_origin_issuer_pins in trace-02/04)" % len(need))
        return 0
    print("RESULT: NOT-CONFIRMED clean=%s need=%d" % (clean, len(need)))
    return 1


if __name__ == "__main__":
    sys.exit(main())
