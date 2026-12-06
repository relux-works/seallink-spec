"""Project RUNNERS sections 5–7 and declared expectations to stdout as NDJSON.

This is an expected-output generator for auditing row coverage. It does not execute
protocol transitions and must never be used as an implementer attestation.
Run from the root of the specification tree.
"""
import json
import sys
from pathlib import Path


def add(rows, section, identifier, *, refusal="", verdict="PASS"):
    rows.append((f"{section}#{identifier}", "REFUSE" if refusal else verdict, refusal))


def direct(doc, suite):
    rows = []
    for section, val in doc.items():
        if section in {"suite", "version", "description", "cpfp_anchor"}:
            continue
        if isinstance(val, list):
            for case in val:
                refusal = case.get("expected_refusal", "")
                verdict = "PASS"
                if case.get("expected") is False:
                    if section == "predicate_matches":
                        verdict = "FAIL"
                    elif section == "predicate_narrowing":
                        refusal = "GRANT_CHILD_WIDER"
                    else:
                        raise ValueError(section)
                if case.get("expected_valid") is False:
                    refusal = refusal or ("CHAIN_FRAME_INVALID" if section == "rfc9162_consistency_proofs" else "WIRE_SIGNATURE")
                add(rows, section, case["id"], refusal=refusal, verdict=verdict)
        elif section == "merkle_batch_0x02":
            add(rows, section, "root")
            for i in range(len(val["proofs"])):
                add(rows, section, f"proof-{i}")
            add(rows, section, "negative_tampered_proof", refusal="CHAIN_FRAME_INVALID")
        elif section == "namecoin_consensus_retargets":
            for case in val["mainnet_archival"]:
                add(rows, section, case["height"])
        elif section == "namecoin_prefix_scripts":
            for group, cases in val.items():
                for case in cases:
                    add(rows, section + "." + group, case["id"], refusal=case.get("expected_refusal", ""))
        elif section in {"clause_commitment", "claim_obj_golden"}:
            add(rows, section, 0)
        elif section == "three_hashes_and_signatureset":
            for key in ("2of3_ab", "2of3_ac"):
                add(rows, section, key)
            for case in val["negative_signaturesets"]:
                add(rows, "negative_signaturesets", case["id"], refusal=case["expected_refusal"])
        elif section == "journal_commit_vectors":
            add(rows, section, "init")
            for step in val["steps"]:
                add(rows, section, step["id"])
        elif section == "device_signature_algorithms":
            for key in sorted(set(val) - {"rule"}):
                add(rows, section, key)
        elif section == "artifact_and_log_primitives":
            for group, cases in val.items():
                prefix = section + "." + group
                if group == "rules":
                    continue
                if group == "log_entry_digests":
                    for key in sorted(k for k in cases if k.startswith("entry_")):
                        add(rows, prefix, key)
                elif group == "x25519_low_order_rejects":
                    for i in range(len(cases)):
                        add(rows, prefix, i, refusal="WIRE_KEY")
                elif isinstance(cases, list):
                    for case in cases:
                        add(rows, prefix, case["id"])
                else:
                    refusal = {"auxpow_parent_is_auxpow_reject": "TICKET_PROOF_INVALID", "ed25519_mixed_order_R_reject": "WIRE_SIGNATURE"}.get(group, "")
                    add(rows, prefix, 0, refusal=refusal)
        else:
            raise ValueError((suite, section))
    return sorted(rows, key=lambda row: row[0].split("#", 1)[0])


def trace_events(doc, suite):
    if suite.startswith(("trace-01", "trace-04")):
        for step in doc["steps"]:
            yield step.get("expected_verdict", "REFUSE"), step.get("expected_refusal") or step.get("expected_seal_refusal", "")
    elif suite.startswith("trace-02"):
        for event in [*doc["assent_verdicts"], doc["co_tenant_same_role_contract"]]:
            yield event["expected_verdict"], event.get("expected_refusal") or ""
        branches = doc["name_recovery_positive_traces"]
        for key, refusal in [("branch_a_timely_0x10_cancel_restores_b1", "expected_cancelled_b2_refusal"),
                             ("branch_b_post_delay_recovery_promotes_b3", "expected_superseded_b1_refusal")]:
            yield branches[key]["expected_verdict"], ""
            yield "REFUSE", branches[key][refusal]
    elif suite.startswith("trace-03"):
        child = doc["child_1_trace"]
        for key in sorted(k for k in child if k.startswith("step_")):
            step = child[key]
            yield step.get("expected_verdict") or step["expected_verdict_after_restart"], step.get("expected_refusal") or ""
        rollback = doc["atomic_quota_rollback"]
        yield rollback["expected_verdict"], rollback["expected_refusal"]
        revoked = doc["child_2_issuer_revocation"]
        yield "REFUSE", revoked["first_observation_refusal"]
        yield "REFUSE", revoked["subsequent_request_refusal"]
    else:
        raise ValueError(suite)


def expectations(path):
    doc = json.loads(path.read_bytes())
    if path.name == "refusal-coverage-matrix.json":
        return [(v["code"], "REFUSE", v["expected_refusal"]) for v in doc["cases"]]
    if path.name == "security-conformance.json":
        return [(v["id"], v["expected_verdict"], v["expected_refusal"] or "") for v in doc["cases"]]
    if path.name.startswith("trace-"):
        return [(f"{path.name[:8]}#step-{i}", *outcome) for i, outcome in enumerate(trace_events(doc, path.name), 1)]
    return direct(doc, path.name)


def main():
    for path in sorted(Path("vectors").glob("*.json")):
        rows = expectations(path)
        for identifier, verdict, refusal in rows:
            if bool(refusal) != (verdict == "REFUSE"):
                raise ValueError((identifier, verdict, refusal))
            row = dict(id=identifier, ok=True, refusal_code=refusal, suite=path.name, verdict=verdict)
            sys.stdout.buffer.write(json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode() + b"\n")


if __name__ == "__main__":
    main()
