#!/usr/bin/env python3
"""Check the declared fixture outcomes against the draft.22 published target.

This checks only the fixtures and their canonical representation. For observed
protocol verdicts, run the Rust crate. No transcript is written by this script.
"""
import json, hashlib
from pathlib import Path
from collections import Counter
from sys import argv

d = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parents[3]
total = Counter()
transcript = hashlib.sha256()
for suite in sorted(
    json.loads((d / "conformance/floor.json").read_text())["required_vector_suites"]
):
    doc = json.loads((d / "vectors" / suite).read_text())
    rows = []

    def emit(i, v="PASS", c=""):
        rows.append(dict(id=i, ok=True, refusal_code=c, suite=suite, verdict=v))

    def fixture(i, row, v=None, c=None):
        c = c or row.get("expected_refusal") or row.get("expected_seal_refusal") or ""
        v = (
            v
            or row.get("expected_verdict")
            or row.get("expected_verdict_after_restart")
            or ("REFUSE" if c else "PASS")
        )
        assert bool(c) == (v == "REFUSE"), (i, v, c)
        emit(i, v, c)

    def section(key, seq):
        for ix, z in enumerate(seq):
            i = key + "#" + str(z.get("id", ix) if isinstance(z, dict) else ix)
            if key == "predicate_matches" and not z["expected"]:
                emit(i, "FAIL")
            elif key == "predicate_narrowing" and not z["expected"]:
                emit(i, "REFUSE", "GRANT_CHILD_WIDER")
            elif (
                key in ("fido2_wire_checks", "ed25519_speccheck")
                and not z["expected_valid"]
            ):
                emit(i, "REFUSE", "WIRE_SIGNATURE")
            elif key == "rfc9162_consistency_proofs" and not z["expected_valid"]:
                emit(i, "REFUSE", "CHAIN_FRAME_INVALID")
            elif key.endswith(".x25519_low_order_rejects"):
                emit(i, "REFUSE", "WIRE_KEY")
            else:
                fixture(i, z)

    if "cases" in doc:
        for z in doc["cases"]:
            fixture(z.get("id", z.get("code")), z)
    elif suite.startswith("trace-"):
        if "steps" in doc:
            steps = doc["steps"]
        elif suite.startswith("trace-02"):
            branches = doc["name_recovery_positive_traces"]
            ba = branches["branch_a_timely_0x10_cancel_restores_b1"]
            bb = branches["branch_b_post_delay_recovery_promotes_b3"]
            steps = doc["assent_verdicts"] + [
                doc["co_tenant_same_role_contract"],
                ba,
                {"expected_refusal": ba["expected_cancelled_b2_refusal"]},
                bb,
                {"expected_refusal": bb["expected_superseded_b1_refusal"]},
            ]
        else:
            steps = [
                v
                for k, v in sorted(doc["child_1_trace"].items())
                if k.startswith("step_")
            ] + [
                doc["atomic_quota_rollback"],
                {
                    "expected_refusal": doc["child_2_issuer_revocation"][
                        "first_observation_refusal"
                    ]
                },
                {
                    "expected_refusal": doc["child_2_issuer_revocation"][
                        "subsequent_request_refusal"
                    ]
                },
            ]
        for n, z in enumerate(steps, 1):
            fixture(suite[:8] + "#step-" + str(n), z)
    else:
        for k, z in doc.items():
            if k in ("suite", "description", "version", "cpfp_anchor"):
                continue
            if isinstance(z, list):
                section(k, z)
            elif k == "merkle_batch_0x02":
                emit(k + "#root")
                for ix in range(len(z["proofs"])):
                    emit(k + "#proof-" + str(ix))
                emit(k + "#negative_tampered_proof", "REFUSE", "CHAIN_FRAME_INVALID")
            elif k == "namecoin_consensus_retargets":
                for c in z["mainnet_archival"]:
                    emit(k + "#" + str(c["height"]))
            elif k == "namecoin_prefix_scripts":
                for child, seq in z.items():
                    if isinstance(seq, list):
                        section(k + "." + child, seq)
            elif k in ["clause_commitment", "claim_obj_golden"]:
                emit(k + "#0")
            elif k == "device_signature_algorithms":
                for name in sorted(set(z) - {"rule"}):
                    emit(k + "#" + name)
            elif k == "three_hashes_and_signatureset":
                for sub in ("2of3_ab", "2of3_ac"):
                    emit(k + "#" + sub)
                section("negative_signaturesets", z["negative_signaturesets"])
            elif k == "journal_commit_vectors":
                emit(k + "#init")
                section(k, z["steps"])
            elif k == "artifact_and_log_primitives":
                for a, y in z.items():
                    p = k + "." + a
                    if a == "rules":
                        continue
                    if isinstance(y, list):
                        section(p, y)
                    elif a == "log_entry_digests":
                        for e in sorted(e for e in y if e.startswith("entry_")):
                            emit(p + "#" + e)
                    elif a == "auxpow_parent_is_auxpow_reject":
                        emit(p + "#0", "REFUSE", "TICKET_PROOF_INVALID")
                    elif a == "ed25519_mixed_order_R_reject":
                        emit(p + "#0", "REFUSE", "WIRE_SIGNATURE")
                    else:
                        emit(p + "#0")
            else:
                raise ValueError(k)
        rows.sort(key=lambda r: r["id"].split("#", 1)[0])
    b = b"".join(
        (
            json.dumps(q, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            + "\n"
        ).encode()
        for q in rows
    )
    print(suite, len(rows), hashlib.sha256(b).hexdigest())
    transcript.update(b)
    total[suite] = len(rows)
print("expected-only", sum(total.values()), transcript.hexdigest())
if (
    sum(total.values()) != 3148
    or transcript.hexdigest()
    != "d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc"
):
    raise SystemExit(1)
