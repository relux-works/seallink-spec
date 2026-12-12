"""
ID(s): PC-20 (also S6-C7, S6-H21(f))
Class: II (editorial contradiction inside normative vectors/RUNNERS.md)
Severity: LOW

Claim:
  vectors/RUNNERS.md sec. 7.2 orders canonical rows by
  (suite, section-prefix-before-'#' for direct suites, emission_index), so inside
  constraints-and-schemas.json every "negative_semantic_fixtures#..." row precedes
  every "predicate_matches#..." row ('n' < 'p'). The sec. 7.3 "Normative Sample Output"
  ("Verified directly against python3 tools/speclint.py ... output") lists
  predicate_matches#eq-str-fail BEFORE negative_semantic_fixtures#grant-terms-text-on-mechanical-mail,
  so it cannot be an ordered excerpt of conforming output. A clean-room implementer
  who treats the sample as an ordering example emits a different byte stream.

Spec anchors: vectors/RUNNERS.md:412-413 (sort key), vectors/RUNNERS.md:418-425 (sample block)
Code anchors: tools/speclint.py:3245-3253 (reference sort), tools/speclint.py:3262-3264 (ordering check)

Method: the canonical NDJSON is rebuilt from vectors (it reproduces the lead-verified
  baseline digest 3a42474a...352e, see L12 PoC), then the positions of the four sample
  rows are compared with the sample's order.
Paired control: every sample row occurs verbatim in canonical output, and rows 2->3->4 of
  the sample ARE in canonical order (the checker accepts a correctly ordered pair); the
  sec. 7.2 key re-sort of the canonical output is a no-op.

Proposed minimal fix: swap the first two lines of the sec. 7.3 sample (or label it
  "unordered selection of rows").
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

ID = "PC-20"
PINNED_SHA = "3a42474a893058bd87a7cc1458fff6cf7617586d8c76a7c3d791ef3ce733352e"
DIRECT = {"constraints-and-schemas.json", "ledger-scripts-and-opreturn.json", "wire-jcs-and-hashes.json"}
SHARDS = (
    "security-conformance-01-wire-identity-origin.json",
    "security-conformance-02-logs-contracts-spv.json",
    "security-conformance-03-grants-sessions-modules.json",
)


def load_vectors() -> dict:
    return {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((ROOT / "vectors").glob("*.json"))}


def synthesize(v: dict) -> tuple[int, str, bytes]:
    """Derive the canonical NDJSON purely from vector expectations + RUNNERS.md sec. 5-7 (no execution)."""
    rows: list[dict] = []

    def emit(suite: str, rid: str, verdict: str, code: str | None = "") -> None:
        rows.append({"id": rid, "ok": True, "refusal_code": code or "", "suite": suite, "verdict": verdict})

    t1 = v["trace-01-mail-offline-revoke.json"]
    for i, st in enumerate(t1["steps"], 1):
        if "invocation" in st:
            emit("trace-01-mail-offline-revoke.json", f"trace-01#step-{i}", st["expected_verdict"], st.get("expected_refusal"))
        else:
            emit("trace-01-mail-offline-revoke.json", f"trace-01#step-{i}", "REFUSE", st["expected_seal_refusal"])
    t2, s2, n = v["trace-02-guardian-succession-assent.json"], "trace-02-guardian-succession-assent.json", 0
    for a in t2["assent_verdicts"]:
        n += 1
        emit(s2, f"trace-02#step-{n}", a["expected_verdict"], a.get("expected_refusal"))
    ba = t2["name_recovery_positive_traces"]["branch_a_timely_0x10_cancel_restores_b1"]
    bb = t2["name_recovery_positive_traces"]["branch_b_post_delay_recovery_promotes_b3"]
    for vd, cd in ((t2["co_tenant_same_role_contract"]["expected_verdict"], ""), (ba["expected_verdict"], ""),
                   ("REFUSE", ba["expected_cancelled_b2_refusal"]), (bb["expected_verdict"], ""),
                   ("REFUSE", bb["expected_superseded_b1_refusal"])):
        n += 1
        emit(s2, f"trace-02#step-{n}", vd, cd)
    t3, c1 = v["trace-03-delegation-pool-single-use.json"], v["trace-03-delegation-pool-single-use.json"]["child_1_trace"]
    seq3 = [
        (c1["step_a_mempool_unconfirmed"]["expected_verdict"], c1["step_a_mempool_unconfirmed"].get("expected_refusal")),
        (c1["step_b_crash_in_effect_window"]["expected_verdict_after_restart"], ""),
        (c1["step_c_confirmed_execute"]["expected_verdict"], ""),
        (c1["step_d_unauthenticated_replay_rejected"]["expected_verdict"], c1["step_d_unauthenticated_replay_rejected"].get("expected_refusal")),
        (c1["step_e_authenticated_replay_same_invocation_id"]["expected_verdict"], ""),
        (c1["step_f_new_nonce_replay"]["expected_verdict"], c1["step_f_new_nonce_replay"].get("expected_refusal")),
        (t3["atomic_quota_rollback"]["expected_verdict"], t3["atomic_quota_rollback"].get("expected_refusal")),
        ("REFUSE", t3["child_2_issuer_revocation"]["first_observation_refusal"]),
        ("REFUSE", t3["child_2_issuer_revocation"]["subsequent_request_refusal"]),
    ]
    for i, (vd, cd) in enumerate(seq3, 1):
        emit("trace-03-delegation-pool-single-use.json", f"trace-03#step-{i}", vd, cd)
    for i, st in enumerate(v["trace-04-agent-guardian-intake.json"]["steps"], 1):
        emit("trace-04-agent-guardian-intake.json", f"trace-04#step-{i}", st["expected_verdict"], st.get("expected_refusal"))
    for c in v["refusal-coverage-matrix.json"]["cases"]:
        emit("refusal-coverage-matrix.json", c["code"], "REFUSE" if c["expected_refusal"] else "ADMIT", c["expected_refusal"])
    for sh in SHARDS:
        for c in v[sh]["cases"]:
            emit(sh, c["id"], c["expected_verdict"], c.get("expected_refusal"))
    W, w = "wire-jcs-and-hashes.json", v["wire-jcs-and-hashes.json"]
    for c in w["jcs_positive"]:
        emit(W, f"jcs_positive#{c['id']}", "PASS")
    for c in w["jcs_negative"]:
        emit(W, f"jcs_negative#{c['id']}", "REFUSE", c["expected_refusal"])
    emit(W, "clause_commitment#0", "PASS")
    emit(W, "three_hashes_and_signatureset#2of3_ab", "PASS")
    emit(W, "three_hashes_and_signatureset#2of3_ac", "PASS")
    for c in w["three_hashes_and_signatureset"]["negative_signaturesets"]:
        emit(W, f"negative_signaturesets#{c['id']}", "REFUSE", c["expected_refusal"])
    for k in sorted(k for k in w["device_signature_algorithms"] if k != "rule"):
        emit(W, f"device_signature_algorithms#{k}", "PASS")
    for sec_name in ("ed25519_speccheck", "fido2_wire_checks"):
        for c in w[sec_name]:
            emit(W, f"{sec_name}#{c['id']}", "PASS" if c["expected_valid"] else "REFUSE", "" if c["expected_valid"] else "WIRE_SIGNATURE")
    for c in w["jcs_html_escaping_goldens"]:
        emit(W, f"jcs_html_escaping_goldens#{c['id']}", "PASS")
    emit(W, "journal_commit_vectors#init", "PASS")
    for st in w["journal_commit_vectors"]["steps"]:
        emit(W, f"journal_commit_vectors#{st['id']}", "PASS")
    emit(W, "claim_obj_golden#0", "PASS")
    for c in w["rfc9162_consistency_proofs"]:
        emit(W, f"rfc9162_consistency_proofs#{c['id']}", "PASS" if c["expected_valid"] else "REFUSE",
             "" if c["expected_valid"] else c.get("expected_refusal", "CHAIN_FRAME_INVALID"))
    A, P = w["artifact_and_log_primitives"], "artifact_and_log_primitives."
    for sub in ("fsverity_sha256_linux", "artifact_target_ids", "salted_set_merkle_construction", "loc_type_frames",
                "auxpow_expected_index_goldens"):
        for c in A[sub]:
            emit(W, f"{P}{sub}#{c['id']}", "PASS")
    for sub in ("log_id_golden", "log_id_with_predecessor", "sshsig_real_keygen", "rfc9162_checkpoints_tree",
                "smt256_fixed_depth", "smt256_multi_leaf", "pii_disclosure_golden"):
        emit(W, f"{P}{sub}#0", "PASS")
    for i in range(len(A["x25519_low_order_rejects"])):
        emit(W, f"{P}x25519_low_order_rejects#{i}", "REFUSE", "WIRE_KEY")
    emit(W, f"{P}ed25519_mixed_order_R_reject#0", "REFUSE", "WIRE_SIGNATURE")
    emit(W, f"{P}auxpow_parent_is_auxpow_reject#0", "REFUSE", "TICKET_PROOF_INVALID")
    for k in sorted(k for k in A["log_entry_digests"] if k.startswith("entry_")):
        emit(W, f"{P}log_entry_digests#{k}", "PASS")
    L, led = "ledger-scripts-and-opreturn.json", v["ledger-scripts-and-opreturn.json"]
    for sec_name in ("script_policies", "bip68_csv_golden", "opreturn_frames", "opreturn_criticality", "opreturn_ignored", "cast_to_bool_checks"):
        for c in led[sec_name]:
            emit(L, f"{sec_name}#{c['id']}", "PASS")
    for sec_name in ("script_policies_negative", "opreturn_negative"):
        for c in led[sec_name]:
            emit(L, f"{sec_name}#{c['id']}", "REFUSE", c["expected_refusal"])
    nps = led["namecoin_prefix_scripts"]
    for c in nps["positive"]:
        emit(L, f"namecoin_prefix_scripts.positive#{c['id']}", "PASS")
    for c in nps["negative"]:
        emit(L, f"namecoin_prefix_scripts.negative#{c['id']}", "REFUSE", c["expected_refusal"])
    for c in nps["consensus_raw_positive"]:
        emit(L, f"namecoin_prefix_scripts.consensus_raw_positive#{c['id']}", "PASS")
    for c in led["namecoin_consensus_retargets"]["mainnet_archival"]:
        emit(L, f"namecoin_consensus_retargets#{c['height']}", "PASS")
    for c in led.get("mainnet_auxpow_archival", []):
        emit(L, f"mainnet_auxpow_archival#{c['id']}", "PASS" if c["expected_valid"] else "REFUSE",
             "" if c["expected_valid"] else "TICKET_PROOF_INVALID")
    emit(L, "merkle_batch_0x02#root", "PASS")
    for i in range(len(led["merkle_batch_0x02"]["proofs"])):
        emit(L, f"merkle_batch_0x02#proof-{i}", "PASS")
    emit(L, "merkle_batch_0x02#negative_tampered_proof", "REFUSE", "CHAIN_FRAME_INVALID")
    C, cs = "constraints-and-schemas.json", v["constraints-and-schemas.json"]
    for c in cs["predicate_matches"]:
        emit(C, f"predicate_matches#{c['id']}", "PASS" if c["expected"] else "FAIL")
    for c in cs["predicate_narrowing"]:
        emit(C, f"predicate_narrowing#{c['id']}", "PASS" if c["expected"] else "REFUSE", "" if c["expected"] else "GRANT_CHILD_WIDER")
    for sec_name in ("negative_semantic_fixtures", "negative_guardian_consistency_fixtures"):
        for c in cs[sec_name]:
            emit(C, f"{sec_name}#{c['id']}", "REFUSE", c["expected_refusal"])
    for name in sorted(v):
        doc = v[name]
        for c in (doc.get("negative_schema_fixtures", []) if isinstance(doc, dict) else []):
            emit(name, f"negative_schema_fixtures#{c['id']}", "REFUSE", "WIRE_MEMBER")
        for c in (doc.get("negative_chainview_schema_fixtures", []) if isinstance(doc, dict) else []):
            emit(name, f"negative_chainview_schema_fixtures#{c['id']}", "REFUSE", "CHAIN_UNHEALTHY")
    order = sorted(enumerate(rows), key=lambda p: (p[1]["suite"], p[1]["id"].split("#", 1)[0] if p[1]["suite"] in DIRECT else "", p[0]))
    blob = b"".join(json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n" for _, r in order)
    return len(order), hashlib.sha256(blob).hexdigest(), blob



def sort_key(row: dict) -> tuple[str, str]:
    return (row["suite"], row["id"].split("#", 1)[0] if row["suite"] in DIRECT else "")


def main() -> int:
    text = (ROOT / "vectors" / "RUNNERS.md").read_text(encoding="utf-8")
    sec = text.split("### 7.3 Normative Sample Output", 1)[1]
    block = re.search(r"```jsonl\n(.*?)```", sec, re.S).group(1)
    sample_lines = [ln for ln in block.splitlines() if ln.strip()]
    sample = [json.loads(ln) for ln in sample_lines]
    print(f"sample rows: {[r['id'] for r in sample]}")

    n_rows, digest, blob = synthesize(load_vectors())
    canon_lines = blob.decode("utf-8").splitlines()
    print(f"canonical rebuild: rows={n_rows} sha256={digest[:16]}... matches pinned baseline: {digest == PINNED_SHA}")
    if digest != PINNED_SHA:
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    pos = [canon_lines.index(ln) if ln in canon_lines else -1 for ln in sample_lines]
    print(f"positions of sample rows in canonical output: {pos}")

    # Defect: sample row 1 sorts AFTER sample row 2 under sec. 7.2 and in real output.
    k1, k2 = sort_key(sample[0]), sort_key(sample[1])
    defect = pos[0] > pos[1] >= 0 and k1 > k2 and sample[0]["suite"] == sample[1]["suite"]
    print(f"[defect] sample[0] key={k1} > sample[1] key={k2}; real output has it later: {defect}")

    # Control: all rows exist verbatim; pairs (2,3) and (3,4) are correctly ordered; re-sort is a no-op.
    rows = [json.loads(ln) for ln in canon_lines]
    resorted = [r for _, r in sorted(enumerate(rows), key=lambda p: (sort_key(p[1]), p[0]))]
    control = (all(p >= 0 for p in pos) and pos[1] < pos[2] < pos[3]
               and sort_key(sample[1]) <= sort_key(sample[2]) <= sort_key(sample[3]) and resorted == rows)
    print(f"[control] all sample rows verbatim in output, rows 2->3->4 ordered, sec 7.2 re-sort no-op: {control}")
    if defect and control:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
