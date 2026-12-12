"""
ID(s): L-12 (also S6-H08 part 1)
Class: II (normative evidence semantics overstated; tooling behaves as written)
Severity: LOW

Claim:
  The release gate's "dual-impl" evidence is byte-identical canonical NDJSON
  (SPEC-00 sec. 5.1 item 4 "dual-impl"; CONFORMANCE sec. 4 "pass 100% ... with
  byte-identical canonical NDJSON output"). For a 100%-passing run every row is
  {id, ok:true, refusal_code:<expected>, suite, verdict:<expected>}, so the whole
  canonical NDJSON (and canonical_ndjson_sha256 / total_cases that Go and Rust
  sign) is a pure function of vectors/*.json plus RUNNERS.md sec. 5-7. This PoC
  rebuilds the pinned baseline (4,870 rows, 3a42474a...352e) from the vector
  files alone: no verifier, no cryptography, no chain logic is executed. A
  "vector-echo" stub therefore produces the exact digest the gate compares, so
  byte-identical NDJSON proves only that a trusted principal signed a claim.

Spec anchors:
  spec/SPEC-00-architecture.md:119 (dual-impl = "verified byte-for-byte identical canonical NDJSON")
  CONFORMANCE.md:64 (100% pass with byte-identical canonical NDJSON), CONFORMANCE.md:110 (signed payload)
  vectors/RUNNERS.md:384-416 (row = {id, ok, refusal_code, suite, verdict}; ordering)
Code anchors:
  tools/verify_rc1_gate.py:1515-1522 (gate hashes/line-counts the NDJSON only)
  tools/verify_rc1_gate.py:1566-1572 (Go/Rust digests compared to that hash only)
  tools/speclint.py:267-282 (row content), tools/speclint.py:3245-3253 (ordering), :3404-3408 (emission)

Paired control: mutating a cryptographic input inside a vector (in memory) leaves the
  synthesized digest unchanged (rows never depend on computation), whereas mutating a
  single expectation changes it (the harness is sensitive to what rows do encode).

Proposed minimal fix:
  State normatively that the NDJSON comparison is a claim carried by the SSH attestation
  (not independent evidence of execution), or make rows carry computed values (e.g. a
  per-row digest of verifier outputs / journal commitments / computed object_ids) so an
  echo of the vectors cannot reproduce canonical_ndjson_sha256.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

ID = "L-12"
PINNED_SHA = "3a42474a893058bd87a7cc1458fff6cf7617586d8c76a7c3d791ef3ce733352e"  # lead-verified speclint baseline
PINNED_ROWS = 4870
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


def main() -> int:
    vecs = load_vectors()
    n_rows, digest, _ = synthesize(vecs)
    print(f"[defect] synthesized from vectors only: rows={n_rows} sha256={digest}")
    defect = n_rows == PINNED_ROWS and digest == PINNED_SHA
    print(f"[defect] equals pinned speclint baseline ({PINNED_ROWS} rows / {PINNED_SHA[:8]}...{PINNED_SHA[-4:]}): {defect}")

    # Control A: break the cryptography of a vector (flip a signature byte) -> digest unchanged.
    crypto_broken = copy.deepcopy(vecs)
    ec = crypto_broken["wire-jcs-and-hashes.json"]["ed25519_speccheck"][0]
    ec["sig_hex"] = ("00" if ec["sig_hex"][:2] != "00" else "01") + ec["sig_hex"][2:]
    crypto_broken["refusal-coverage-matrix.json"]["cases"][0]["inputs"] = {"garbage": True}
    _, digest_crypto, _ = synthesize(crypto_broken)
    insensitive = digest_crypto == digest
    print(f"[control-A] crypto/input bytes mutated -> digest unchanged: {insensitive}")

    # Control B: change ONE expectation -> digest changes (harness distinguishes behaviours).
    exp_changed = copy.deepcopy(vecs)
    case0 = exp_changed[SHARDS[0]]["cases"][0]
    case0["expected_verdict"] = "ADMIT" if case0["expected_verdict"] != "ADMIT" else "REFUSE"
    case0["expected_refusal"] = None if case0["expected_verdict"] == "ADMIT" else "WIRE_MEMBER"
    _, digest_exp, _ = synthesize(exp_changed)
    sensitive = digest_exp != digest
    print(f"[control-B] one expectation changed -> digest changes: {sensitive}")

    if defect and insensitive and sensitive:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
