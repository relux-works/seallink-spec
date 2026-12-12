"""S4-C5 / S4-H22 -- SPEC-01:252 treats provisional revocations as embedded envelopes of seallink-ticket/1 whose
signatures Step 9b.4 must verify; the closed ticket schema has no such member and the reference silently
discards unauthenticated gossip supplied out of band.

ID(s):     S4-C5 (S4 section contradiction list C5) -- also dispositions S4-H22
Class:     II  (normative prose vs closed schema / RUNNERS input contract; the reference defends)
Severity:  LOW (a clean-room Gatekeeper that applies SPEC-01:252 literally fails the whole ticket on any
           bad-signature gossip -- a ticket DoS lever for anyone able to inject gossip -- while the
           reference ignores it; no false admission either way)

Claim.  SPEC-01:252: "Step 9b.4 MUST verify signatures on the outer envelope and recursively on all embedded
envelopes of seallink-ticket/1 (including release, notary act, checkpoint, provisional revocations and
predecessor chain)".  The closed `schemas/profile-artifact.schema.json#/$defs/ArtifactTicket` has no member
that could carry provisional revocations (embedding them is WIRE_MEMBER), and RUNNERS.md passes
`provisional_revocations` as a separate verifier input.  The reference authenticates each gossip record
individually and `continue`s on any failure (tools/seallink_verifier.py:16643-16682), so a corrupted
gossip signature is simply ignored and the ticket is evaluated as if no gossip were present.

Spec anchors:  spec/SPEC-01-wire-and-crypto.md:252; profiles/PROFILE-artifact-v1.md:30;
               schemas/profile-artifact.schema.json ($defs/ArtifactTicket); vectors/RUNNERS.md:257.
Code anchors:  tools/seallink_verifier.py:16643-16682 (gossip authentication, discard on failure).
Minimal fix:   Remove "provisional revocations" from the SPEC-01:252 embedded-envelope list and state in
               PROFILE-artifact §2 item 2 that unauthenticated or mismatched gossip is ignored (never fatal).
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S4-C5"
CASE = "d28-release-gossip-across-epochs"


def main() -> int:
    l252 = (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text().splitlines()[251]
    assert "all embedded envelopes of `seallink-ticket/1` (including release, notary act, checkpoint, provisional revocations and predecessor chain)" in l252
    print("SPEC-01:252: Step 9b.4 verifies 'all embedded envelopes of seallink-ticket/1 (including ... provisional revocations ...)'")

    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    case = copy.deepcopy(next(c for c in doc["cases"] if c["id"] == CASE))
    inp = case["inputs"]
    ticket, gossip = inp["ticket"], inp["provisional_revocations"]
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", ticket, require_jsonschema=True) is None
    assert all(sv.validate_against_schema("schemas/log.schema.json#/$defs/LogRevocation", g, require_jsonschema=True) is None for g in gossip)

    # (1) A ticket cannot embed provisional revocations at all (closed schema / wire pipeline).
    tk_emb = copy.deepcopy(ticket)
    body = tk_emb["payload"] if "payload" in tk_emb else tk_emb
    body["provisional_revocations"] = copy.deepcopy(gossip)
    schema_emb = sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", tk_emb, require_jsonschema=True)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=inp["chain"]["genesis"], enforce_schemas=True,
                         require_jsonschema=True, enabled_modules=["core", "artifact-notarization"])
    wire_emb = v.verify_wire_bytes(sl.jcs_encode(tk_emb))
    print(f"(1) ticket with an embedded provisional_revocations member: schema {schema_emb}, wire {wire_emb}")
    ok = schema_emb == "WIRE_MEMBER" and wire_emb == (False, "WIRE_MEMBER")

    # (2) Defect: out-of-band gossip with a broken signature is silently ignored (not a WIRE_SIGNATURE refusal).
    bad = copy.deepcopy(case)
    bad["inputs"].pop("expect_zero_writes", None)  # an admitted ticket legitimately flushes its log heads
    sig = bad["inputs"]["provisional_revocations"][0]["signatures"]["sigs"][0]
    sig["sig"] = ("00" if not sig["sig"].startswith("00") else "11") + sig["sig"][2:]
    wire_bad = v.verify_wire_bytes(sl.jcs_encode(bad["inputs"]["provisional_revocations"][0]))
    got_bad = bss.execute_security_case(bad)
    print(f"(2) gossip with corrupted signature: its own wire check {wire_bad}; ticket verdict {got_bad} (SPEC-01:252 literal: WIRE_SIGNATURE)")
    ok &= wire_bad == (False, "WIRE_SIGNATURE") and got_bad == ("ADMIT", None)

    # (3) Controls: valid gossip vetoes; no gossip admits (bad gossip == no gossip).
    got_valid = bss.execute_security_case(copy.deepcopy(case))
    none = copy.deepcopy(case)
    none["inputs"].pop("provisional_revocations")
    none["inputs"].pop("expect_zero_writes", None)
    got_none = bss.execute_security_case(none)
    print(f"(3) controls: valid gossip -> {got_valid}; no gossip -> {got_none}")
    ok &= got_valid == ("REFUSE", "ARTIFACT_POLICY_DENIED") and got_none == ("ADMIT", None)

    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
