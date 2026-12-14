"""H-S1-12 -- Badge II -- tier-3 -- Step 9b.4 "embedded provisional revocations" of seallink-ticket/1 do not exist.

Statement. SPEC-01 Step 9b.4 requires signature verification "recursively on all
embedded envelopes of `seallink-ticket/1` (including release, notary act, checkpoint,
provisional revocations and predecessor chain)". The closed `ArtifactTicket` schema
has no provisional-revocation member (embedding one is WIRE_MEMBER); provisional
revocations travel as a separate `artifact_ticket` runner input (RUNNERS §4.5), and
PROFILE-artifact §2(2) only says the Gatekeeper "MUST verify the live role signature"
without saying what happens when that fails. The reference silently skips a
provisional revocation whose signature fails (`if not ok_pr: continue`), so a ticket
presented with a TAMPERED gossip veto is ADMITted, while the same ticket with the
intact veto is REFUSE/ARTIFACT_POLICY_DENIED. A clean-room reading SPEC-01:252 as
making provisional revocations part of the ticket's Step 9b.4 refuses WIRE_SIGNATURE.
The hypothesis' other two sub-claims dissolve: MigrationExportBundle embedded
envelopes ARE verified in stage mode (CONTROL below). Tier-3: non-operative text
plus under-specified failure semantics; published vectors already pin "ignore" for
other non-matching gossip (`d19-mc4-ticket-gossip-wrong-network-ignored-admit`).

Rulebook: spec/SPEC-01-wire-and-crypto.md:252; profiles/PROFILE-artifact-v1.md:30;
vectors/RUNNERS.md:257; schemas/profile-artifact.schema.json#/$defs/ArtifactTicket.
Code: tools/seallink_verifier.py:16761-16764 (invalid provisional revocation ->
continue), tools/seallink_verifier.py:3144-3147 (container recursion over the ticket
object only), tools/seallink_verifier.py:23859 (export_bundle container signatures
verified before the stage-mode return at :23986).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy

h.assert_text("spec/SPEC-01-wire-and-crypto.md", 252, "Step 9b.4 MUST verify signatures on the outer envelope and recursively on all embedded envelopes of `seallink-ticket/1` (including release, notary act, checkpoint, provisional revocations and predecessor chain)")
h.assert_text("profiles/PROFILE-artifact-v1.md", 30, "Both standard and hardened Gatekeepers MUST verify the live role signature and custody chain of the trusted issuer")
h.assert_text("vectors/RUNNERS.md", 257, "`origin_bundles_by_oid`, `provisional_revocations`, `trusted_epoch_anchor`")
ticket_schema = h.load_json("schemas/profile-artifact.schema.json")["$defs"]["ArtifactTicket"]
h.check(ticket_schema.get("additionalProperties") is False and not any("provisional" in k for k in ticket_schema["properties"]),
        "DEMONSTRATION", "closed ArtifactTicket schema has no provisional-revocation member")


def tamper(env):
    sig = env["signatures"]["sigs"][0]["sig"]
    env["signatures"]["sigs"][0]["sig"] = sig[:-2] + ("00" if sig[-2:] != "00" else "01")


CASE = "d11-artf-provisional-gossip-deny-wins-refuse"
bad = h.find_case(CASE)
tamper(bad["inputs"]["provisional_revocations"][0])
got = h.run_case(bad)
h.check(got == ("ADMIT", None), "DEMONSTRATION",
        f"ticket + provisional revocation with tampered signature -> {got}; SPEC-01:252 reading -> REFUSE/WIRE_SIGNATURE")
emb = h.find_case(CASE)
emb["inputs"]["ticket"]["provisional_revocations"] = copy.deepcopy(emb["inputs"]["provisional_revocations"])
got_emb = h.run_case(emb)
h.check(got_emb == ("REFUSE", "WIRE_MEMBER"), "DEMONSTRATION", f"embedding the veto inside the ticket -> {got_emb} (the 'embedded' path is unreachable)")

# CONTROL: intact veto denies (published), no veto admits, and MigrationExportBundle stage mode does verify embedded signatures.
h.check(h.run_case(h.find_case(CASE)) == ("REFUSE", "ARTIFACT_POLICY_DENIED"), "CONTROL", f"{CASE} (intact veto) -> ARTIFACT_POLICY_DENIED")
none = h.find_case(CASE)
none["inputs"]["provisional_revocations"] = []
h.check(h.run_case(none) == ("ADMIT", None), "CONTROL", "same ticket without any veto -> ADMIT")
act = h.find_case("d8-2a-migration-activate-full-proofs-admit")
ha = copy.deepcopy(act["inputs"]["holder_assent"])
tamper(ha)
stage = h.find_case("d8-2a-migration-stage-zero-writes-admit")
assert stage["inputs"]["mode"] == "stage"
stage["inputs"]["export_bundle"]["holder_assent"] = ha
h.check(h.run_case(stage) == ("REFUSE", "WIRE_SIGNATURE"), "CONTROL", "stage migration with tampered holder_assent inside MigrationExportBundle -> WIRE_SIGNATURE")
h.check(h.run_case(h.find_case("d8-2a-migration-stage-zero-writes-admit")) == ("ADMIT", None), "CONTROL", "published stage migration -> ADMIT")
h.done("H-S1-12")
