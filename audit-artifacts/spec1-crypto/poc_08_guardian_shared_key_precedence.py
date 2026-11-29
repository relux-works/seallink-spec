#!/usr/bin/env python3
"""
F-08 (LOW) — Ward `guardian_approvals[]`: the "signer public keys pairwise disjoint across slots" rule
is evaluated in Pass 2 *after* policy equality / 0x0b / signature checks, while SPEC-04 §3.3 makes it a
Pass-1 check that MUST win (`GUARDIAN_INACTIVE`) before any Pass-2 outcome. The reference therefore
returns a different refusal code for the same input.

Spec  : spec/SPEC-04-origin-and-guardianship.md:102 (§3.3 item 4, Pass 1: "... AND all signing public
        keys (`entry.signatures.sigs[].pk`) are pairwise disjoint across slots -> GUARDIAN_INACTIVE")
        and :103 ("Pass-1 `GUARDIAN_INACTIVE` always takes precedence over Pass-2 ...");
        spec/SPEC-01-wire-and-crypto.md:193 (SL-WIRE-018: first failure, identical codes everywhere).
Code  : tools/seallink_verifier.py:5599-5634 — Pass 2 loop returns `WIRE_SIGNATURE` (:5600-5601) and
        `CRED_ISSUER_CLOSED` (:5609-5624) and runs `verify_signature_set` (:5626-5630) BEFORE the
        `seen_signer_pks` disjointness test (:5631-5634).

Scenario: two active guardian slots; BOTH approvals are signed with the same key K. Guardian B has
since rotated `link.grant` to K', so slot 2 also has a Pass-2 policy mismatch.
  spec  -> GUARDIAN_INACTIVE   (shared signing key, Pass 1)
  code  -> WIRE_SIGNATURE      (policy mismatch, Pass 2 reached first)

The object is refused either way (no acceptance bypass); this is a refusal-determinism mismatch.

Exit code 0 == mismatch reproduced.
"""

from __future__ import annotations

import copy

from _common import Report, load_case, run_case, sl, sv

R = Report("F-08  Guardian shared-signer-key check runs in Pass 2 (spec: Pass 1) -> wrong refusal code")

base = load_case("d16-mut-ward-duplicate-guardian-signer-pk-across-slots-refuse")
approvals = base["inputs"]["assent"]["guardian_approvals"]
shared_k = approvals[0]["signatures"]["sigs"][0]["pk"]

R.section("Published control: both slots signed by the same key, both policies match")
R.check("two slots share signer pk", approvals[1]["signatures"]["sigs"][0]["pk"] == shared_k, shared_k[:16] + "...")
res = run_case(copy.deepcopy(base))
R.check("published case -> REFUSE GUARDIAN_INACTIVE", res == ("REFUSE", "GUARDIAN_INACTIVE"), str(res))

R.section("Same envelope, but guardian B (slot 2) rotated link.grant K -> K' at height 750050 (tip 750100)")
case = copy.deepcopy(base)
chain = case["inputs"]["chain"]
nrec = chain["names"]["id/parent-b"]
k_new = sl.xonly_pubkey(sl.deterministic_privkey("audit-spec1-crypto:parent-b-rotated"))
chain["names"]["id/parent-b"] = sv.make_name_history(
    "id/parent-b",
    nrec["registration"],
    nrec["updates"][-1]["owner_policy"],
    {"link": {"grant": shared_k}},
    first_height=748000,
    update_height=748600,
    extra_updates=[{"confirmed_height": 750050, "txid": sl.sha256(b"audit-f08-rotate").hex(), "value": {"link": {"grant": k_new}}}],
)
res = run_case(case)
R.info(f"verifier returned {res}")
R.check("verdict is REFUSE (no acceptance bypass)", res[0] == "REFUSE", str(res))
R.check("refusal code is WIRE_SIGNATURE, not the spec-mandated Pass-1 GUARDIAN_INACTIVE", res[1] == "WIRE_SIGNATURE", str(res))

R.finish(
    "MISMATCH CONFIRMED — shared-signer-key refusal is pre-empted by a Pass-2 code.",
    "NOT REPRODUCED — shared signer key yields GUARDIAN_INACTIVE first (already fixed?).",
)
