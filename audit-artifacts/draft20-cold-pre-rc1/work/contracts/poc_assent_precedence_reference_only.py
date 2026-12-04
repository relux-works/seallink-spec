#!/usr/bin/env python3
"""CONTRACTS-02 PoC — first-refusal precedence of assent verification is fixed only by the reference (and pinned by 4 vectors).

CONFORMANCE.md §2.1 makes the exact first refusal code a MUST "for every test vector", naming only SPEC-01 §7, SPEC-05 §4.2 and
SPEC-06 §4 as order sources. SPEC-05 §2.2 gives no check order for seallink-assent/1 beyond "Per-assent wire validation runs
strictly before party coverage checks". Yet the reference places the D20-DEC-6 anchor check asymmetrically:
  * autonomous party: AFTER name resolution / rebound pin / link.grant / 0x0b checks, BEFORE the signature check;
  * ward party:       BEFORE verify_ward_approvals (guardian quorum).
Four published vectors pin exactly this placement: moving the anchor check to the first party-level check for autonomous
parties (E1, the natural reading of "MUST be ... anchored ... (CONTRACT_ASSENT_INVALID if absent ...)") or after the guardian
quorum for wards (E2) flips them.
Part C: SPEC-05:43 lists the codes verify_contract_assents propagates verbatim (CHAIN_*, JOURNAL_*, SUBJECT_ENDED, ORIGIN_*,
CRED_ISSUER_CLOSED); the reference additionally propagates GUARDIAN_QUORUM_UNMET / GUARDIAN_INACTIVE / WARD_AUTONOMOUS_FORBIDDEN.
A prose-literal mutant (E5) that collapses those to CONTRACT_ASSENT_INVALID passes every published vector.
Usage: python3 -B poc_assent_precedence_reference_only.py [--repo PATH] [--skip-speclint]
"""
from __future__ import annotations

import copy
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _c20  # noqa: E402

V = "seallink_verifier.py"
E1 = [(V,
       "        if \"signing_policy\" not in party:\n            return VerifierResult(\"REFUSE\", \"CONTRACT_ASSENT_INVALID\")\n"
       "        # H-32 / D-5 / P0-1 / D17-B02+B04: Verify party_name, name_pin, universal origin/ward/end gate, link.grant, & 0x0b break!\n",
       "        if \"signing_policy\" not in party:\n            return VerifierResult(\"REFUSE\", \"CONTRACT_ASSENT_INVALID\")\n"
       "        _aa_early = _check_anchored_assent()\n        if _aa_early:\n            return VerifierResult(\"REFUSE\", _aa_early)\n"
       "        # H-32 / D-5 / P0-1 / D17-B02+B04: Verify party_name, name_pin, universal origin/ward/end gate, link.grant, & 0x0b break!\n")]
_W_OLD = ("            if wstate[\"capacity\"] == \"ward\":\n                aa_err = _check_anchored_assent()\n                if aa_err:\n"
          "                    return VerifierResult(\"REFUSE\", aa_err)\n                ok_g, gerr, details = self.verify_ward_approvals(\n")
_W_NEW = ("            if wstate[\"capacity\"] == \"ward\":\n                ok_g, gerr, details = self.verify_ward_approvals(\n")
_W2_OLD = ("                if not ok_g:\n                    return VerifierResult(\"REFUSE\", gerr)\n"
           "                return VerifierResult(\"ADMIT\", None, outcome=\"executed\", details={**details, \"party_id\": party[\"party_id\"]})\n")
_W2_NEW = ("                if not ok_g:\n                    return VerifierResult(\"REFUSE\", gerr)\n"
           "                aa_err = _check_anchored_assent()\n                if aa_err:\n                    return VerifierResult(\"REFUSE\", aa_err)\n"
           "                return VerifierResult(\"ADMIT\", None, outcome=\"executed\", details={**details, \"party_id\": party[\"party_id\"]})\n")
E2 = [(V, _W_OLD, _W_NEW), (V, _W2_OLD, _W2_NEW)]
E5 = [(V,
       "                if rc_a.startswith(\"CHAIN_\") or rc_a.startswith(\"JOURNAL_\") or rc_a in (\n"
       "                    \"WARD_AUTONOMOUS_FORBIDDEN\",\n                    \"ORIGIN_UNVERIFIED\",\n                    \"ORIGIN_BINDING_INVALID\",\n"
       "                    \"ORIGIN_STATUS_INCOMPLETE\",\n                    \"SUBJECT_ENDED\",\n                    \"GUARDIAN_INACTIVE\",\n"
       "                    \"GUARDIAN_QUORUM_UNMET\",\n                    \"CRED_ISSUER_CLOSED\",\n                ):\n",
       "                if rc_a.startswith(\"CHAIN_\") or rc_a.startswith(\"JOURNAL_\") or rc_a.startswith(\"ORIGIN_\") or rc_a in (\n"
       "                    \"SUBJECT_ENDED\",\n                    \"CRED_ISSUER_CLOSED\",\n                ):\n")]

PINNED = {
    "E1": ["d8-mk-assent-autonomous-retroactive-0x0b-refuse", "d11-bnd-assent-unresolved-0x13-at-exact-anchor-height-incomplete"],
    "E2": ["d19-mc4-assent-ward-0x01-bad-witness-refuse", "d19-mc4-assent-ward-0x02-batch-bad-witness-refuse"],
}
QUORUM_CASE = "d20-quorum-ceil-1of2-of-3-1-approval-refuse"


def main() -> int:
    print("Normative text:")
    print("  " + _c20.quote("CONFORMANCE.md", "Deterministic Refusal Ordering"))
    print("  " + _c20.quote("spec/SPEC-05-contracts-and-credentials.md", "Per-assent wire validation runs strictly before party coverage checks"))
    print("  " + _c20.quote("spec/SPEC-05-contracts-and-credentials.md", "propagates all `CHAIN_*`"))
    print("  " + _c20.quote("tools/seallink_verifier.py", "aa_err_auto = _check_anchored_assent()"))
    print("  " + _c20.quote("tools/seallink_verifier.py", "aa_err = _check_anchored_assent()"))
    cases = {c["id"]: c for c in _c20.security_cases() if c["id"] in set(PINNED["E1"] + PINNED["E2"] + [QUORUM_CASE])}
    flips = 0
    for mut, ids in PINNED.items():
        sel = [cases[i] for i in ids]
        got_ref = _c20.run_cases_in(os.path.join(_c20.REPO, "tools"), sel)
        td = _c20.make_mutant(E1 if mut == "E1" else E2, mut.lower())
        got_mut = _c20.run_cases_in(td, sel)
        print(f"\n{mut}: {'autonomous anchor check moved first' if mut == 'E1' else 'ward anchor check moved after guardian quorum'}")
        for c, gr, gm in zip(sel, got_ref, got_mut):
            exp = (c["expected_verdict"], c["expected_refusal"])
            print(f"  {c['id']}\n     expected={exp} reference={gr} mutant={gm} inputs: anchor_height={c['inputs'].get('anchor_height')} "
                  f"assent_anchor_txid={'yes' if c['inputs'].get('assent_anchor_txid') else 'no'}")
            if gr == exp and gm != exp:
                flips += 1
    # Part C: propagation through verify_contract_assents of a ward assent failing the guardian quorum
    qc = cases[QUORUM_CASE]
    inp = qc["inputs"]
    ca = {"id": "poc-contract-assents-from-" + QUORUM_CASE, "runner": "contract_assents", "module": qc.get("module", "core"),
          "inputs": {k: copy.deepcopy(v) for k, v in inp.items() if k not in ("assent", "assent_anchor_txid", "assent_batch_proof")}}
    ca["inputs"]["assents"] = [copy.deepcopy(inp["assent"])]
    got_ref = _c20.run_cases_in(os.path.join(_c20.REPO, "tools"), [ca])[0]
    td5 = _c20.make_mutant(E5, "e5")
    got_e5 = _c20.run_cases_in(td5, [ca])[0]
    print(f"\nPart C: vector {QUORUM_CASE} (verify_assent -> {(qc['expected_verdict'], qc['expected_refusal'])}) wrapped into verify_contract_assents:")
    print(f"  reference -> {got_ref}   prose-literal propagation mutant E5 -> {got_e5}")
    e5_pass = None
    if "--skip-speclint" not in sys.argv:
        print("  running speclint --vectors-only on E5 (all 9 suites) ...", flush=True)
        e5_pass, tail = _c20.finish_speclint(_c20.start_speclint(td5))
        print("     " + tail.replace("\n", "\n     "))
    prop_drift = got_ref == ("REFUSE", "GUARDIAN_QUORUM_UNMET") and got_e5 == ("REFUSE", "CONTRACT_ASSENT_INVALID")
    if flips == 4 and prop_drift and e5_pass in (True, None):
        print("CONFIRMED: 4 published vectors pin an assent check order (autonomous: anchor after name/0x0b; ward: anchor before guardian quorum) "
              "that no normative text states, and verify_contract_assents propagates GUARDIAN_* codes the prose list omits, unpinned by any vector")
        return 0
    print(f"NOT REPRODUCED: flips={flips}/4 prop_drift={prop_drift} e5_passes_vectors={e5_pass}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
