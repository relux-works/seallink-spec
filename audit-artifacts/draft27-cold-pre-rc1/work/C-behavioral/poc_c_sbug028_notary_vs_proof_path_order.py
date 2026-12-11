"""C-SBUG028-ORDER: new mandatory proof_path check (D27-FIX-04.2) runs AFTER the depth-2 required_act notary re-check.

Prose order, SPEC-06 §5(2) per-use bullets (SPEC-06:190-191):
  190: re-resolve root link.grant using exact root_recent_height ...
  191: verify live backing seal, window, AND unconditionally require a non-empty persisted proof_path matching the
       full backing-grant chain (SESSION_INVALID if absent/empty/mismatched) and re-verify 0x01/0x02 anchors;
       for depth-2 child backing grants ... when the matched parent template specifies notary_mode == "required_act"
       re-verify notary_act (-> NOTARY_REQUIRED / CRED_REVOKED_FOR_CAUSE / LOG_COMPROMISED / LOG_ENTRY_REVOKED)
NOTARY_REQUIRED is NOT in the collapse-to-SESSION_INVALID list, so the order is observable.

Base row d26m-s7-bs-req-notary-missing-refuse (depth-2, required_act, notary_act omitted -> NOTARY_REQUIRED).
Variants: drop the persisted proof_path / wrong-ID path / 1-entry path / (realistic) child issuance anchor no longer on
the active chain. A text-order implementation returns SESSION_INVALID; CONFIRMED iff the reference still returns
NOTARY_REQUIRED (i.e. the notary-before-proof_path/anchor order is code-only).
Control: with a valid notary act present (badsig row has one) the same proof_path defect yields SESSION_INVALID.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

base = C.load_case("d26m-s7-bs-req-notary-missing-refuse", 3)
print("base", base["id"], "expected", (base["expected_verdict"], base.get("expected_refusal")), "ref", C.run(base))


def mut(case, how):
    c = copy.deepcopy(case)
    body = c["inputs"]["journal"]["initial_entries"][0]["body"]
    assert body["op"] == "open"
    if how == "omit":
        body.pop("proof_path")
    elif how == "wrong-ids":
        body["proof_path"] = [dict(pe, grant_id="00" * 32) for pe in body["proof_path"]]
    elif how == "len1":
        body["proof_path"] = body["proof_path"][-1:]
    elif how == "root-link.grant-CRED_ISSUER_CLOSED":
        # durable 0x0b role closure on the ROOT issuer's link.grant policy (SPEC-06:190 bullet / SPEC-06 §4 Step 7:
        # collapses to SESSION_INVALID). Both §4 step order (7 issuer before 9 delegation/notary) and the §5(2)
        # bullet order put this BEFORE the depth-2 notary re-check.
        import seallink_verifier as sv
        iss = c["inputs"]["parent_grant_env"]["payload"]["issuer"]
        tip = int(c["inputs"]["chain"]["tip_height"])
        c["inputs"]["journal"]["initial_entries"].append({"kind": "closure", "body": {
            "cause": "CRED_ISSUER_CLOSED", "observed_at": 1795219000, "observed_height": tip - 5,
            "subject": {"subject_kind": "role", "name": iss["name"], "registration": iss["registration"], "role": "grant",
                        "policy_sha256": sv._policy_sha256(iss["role_policy"]), "cutoff_height": tip - 5}}})
    elif how == "child-anchor-reorged":
        # realistic trigger (no journal corruption): the child's 0x01/0x02 issuance tx is no longer on the active chain
        itx = body["proof_path"][-1]["issuance_txid"]
        c["inputs"]["chain"]["txs"].pop(itx)
    return c


outs = {}
for how in ("omit", "wrong-ids", "len1", "child-anchor-reorged", "root-link.grant-CRED_ISSUER_CLOSED"):
    outs[how] = C.run(mut(base, how))
    print(f"defect={how:34s} + notary_act omitted -> ref {outs[how]} | SPEC-06:190-191 text order -> ('REFUSE', 'SESSION_INVALID')")

# Controls: on a depth-1 (no notary) row the proof_path defect is SESSION_INVALID (the D27 rows), confirming the check exists.
for cid in ("d27-sbug028-bearer-session-missing-proof-path-refuse",):
    c = C.load_case(cid, 3)
    print("control", cid, "->", C.run(c))
    # depth-1 control: valid proof_path -> ADMIT; + the same root link.grant CRED_ISSUER_CLOSED closure -> SESSION_INVALID
    import build_refusal_matrix as rm
    import seallink_verifier as sv
    (tok_h, sess), = c["inputs"]["journal"]["sessions"].items()
    sess["proof_path"] = copy.deepcopy(rm._base_invocation_fixture()["invocation"]["payload"]["proof_path"])
    print("control depth-1 valid proof_path ->", C.run(c))
    iss = c["inputs"]["grant_env"]["payload"]["issuer"]
    tip = int(c["inputs"]["chain"]["tip_height"])
    c["inputs"]["journal"]["initial_entries"] = [{"kind": "closure", "body": {
        "cause": "CRED_ISSUER_CLOSED", "observed_at": 1795219000, "observed_height": tip - 5,
        "subject": {"subject_kind": "role", "name": iss["name"], "registration": iss["registration"], "role": "grant",
                    "policy_sha256": sv._policy_sha256(iss["role_policy"]), "cutoff_height": tip - 5}}}]
    print("control depth-1 valid proof_path + root link.grant CRED_ISSUER_CLOSED ->", C.run(c))
C.result(all(v == ("REFUSE", "NOTARY_REQUIRED") for v in outs.values()))
