"""S4-H16 -- an authenticated provisional-gossip veto from an unrelated log lineage is lifted by a reinstatement
whose state_seq was counted in a different lineage; the vector meant to pin this logic is vacuous.

ID(s):     S4-H16 (plus new observation N1: vector `d28-newer-reinstatement-across-epochs` never authenticates
           its gossip, so it does not exercise D28-FIX-13)
Class:     II  (PROFILE-artifact:30 scopes the veto "throughout handover" but clears it on a bare
           (actor, role, denial key, state_seq) comparison; the reference implements the bare comparison)
Severity:  LOW (requires the trusted notary to restart its SMT in an independent lineage while an older
           lineage holds a higher-seq reinstatement for the same key; pinned-lineage policies limit it)

Claim.  PROFILE-artifact:30 (D28-FIX-13): the signed gossip veto "applies throughout handover ... Do not discard
it merely because its log ID differs from the current head. Return ARTIFACT_POLICY_DENIED ... unless ... the
verified fresh active-chain head proves a reinstatement for that same actor, role and denial key at
head_state_seq > gossip.state_seq."  state_seq is only ordered inside one SMT lineage (handover successors
inherit the SMT, so a real successor's new revocation would carry state_seq >= head_state_seq + 1); a
revocation from an independent lineage restarts at 1.  The reference compares the bare numbers across
lineages (tools/seallink_verifier.py:17162-17167): a validly signed revocation of `act:<id>|*` from a log id
that is not in the head's lineage (state_seq 1) is lifted by the pinned head's reinstatement (state_seq 2).
Separately, the vector `d28-newer-reinstatement-across-epochs` (built at tools/build_draft28_suite.py:347-353
with `rm._kp("d20-gk-role")`) signs its gossip with a key that is NOT the notary's link.notary, so the gossip
is discarded at authentication and the vector's ADMIT holds for any implementation, including one that never
lifts gossip vetoes.

Spec anchors:  profiles/PROFILE-artifact-v1.md:30; spec/SPEC-05-contracts-and-credentials.md:216-218 (SMT and
               state_seq per lineage), :237 (handover successor inherits the SMT).
Code anchors:  tools/seallink_verifier.py:16643-16682 (gossip authentication), :16903 / :16954 / :17151
               (head state_seq sources), :17162-17167 (veto clearing).
Minimal fix:   Clear a gossip veto only when gossip.log_id is the head's log id or an authenticated predecessor
               /successor in its handover lineage (otherwise keep the veto), and re-sign the d28 vector's gossip
               with the notary's link.notary key.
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

ID = "S4-H16"
CASE = "d28-newer-reinstatement-across-epochs"
NOTARY_SK = sl.deterministic_privkey("d11:d20-gk-role")  # the trusted notary's link.notary key (public test KDF)


def regossip(case, seq):
    case = copy.deepcopy(case)
    p = dict(case["inputs"]["provisional_revocations"][0]["payload"])
    p["state_seq"] = seq
    if seq >= 2:
        p["prev_record_id"] = sl.sha256(b"audit-s4h16-prev").hex()
    else:
        p.pop("prev_record_id", None)
    env = sl.sign_envelope(p, [NOTARY_SK])
    assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogRevocation", env, require_jsonschema=True) is None
    case["inputs"]["provisional_revocations"] = [env]
    case["inputs"].pop("expect_zero_writes", None)
    return case


def main() -> int:
    l30 = (ROOT / "profiles/PROFILE-artifact-v1.md").read_text().splitlines()[29]
    assert "The signed veto applies throughout handover" in l30 and "head_state_seq > gossip.state_seq" in l30
    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    case = copy.deepcopy(next(c for c in doc["cases"] if c["id"] == CASE))
    inp = case["inputs"]
    chain = sv.ChainView(copy.deepcopy(inp["chain"]))
    tp = inp["ticket"]["payload"] if "payload" in inp["ticket"] else inp["ticket"]
    head = tp["notarizations"][0]["head_checkpoint"]["payload"]
    gossip = inp["provisional_revocations"][0]
    gp = gossip["payload"]
    lineage = {head["log_id"], head.get("predecessor_log_id")} | {tn.get("log_id") for tn in inp["policy"]["trusted_notaries"]}
    print(f"head lineage {sorted(x[:8] for x in lineage if x)}; gossip log_id {gp['log_id'][:8]} in lineage: {gp['log_id'] in lineage}; "
          f"head reinstatement state_seq {tp['notarizations'][0]['act_state_record']['payload']['state_seq']}, gossip state_seq {gp['state_seq']}")
    ok = gp["log_id"] not in lineage

    # N1: the vector's gossip is not authenticated (wrong signer) -> the vector is vacuous.
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=inp["chain"]["genesis"], enforce_schemas=True,
                         require_jsonschema=True, enabled_modules=["core", "artifact-notarization"])
    auth = v.verify_issuer_role_at_height(gp["issuer"], gossip, gp["role"], chain.tip_height, chain, resolve_at_tip=True,
                                          require_custody_chain=True)
    print(f"N1: vector gossip signer {gossip['signatures']['policy']['pks'][0][:8]} vs notary link.notary "
          f"{gp['issuer']['role_policy']['pks'][0][:8]} -> gossip authentication result: {auth}")
    as_is = bss.execute_security_case(copy.deepcopy(case))
    nog = copy.deepcopy(case)
    nog["inputs"].pop("provisional_revocations")
    no_gossip = bss.execute_security_case(nog)
    print(f"    vector as-is {as_is} == ticket with no gossip at all {no_gossip}")
    ok &= auth == "WIRE_SIGNATURE" and as_is == no_gossip == ("ADMIT", None)

    # (a) Defect: the same revocation, now authentically signed by the notary, from an unrelated lineage
    #     (state_seq 1) is cleared by the head's reinstatement counted in another lineage (state_seq 2).
    got1 = bss.execute_security_case(regossip(case, 1))
    print(f"(a) authentic gossip, unrelated lineage, state_seq 1: {got1}")
    ok &= got1 == ("ADMIT", None)

    # (b) Controls: the veto is live (equal or higher seq keeps it), so (a) is the seq comparison alone.
    got2 = bss.execute_security_case(regossip(case, 2))
    got3 = bss.execute_security_case(regossip(case, 3))
    print(f"(b) controls: state_seq 2 (equal) -> {got2}; state_seq 3 -> {got3}")
    ok &= got2 == got3 == ("REFUSE", "ARTIFACT_POLICY_DENIED")

    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
