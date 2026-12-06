#!/usr/bin/env python3
"""PoC T-05: the Gatekeeper's `custody_broken == false` requirement on ActorRegistrationPin roots
(trusted_notaries[].notary_pin, trusted_release_issuers[].issuer_pin) has no vector and no stated outcome.

Anchors: PROFILE:31 "issuer `ActorRegistrationPin` `(name, registration)` (surviving planned cold `owner_policy`
rotation while enforcing `custody_broken == false`)"; SPEC-05:139 "long-lived Gatekeeper policy roots
(`GatekeeperPolicy.trusted_notaries[].notary_pin` and `trusted_release_issuers[].issuer_pin`) use
`ActorRegistrationPin` ... while enforcing `custody_broken == false`"; PROFILE:44 "Map all other
proof/structure/chain-frame failures ... to `TICKET_PROOF_INVALID`"; PROFILE:31 groups the pin/prefix/log_id
checks under "(`ARTIFACT_POLICY_DENIED`; ...)"; the Tier-1 analogue row
d17-mut-issuer-role-custody-chain-bad-sighash-refuse expects NAME_WRITER_UNVERIFIED.
Undetermined: (a) refusal code for a custody-broken release issuer (ARTIFACT_POLICY_DENIED vs TICKET_PROOF_INVALID
vs propagated NAME_WRITER_UNVERIFIED); (b) whether a custody-broken trusted NOTARY is skipped (quorum may still be
met by others -> ADMIT) or refuses the ticket.
Scan: every lineage in artifact_ticket / release / notary_act vectors (scan_custody walk) -> 0 custody breaks.
"""
import os, sys, json
W = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, W)
try:
    import scan_custody as SC
    prof = open("profiles/PROFILE-artifact-v1.md").read().split("\n")
    s05 = open("spec/SPEC-05-contracts-and-credentials.md").read().split("\n")
    anchors = [(prof, 31, "while enforcing `custody_broken == false`"), (s05, 139, "while enforcing `custody_broken == false`"),
               (prof, 44, "Map all other proof/structure/chain-frame failures"), (prof, 31, "+ `log_id` (`ARTIFACT_POLICY_DENIED`;")]
    aok = all(f in L[n - 1] for L, n, f in anchors)
    print("anchors present:", aok)
    d = json.load(open("vectors/security-conformance.json"))
    runners = {"artifact_ticket": 0, "release": 0, "notary_act": 0}; breaks = 0; lineages = 0
    t1_issuer_role = None
    for c in d["cases"]:
        if c["id"] == "d17-mut-issuer-role-custody-chain-bad-sighash-refuse": t1_issuer_role = (c["expected_verdict"], c["expected_refusal"])
        if c["runner"] not in runners: continue
        runners[c["runner"]] += 1
        sink = []; SC.walk(c, "", sink, None)
        for path, nm, lin, txs in sink:
            a = SC.analyse(nm, lin, txs)
            if a: lineages += 1; breaks += bool(a["breaks"])
    print("rows scanned:", runners, "lineages:", lineages, "lineages with a custody break:", breaks)
    print("Tier-1 analogue d17-mut-issuer-role-custody-chain-bad-sighash-refuse expects:", t1_issuer_role)
    conf = aok and breaks == 0 and t1_issuer_role == ("REFUSE", "NAME_WRITER_UNVERIFIED")
    print("RESULT: %s %s" % ("CONFIRMED" if conf else "NOT-CONFIRMED",
          "Gatekeeper custody_broken==false on notary/release-issuer pins has 0 vectors (%d ticket/release/notary rows, %d lineages) and 3 candidate outcomes in the text" % (sum(runners.values()), lineages)
          if conf else "a vector covers it or anchors missing"))
    sys.exit(0 if conf else 1)
except Exception as e:
    import traceback; traceback.print_exc(); print("RESULT: NOT-CONFIRMED error %r" % (e,)); sys.exit(2)
