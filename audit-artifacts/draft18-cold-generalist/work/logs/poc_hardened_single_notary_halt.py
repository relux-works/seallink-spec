#!/usr/bin/env python3
"""PoC (domain: Gatekeeper m-of-n quorum vs absent-notary veto): in `hardened` mode ONE trusted
notary whose log is LOG_COMPROMISED (any proven fraud -- e.g. a malicious notary deliberately
committing cheap, provable Mode 4 fraud) halts admission of EVERY artifact, although the other
notaries satisfy quorum_m; the absent-notary proof for that notary is MANDATORY and
LOG_COMPROMISED is "propagated verbatim". The m-of-n quorum therefore tolerates zero failed
notaries in hardened mode -- an undocumented liveness trade-off (no false-admit).

Uses the normative vector d11-artf-hardened-2of3-fsverity-and-release-floor-admit (2-of-3, n1+n2
pass, n3 absent with proof). The n3 log closure is recorded with the verifier's own
_record_closure_checked, exactly as verify_log_fraud does after a proven fraud.
"""
from __future__ import annotations

import copy
import json
import os
import re
import sys


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


REPO = _repo_root()
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def main() -> int:
    ok = True
    prof = open(os.path.join(REPO, "profiles/PROFILE-artifact-v1.md"), encoding="utf-8").read()
    m1 = "is **MANDATORY** (`TICKET_PROOF_INVALID` if omitted or duplicate `log_id`/actor)" in prof
    m2 = "**Propagate verbatim:** `LOG_COMPROMISED`" in prof
    doc = re.search(r"m-of-n[^\n]*(tolerat|unavailab|offline|liveness)", prof, re.I)
    print(f"[profile] absent-notary proof MANDATORY in hardened: {m1}; LOG_COMPROMISED propagated verbatim: {m2}; liveness trade-off documented: {bool(doc)}")
    ok &= m1 and m2 and not doc
    vec = json.load(open(os.path.join(REPO, "vectors/security-conformance.json"), encoding="utf-8"))
    c = {x["id"]: x for x in vec["cases"]}["d11-artf-hardened-2of3-fsverity-and-release-floor-admit"]
    inp = c["inputs"]
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=inp["chain"]["genesis"],
                         operator_min_depth=1, enforce_schemas=True, require_jsonschema=False, enabled_modules=["core", "artifact-notarization"])
    ch = sv.ChainView(inp["chain"])
    r = v.verify_artifact_ticket(inp["ticket"], inp["policy"], ch)
    print(f"[1] vector as published (n1+n2 pass, n3 absent-proof) -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "ADMIT"
    n3_lid = inp["policy"]["trusted_notaries"][2]["log_id"]
    j = sv.FencedJournal.from_dict({"journal_id": sl.sha256(b"poc-halt-j").hex(), "chain_scope": ["main", inp["chain"]["genesis"]]})
    _, err = sv._record_closure_checked(j, {"log_id": n3_lid, "role": "notary", "subject_kind": "log"}, "LOG_COMPROMISED",
                                        observed_at=ch.now, observed_height=ch.tip_height)
    assert err is None
    r = v.verify_artifact_ticket(inp["ticket"], inp["policy"], ch, journal=j)
    print(f"[2] same ticket, verifier holds LOG_COMPROMISED for n3's log only (quorum 2 still met by n1+n2) -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "REFUSE" and r.refusal_code == "LOG_COMPROMISED"
    t2 = copy.deepcopy(inp["ticket"])
    t2.pop("absent_notary_proofs")
    r = v.verify_artifact_ticket(t2, inp["policy"], ch, journal=j)
    print(f"[3] ...and without n3's absent proof -> {r.verdict} {r.refusal_code} (hardened: proof mandatory)")
    ok &= r.verdict == "REFUSE"
    pol_std = dict(inp["policy"], mode="standard")
    r = v.verify_artifact_ticket(t2, pol_std, ch, journal=j)
    print(f"[4] standard mode, no n3 proof -> {r.verdict} {r.refusal_code}")
    if ok:
        print("CONFIRMED: in hardened mode a single trusted notary with a closed (LOG_COMPROMISED) log halts every ticket for every artifact "
              "although quorum_m is met by the remaining notaries (zero fault tolerance, undocumented)")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
