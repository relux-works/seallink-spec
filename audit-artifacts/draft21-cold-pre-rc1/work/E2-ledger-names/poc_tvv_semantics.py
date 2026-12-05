#!/usr/bin/env python3
"""PoC E2-F10: NameHistoryCursor.tip_value_validated is under-specified and its negatives are incomplete.

Checks (all re-derived from the corpus at run time):
 1. SPEC-02 never mentions tip_value_validated; PROFILE-artifact-v1 defines it only as "whether the latest evaluated
    owner-authored name value passes closed schemas/name-value.schema.json AND SL-IDEN-003" -> no value is defined
    for a page whose registration has no owner-authored value yet (registrar-funded / LegacyFirstUpdateProof Page 1).
 2. schemas/name-value.schema.json is OPEN at top level (additionalProperties: true) although PROFILE calls it "closed".
 3. Vector inventory of tip_value_validated: which (writer_verified, tip_value_validated) states are exercised on
    next_cursor / expected_cursor, and whether a server UNDER-claiming (false on a valid tip) or an honest
    false-carrying continuation page is ever tested.
"""
import json, os, sys
from collections import Counter


def main():
    spec02 = open("spec/SPEC-02-ledger-and-names.md", encoding="utf-8").read()
    prof = open("profiles/PROFILE-artifact-v1.md", encoding="utf-8").read()
    nv = json.load(open("schemas/name-value.schema.json"))
    c1 = "tip_value_validated" not in spec02
    c1b = "tracking whether the latest evaluated owner-authored name value passes closed `schemas/name-value.schema.json`" in prof
    c2 = nv.get("additionalProperties") is True and "closed `schemas/name-value.schema.json`" in prof
    print("1. SPEC-02 silent on tip_value_validated:", c1, "| PROFILE definition = 'latest evaluated owner-authored value':", c1b)
    print("2. name-value schema top-level additionalProperties:", nv.get("additionalProperties"), "| PROFILE says 'closed':", "closed `schemas/name-value.schema.json`" in prof)
    with open("vectors/security-conformance.json", "rb") as f:
        doc = json.loads(f.read())
    nc_states, ec_states = Counter(), Counter()
    legacy_p1_has_more = []
    for c in doc["cases"]:
        if c.get("runner") != "tier2_name_history":
            continue
        inp = c["inputs"]; pg = inp.get("page") or {}
        nc = pg.get("next_cursor") if isinstance(pg, dict) else None
        ec = inp.get("expected_cursor")
        if nc:
            nc_states[(nc.get("writer_verified"), nc.get("tip_value_validated"), c.get("expected_verdict"))] += 1
        if ec:
            ec_states[(ec.get("writer_verified"), ec.get("tip_value_validated"), c.get("expected_verdict"))] += 1
        ups = pg.get("updates") or [] if isinstance(pg, dict) else []
        if not ec and ups and ups[0].get("proof_kind") == "legacy_firstupdate" and pg.get("has_more"):
            legacy_p1_has_more.append(c["id"])
    print("3. next_cursor (writer_verified, tip_value_validated, verdict):", dict(nc_states))
    print("   expected_cursor (writer_verified, tip_value_validated, verdict):", dict(ec_states))
    honest_false_admit = any(k[1] is False and str(k[2]).startswith("ADMIT") for k in nc_states)
    under_claim = any(k[1] is False and k[2] == "REFUSE" for k in nc_states)
    print("   honest next_cursor.tip_value_validated=false page that ADMITs:", honest_false_admit)
    print("   server under-claim (next_cursor false on a valid tip) negative:", under_claim)
    print("   Page-1 LegacyFirstUpdateProof (no owner-authored value) with has_more=true:", legacy_p1_has_more)
    if c1 and c1b and c2 and not honest_false_admit and not under_claim and not legacy_p1_has_more:
        print("RESULT: CONFIRMED tip_value_validated has no defined value before the first owner-authored update, the 'closed' schema wording is wrong, and only true-valued cursors are ever admitted/spoofed in vectors")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:  # deterministic error path required by the evidence standard
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
