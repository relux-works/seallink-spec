#!/usr/bin/env python3
"""poc_claim_obj_golden_not_claimobject — draft.20 defined `ClaimObject` ({"key","value"}, key == map key) for
Origin.claims.identity_commitments / Credential.claim_commitments (SPEC-01 §5, D20-FIX-23), but
  * the only vector for it, wire-jcs-and-hashes.json#claim_obj_golden, uses claim_obj = {"age_over_18":true,"country":"NL","tier":2},
    which is NOT a ClaimObject (fails the closed $defs/ClaimObject schema), and it pins object_id (plain SHA-256), not the
    salted H_tag("seallink-clause/1", salt || JCS(claim_obj)) commitment;
  * no schema $ref's ClaimObject and no reference verifier path opens a claim commitment.
So the draft.19 M-10 fix is prose + an unused $def; the one golden vector teaches the opposite shape.

Usage: python3 -B poc_claim_obj_golden_not_claimobject.py [--repo PATH]
"""
import sys

sys.dont_write_bytecode = True
import glob  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import REPO, sv  # noqa: E402


def main():
    print(f"repo: {REPO}")
    for i, line in enumerate(open(os.path.join(REPO, "spec/SPEC-01-wire-and-crypto.md"), encoding="utf-8"), 1):
        if "Canonical `claim_obj` schema" in line:
            print(f"  spec/SPEC-01-wire-and-crypto.md:{i}: {line.strip()[:330]}...")
    w = json.load(open(os.path.join(REPO, "vectors/wire-jcs-and-hashes.json"), encoding="utf-8"))
    g = w["claim_obj_golden"]
    print(f"  vectors/wire-jcs-and-hashes.json#claim_obj_golden: claim_obj={json.dumps(g['claim_obj'])} keys={sorted(g)}")
    err = sv.validate_against_schema("schemas/common.schema.json#/$defs/ClaimObject", g["claim_obj"])
    print(f"  golden claim_obj vs $defs/ClaimObject: {err}")
    ok_shape = sv.validate_against_schema("schemas/common.schema.json#/$defs/ClaimObject", {"key": "country", "value": "NL"})
    print(f"  control {{'key':'country','value':'NL'}} vs $defs/ClaimObject: {ok_shape}")
    refs = []
    for f in sorted(glob.glob(os.path.join(REPO, "schemas", "*.json"))):
        if '"$ref": "common.schema.json#/$defs/ClaimObject"' in open(f, encoding="utf-8").read() or '"$ref": "#/$defs/ClaimObject"' in open(f, encoding="utf-8").read():
            refs.append(os.path.basename(f))
    print(f"  schemas that $ref ClaimObject: {refs}")
    code_uses = sum(open(os.path.join(REPO, "tools", t), encoding="utf-8").read().count("claim_obj") for t in ("seallink_ref.py", "seallink_verifier.py"))
    print(f"  occurrences of 'claim_obj' in tools/seallink_ref.py + tools/seallink_verifier.py: {code_uses}")
    if err is not None and ok_shape is None and not refs and "salt" not in json.dumps(g):
        print("CONFIRMED: the only claim_obj golden vector is not a ClaimObject (schema refuses it), pins no salted commitment, and no schema "
              "or reference path uses ClaimObject - the draft.19 M-10 fix is incomplete and the vector contradicts SPEC-01 §5")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
