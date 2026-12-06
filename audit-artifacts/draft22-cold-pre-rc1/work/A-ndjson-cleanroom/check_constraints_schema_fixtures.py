#!/usr/bin/env python3
"""Derivability of constraints-and-schemas.json schema-level REFUSE rows (RUNNERS §5.3) with jsonschema 4.23:
  negative_chainview_schema_fixtures (must FAIL chainview.schema.json -> CHAIN_UNHEALTHY),
  negative_schema_fixtures (must FAIL their schema -> Step 8 WIRE_MEMBER),
  negative_semantic_fixtures (must PASS their schema; refusal comes later -> Step 7b/9a/9b/10/11c),
  negative_guardian_consistency_fixtures (guardian_policy must PASS guardian.schema GuardianPolicy if such a $def exists).
Usage (repo root): PY check_constraints_schema_fixtures.py
"""
import glob
import json

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


def main():
    res, ids = [], {}
    for p in sorted(glob.glob("schemas/*.schema.json")) + sorted(glob.glob("conformance/schemas/*.schema.json")):
        s = json.load(open(p, encoding="utf-8"))
        res.append((s["$id"], Resource.from_contents(s)))
        ids[p] = s["$id"]
    reg = Registry().with_resources(res)

    def validator(ref):
        path, _, frag = ref.partition("#")
        return Draft202012Validator({"$ref": ids[path] + ("#" + frag if frag else "")}, registry=reg)
    d = json.load(open("vectors/constraints-and-schemas.json", encoding="utf-8"))
    out = []
    for sec, must_fail in (("negative_chainview_schema_fixtures", True), ("negative_schema_fixtures", True), ("negative_semantic_fixtures", False)):
        bad = []
        for it in d[sec]:
            errs = list(validator(it["schema"]).iter_errors(it["object"]))
            if bool(errs) != must_fail:
                bad.append(it["id"])
        out.append("%-40s %d/%d %s their schema as RUNNERS §5.3 requires%s" % (
            sec, len(d[sec]) - len(bad), len(d[sec]), "FAIL" if must_fail else "PASS", "" if not bad else "  MISMATCH: %s" % bad))
    # origin guardian_policy lives inline at origin.schema.json#/properties/payload/properties/guardian_policy
    v = validator("schemas/origin.schema.json#/properties/payload/properties/guardian_policy")
    res2 = [(it["id"], it["rule"], it["expected_refusal"], not list(v.iter_errors(it["guardian_policy"]))) for it in d["negative_guardian_consistency_fixtures"]]
    out.append("%-40s %d/%d guardian_policy objects valid vs origin.schema.json guardian_policy (semantic refusal reachable)%s" % (
        "negative_guardian_consistency_fixtures", sum(1 for r in res2 if r[3]), len(res2),
        "" if all(r[3] for r in res2) else "  NOT schema-valid: %s (see poc_guardian_fixture_scope.py)" % [(r[0], r[1], r[2]) for r in res2 if not r[3]]))
    print("\n".join(out))


if __name__ == "__main__":
    main()
