"""
ID(s): PC-10 (also S6-C3, schema part of S6-H12 / L-06)
Class: II (normative schema grammar contradicts normative prose; the reference gate defends)
Severity: LOW

Claim:
  CONFORMANCE.md:76: "An RC number MUST be positive and have no leading zero", and
  SPEC-00:113 says schemas "define exact identifiers, grammars". Yet the normative
  conformance/schemas/independent-verification.schema.json#/$defs/SemverTagStr (the type
  of the attested manifest `tag`) accepts v1.0.0-rc01, v1.0.0-rc0, v1.0.0-rc.0 and the
  mixed tags v1.0.0-rc9-draft.1 / v1.0.0-draft.1.rc2, and the version pattern of
  schemas/runner-contract.schema.json (RefusalMatrixDocument / SecurityConformanceDocument)
  accepts 1.0.0-rc0, 1.0.0-rc01, 1.0.0-rc.01 and 1.0.0-draft.028. A clean-room gate built
  from the schemas admits RC identities the prose forbids. The Python gate itself refuses
  them via its own regexes (defence present in code, not in the normative schema).

Spec anchors: CONFORMANCE.md:76, CONFORMANCE.md:70 ("numeric RC selection rc.10 > rc9 ...
  failing closed on duplicate RC numbers"), spec/SPEC-00-architecture.md:113,
  conformance/schemas/independent-verification.schema.json#/$defs/SemverTagStr,
  schemas/runner-contract.schema.json#/$defs/RefusalMatrixDocument/properties/version
Code anchors (defence): tools/verify_rc1_gate.py:57-60 (regexes), :1433-1434 (tag gate),
  :728-729 and :774-775 (rc0/leading-zero fail-closed), :783-787 (rc1 vs rc.1 duplicates)

Paired control: the same validator rejects v01.0.0-rc1 and v1.0.0-RC1 (schema validation is
  live), and the gate accepts the canonical forms (select_latest_rc_tag picks rc.2 over rc1).

Proposed minimal fix: tighten SemverTagStr to
  ^v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-(rc\\.?[1-9][0-9]*|draft\\.[1-9][0-9]*))?$
  (and the runner-contract version pattern analogously), matching verify_rc1_gate.py.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import verify_rc1_gate as g  # noqa: E402
from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402

ID = "PC-10"
BAD_TAGS = ["v1.0.0-rc01", "v1.0.0-rc0", "v1.0.0-rc.0", "v1.0.0-rc9-draft.1", "v1.0.0-draft.1.rc2"]
BAD_VERSIONS = ["1.0.0-rc0", "1.0.0-rc01", "1.0.0-rc.01", "1.0.0-draft.028"]


def registry() -> Registry:
    res = []
    for p in sorted((ROOT / "schemas").glob("*.schema.json")) + sorted((ROOT / "conformance" / "schemas").glob("*.schema.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        res.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)))
    return Registry().with_resources(res)


def main() -> int:
    reg = registry()
    iv_id = json.loads((ROOT / "conformance/schemas/independent-verification.schema.json").read_text(encoding="utf-8"))["$id"]
    rc_id = json.loads((ROOT / "schemas/runner-contract.schema.json").read_text(encoding="utf-8"))["$id"]
    tag_val = Draft202012Validator({"$ref": f"{iv_id}#/$defs/SemverTagStr"}, registry=reg)
    ver_val = Draft202012Validator({"$ref": f"{rc_id}#/$defs/RefusalMatrixDocument/properties/version"}, registry=reg)

    schema_accepts = {t: tag_val.is_valid(t) for t in BAD_TAGS}
    ver_accepts = {v: ver_val.is_valid(v) for v in BAD_VERSIONS}
    print(f"[defect] SemverTagStr accepts prose-forbidden tags: {schema_accepts}")
    print(f"[defect] runner-contract version pattern accepts: {ver_accepts}")
    prose = (ROOT / "CONFORMANCE.md").read_text(encoding="utf-8").splitlines()[75]
    prose_ok = "An RC number MUST be positive and have no leading zero" in prose
    print(f"[defect] CONFORMANCE.md:76 forbids them: {prose_ok}")

    # Defence that exists only in the Python gate (public entry points).
    # RC-number violations are refused outright; the mixed draft/rc form is NOT treated as a
    # draft (no gate skip): it is routed into the full non-draft gate (maturity check fires).
    gate_refuses = {}
    with tempfile.TemporaryDirectory(prefix="poc-pc10-") as td:
        for t in BAD_TAGS:
            try:
                g.verify_rc1_gate(tag=t, ndjson_path=Path(td) / "none.ndjson", root=Path(td))
                gate_refuses[t] = False
            except RuntimeError as exc:
                want = "Non-draft tag" if t == "v1.0.0-draft.1.rc2" else "Invalid semver release tag"
                gate_refuses[t] = want in str(exc)
    sel_refuses = {}
    for lst in (["v1.0.0-rc01"], ["v1.0.0-rc0"], ["v1.0.0-rc.0"], ["v1.0.0-rc1", "v1.0.0-rc.1"]):
        try:
            g.select_latest_rc_tag("v1.0.0", lst)
            sel_refuses[",".join(lst)] = False
        except RuntimeError:
            sel_refuses[",".join(lst)] = True
    print(f"[defence] verify_rc1_gate refuses them: {gate_refuses}")
    print(f"[defence] select_latest_rc_tag fails closed: {sel_refuses}")

    # Controls: schema validation is live; canonical forms accepted / ranked numerically.
    ctl_schema = (not tag_val.is_valid("v01.0.0-rc1")) and (not tag_val.is_valid("v1.0.0-RC1")) and tag_val.is_valid("v1.0.0-rc1")
    ctl_gate = g.select_latest_rc_tag("v1.0.0", ["v1.0.0-rc1", "v1.0.0-rc.2"]) == "v1.0.0-rc.2" \
        and g.select_latest_rc_tag("v1.0.0", ["v1.0.0-rc9", "v1.0.0-rc.10"]) == "v1.0.0-rc.10"
    print(f"[control] schema rejects v01.0.0-rc1 / v1.0.0-RC1 and accepts v1.0.0-rc1: {ctl_schema}")
    print(f"[control] gate ranks canonical RC tags numerically: {ctl_gate}")

    defect = all(schema_accepts.values()) and all(ver_accepts.values()) and prose_ok
    defended = all(gate_refuses.values()) and all(sel_refuses.values())
    if defect and defended and ctl_schema and ctl_gate:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
