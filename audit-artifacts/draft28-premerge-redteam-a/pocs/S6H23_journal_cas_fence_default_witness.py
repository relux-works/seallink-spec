"""
ID(s): S6-H23
Class: II (two normative RUNNERS.md rules give different outcomes for one schema-valid input;
       the reference runner follows the sec. 4.6 rule, never exercised by a vector)
Severity: LOW

Claim:
  RUNNERS.md:66 makes the sec. 2.0 per-runner defaults mandatory for clean-room runners, and
  RUNNERS.md:80 defines an omitted `journal_cas_fence.external_witness` as "a fresh active
  default ExternalWitness bound to (journal_id, network, genesis, pos, commitment,
  active_write_token = write_token) (default write_token = 1)". RUNNERS.md:273 adds a
  different rule for the same omission: "When both external_witness and append_kind are
  omitted, initialize the witness at token 1 and have replica B acquire token 2 and append
  recovery before replica A attempts its write". For a schema-valid closure-helper case the
  reference runner returns REFUSE/JOURNAL_FENCED when external_witness is omitted but ADMIT
  when the exact sec. 2.0 default witness is supplied explicitly, although sec. 2.0 says the
  two are identical. The only vector on this path (d19-mc1-cas-closure-bad-schema) refuses
  WIRE_MEMBER before the witness matters, so a sec. 2.0-literal clean-room runner passes the
  whole corpus while diverging on this input.

Spec anchors: vectors/RUNNERS.md:66, :80, :273
Code anchors: tools/build_security_suite.py:1568-1636 (default witness at :1576-1587, implicit
  "legacy two-replica fencing takeover" at :1612-1617)

Paired control: the vector cases on this runner reproduce their expected outcomes through the
  same public execute_security_case (harness parity), and both synthetic cases validate against
  runner-contract SecurityCase (they are legal runner inputs).

Proposed minimal fix: make RUNNERS.md:80 say that an omitted external_witness together with an
  omitted append_kind triggers the replica-B takeover (or drop the implicit takeover from the
  reference runner), and add a vector for the omitted/omitted closure-helper path.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as sec  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402

ID = "S6-H23"


def main() -> int:
    cases = {c["id"]: c for c in json.loads((ROOT / "vectors/security-conformance-03-grants-sessions-modules.json").read_text(encoding="utf-8"))["cases"]
             if c.get("runner") == "journal_cas_fence"}
    fenced, bad_schema = cases["d19-mc1-cas-closure-fenced"], cases["d19-mc1-cas-closure-bad-schema"]

    omitted = copy.deepcopy(bad_schema)
    omitted["id"] = "h23-omitted-external-witness"
    omitted["inputs"]["append_body"] = copy.deepcopy(fenced["inputs"]["append_body"])  # valid closure body
    v = sv.Tier1Verifier(require_jsonschema=True)
    jid = omitted["inputs"]["journal_id"]
    explicit = copy.deepcopy(omitted)
    explicit["id"] = "h23-explicit-sec2.0-default-witness"
    explicit["inputs"]["external_witness"] = {
        "journal_id": jid, "network": v.pinned_network, "genesis": v.pinned_genesis, "pos": 0,
        "commitment": sl.journal_commit_init(jid, v.pinned_network, v.pinned_genesis), "active_write_token": 1,
    }

    res = []
    for p in sorted((ROOT / "schemas").glob("*.schema.json")) + sorted((ROOT / "conformance" / "schemas").glob("*.schema.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        res.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)))
    rc_id = json.loads((ROOT / "schemas/runner-contract.schema.json").read_text(encoding="utf-8"))["$id"]
    case_val = Draft202012Validator({"$ref": f"{rc_id}#/$defs/SecurityCase"}, registry=Registry().with_resources(res))
    both_valid = case_val.is_valid(omitted) and case_val.is_valid(explicit)

    r_omit = sec.execute_security_case(omitted, require_jsonschema=True)
    r_expl = sec.execute_security_case(explicit, require_jsonschema=True)
    print(f"[defect] external_witness omitted            -> {r_omit}")
    print(f"[defect] sec.2.0 default witness given explicitly -> {r_expl}")
    print(f"[defect] both inputs schema-valid SecurityCase: {both_valid}")
    runners = (ROOT / "vectors/RUNNERS.md").read_text(encoding="utf-8").splitlines()
    text = ("Synthesizes a fresh active default `ExternalWitness`" in runners[79]
            and "have replica B acquire token 2 and append recovery" in runners[272])
    print(f"[defect] RUNNERS.md:80 vs :273 wording present: {text}")
    defect = r_omit == ("REFUSE", "JOURNAL_FENCED") and r_expl == ("ADMIT", None) and both_valid and text

    parity = True
    for cid, c in cases.items():
        got = sec.execute_security_case(c, require_jsonschema=True)
        want = (c["expected_verdict"], c.get("expected_refusal"))
        parity &= got == want
    print(f"[control] all {len(cases)} journal_cas_fence vectors reproduce expected outcomes: {parity}")
    only_vec = [cid for cid, c in cases.items() if c["inputs"].get("use_closure_helper")
                and "external_witness" not in c["inputs"] and "append_kind" not in c["inputs"]
                and "replica_b_advance" not in c["inputs"]]
    print(f"[info] vectors on the omitted/omitted/no-replica_b path: {only_vec} "
          f"(expected {[cases[i]['expected_refusal'] for i in only_vec]})")

    if defect and parity:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
