"""
ID(s): S6-H22
Class: II (normative vectors/RUNNERS vs normative SPEC-02 prose give different refusal codes
       for the same ChainView document; the reference runtime follows SPEC-02)
Severity: LOW (fail-closed either way; refusal-code determinism across implementations)

Claim:
  vectors/constraints-and-schemas.json#negative_chainview_schema_fixtures (and RUNNERS.md:332,
  RUNNERS.md:18) require REFUSE / CHAIN_UNHEALTHY for every schema-invalid ChainView,
  including 'chainview-missing-clock-watermark' and 'chainview-missing-observation-bracket'.
  SPEC-02:64 says now/tip_first_sight/clock_watermark are REQUIRED "(CHAIN_CLOCK_ERROR if
  omitted)" and SPEC-02:66 says a missing bracket "ALWAYS refuses CHAIN_OBSERVATION_VOID".
  Feeding the very same fixture documents to the reference runtime
  (Tier1Verifier.check_chain_observation) yields CHAIN_CLOCK_ERROR and
  CHAIN_OBSERVATION_VOID respectively. A clean-room implementation that validates ChainView
  against conformance/schemas/chainview.schema.json first (as the fixtures/RUNNERS suggest)
  returns CHAIN_UNHEALTHY at runtime instead. Runner vectors must be schema-valid
  (runner-contract $refs ChainViewSnapshot), so no vector ever exercises the runtime
  precedence and both behaviours pass the release gate: an untested determinism split.

Spec anchors: spec/SPEC-02-ledger-and-names.md:56,64,66; vectors/RUNNERS.md:18,332;
  schemas/runner-contract.schema.json (inputs.chain -> ChainViewSnapshot)
Code anchors: tools/seallink_verifier.py:3637-3700 (check_chain_observation: bracket first, then
  clock/binding/health), tools/speclint.py:1543-1551 (fixture rows hard-code CHAIN_UNHEALTHY)

Paired control: fixtures whose prose code IS CHAIN_UNHEALTHY (missing txindex / in_ibd /
  node_reachable) get CHAIN_UNHEALTHY from both paths, and an unmodified snapshot
  (trace-01 initial_chain_state) is schema-valid and healthy (None).

Proposed minimal fix: state one precedence normatively (e.g. "a ChainView failing
  chainview.schema.json refuses CHAIN_UNHEALTHY before any field-specific code", or the
  reverse) and align SPEC-02:64/66, RUNNERS.md:332 and the fixture expectations; add a runner
  vector that executes a schema-invalid snapshot through a verifier entrypoint.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_verifier as sv  # noqa: E402
from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402

ID = "S6-H22"


def main() -> int:
    res = []
    for p in sorted((ROOT / "schemas").glob("*.schema.json")) + sorted((ROOT / "conformance" / "schemas").glob("*.schema.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        res.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)))
    cv_id = json.loads((ROOT / "conformance/schemas/chainview.schema.json").read_text(encoding="utf-8"))["$id"]
    schema = Draft202012Validator({"$ref": f"{cv_id}#/$defs/ChainViewSnapshot"}, registry=Registry().with_resources(res))
    verifier = sv.Tier1Verifier(require_jsonschema=True)

    fixtures = {fx["id"]: fx for fx in json.loads((ROOT / "vectors/constraints-and-schemas.json").read_text(encoding="utf-8"))["negative_chainview_schema_fixtures"]}

    def runtime(doc):
        try:
            return verifier.check_chain_observation(sv.ChainView(doc))
        except Exception as exc:  # noqa: BLE001 - report, do not hide
            return f"EXC:{type(exc).__name__}"

    spec02 = (ROOT / "spec/SPEC-02-ledger-and-names.md").read_text(encoding="utf-8").splitlines()
    prose = ("`CHAIN_CLOCK_ERROR` if omitted" in spec02[63]) and ("ALWAYS refuses `CHAIN_OBSERVATION_VOID`" in spec02[65])
    defect_rows = {}
    for fid, want_prose in (("chainview-missing-clock-watermark", "CHAIN_CLOCK_ERROR"),
                            ("chainview-missing-observation-bracket", "CHAIN_OBSERVATION_VOID")):
        fx = fixtures[fid]
        got = runtime(fx["object"])
        schema_invalid = not schema.is_valid(fx["object"])
        defect_rows[fid] = (fx["expected_refusal"] == "CHAIN_UNHEALTHY") and schema_invalid and got == want_prose
        print(f"[defect] {fid}: vector={fx['expected_refusal']} schema_invalid={schema_invalid} reference_runtime={got} (SPEC-02 says {want_prose})")
    print(f"[defect] SPEC-02:64/:66 wording present: {prose}")

    ctl = True
    for fid in ("chainview-missing-txindex", "chainview-missing-in-ibd", "chainview-missing-node-reachable"):
        fx = fixtures[fid]
        got = runtime(fx["object"])
        agree = fx["expected_refusal"] == "CHAIN_UNHEALTHY" == got and not schema.is_valid(fx["object"])
        ctl &= agree
        print(f"[control] {fid}: vector={fx['expected_refusal']} reference_runtime={got} agree={agree}")
    snap = json.loads((ROOT / "vectors/trace-01-mail-offline-revoke.json").read_text(encoding="utf-8"))["initial_chain_state"]
    base_ok = schema.is_valid(snap) and runtime(snap) is None
    print(f"[control] unmodified trace-01 snapshot schema-valid and healthy: {base_ok}")

    # Informational: full spread of runtime outcomes over all 17 normative fixtures.
    spread: dict[str, list[str]] = {}
    for fid, fx in fixtures.items():
        spread.setdefault(str(runtime(fx["object"])), []).append(fid)
    print("[info] reference runtime outcomes over the 17 CHAIN_UNHEALTHY fixtures:")
    for k, v in sorted(spread.items()):
        print(f"       {k}: {len(v)} e.g. {v[:2]}")

    if all(defect_rows.values()) and prose and ctl and base_ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
