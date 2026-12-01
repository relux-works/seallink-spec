#!/usr/bin/env python3
"""PoC: SL-ORIG-010's "credible UTC interval" is a HIDDEN normative ChainView input.

* The verifier requires ChainView.credible_utc_interval for every LIVE evaluation of a person
  ward with majority_commitment (tools/seallink_verifier.py:4921-4938 -> GUARDIAN_TIME_BOUNDARY
  if absent).
* The field is not defined in the normative ChainView table (SPEC-02 §2.2), not in
  vectors/RUNNERS.md, and OQ-001 says its oracle profile is OPEN with fail-closed fallback.
* The reference cold-observer adapter silently FABRICATES it from the local decision clock:
  tools/nc_rpc_adapter.py:1897 and :2095  ->  [decision_now - 60, decision_now + 60].
So a spec-following adapter refuses every live human-ward guardian action, while the
reference stack admits them on local wall-clock alone (contradicting SPEC-04 §4 "never
sufficient alone" / OQ-001).  Same chain -> different verdicts.
Run: python3 audit-artifacts/draft17-cold-generalist/poc_hidden_credible_utc_oracle.py
"""
import copy, json, re, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as bss  # noqa: E402

prose = {p: (ROOT / p).read_text() for p in ["spec/SPEC-02-ledger-and-names.md", "spec/SPEC-04-origin-and-guardianship.md",
                                              "vectors/RUNNERS.md", "OPEN-QUESTIONS.md", "CONFORMANCE.md"]}
mentions = {p: ("credible_utc_interval" in t) for p, t in prose.items()}
adapter = (ROOT / "tools/nc_rpc_adapter.py").read_text().splitlines()
fabricated = [i + 1 for i, l in enumerate(adapter) if re.search(r'credible_utc_interval.*decision_now - 60, decision_now \+ 60', l)]
print("field documented in normative prose/runner contract:", mentions)
print("reference adapter fabricates [now-60, now+60] at nc_rpc_adapter.py lines:", fabricated)

cases = json.loads((ROOT / "vectors/security-conformance.json").read_text())["cases"]
base = next(c for c in cases if c["id"] == "disposer-rotation-with-new-vacant-admits")  # live person ward, ADMIT_WARD
def run(c):
    c = copy.deepcopy(c)
    c["inputs"].setdefault("enabled_modules", ["core"])
    return bss.execute_security_case(c, require_jsonschema=True)
with_field = run(base)
no_field = copy.deepcopy(base); no_field["inputs"]["chain"].pop("credible_utc_interval", None)
without = run(no_field)
print("live person-ward origin_status WITH fabricated interval   ->", with_field)
print("same chain, spec-following adapter (no interval field)    ->", without)
if not any(mentions.values()) and fabricated and with_field[0].startswith("ADMIT") and without == ("REFUSE", "GUARDIAN_TIME_BOUNDARY"):
    print("\nCONFIRMED: undocumented, adapter-fabricated oracle input decides every live human-ward admission.")
    sys.exit(1)
print("not reproduced")
