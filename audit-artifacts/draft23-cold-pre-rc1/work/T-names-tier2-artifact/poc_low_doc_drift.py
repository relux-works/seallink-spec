#!/usr/bin/env python3
"""PoC T-09/T-10 (LOW doc drift).
T-09: registry/refusal-codes.json NAME_WRITER_UNVERIFIED says only "Current name value was not authored by pinned
      ScriptPolicy with SIGHASH_ALL ..." while PROFILE-artifact-v1:52/:68/:70 and RUNNERS:242 also use it for
      `require_custody_chain` with `custody_broken == true` (D23-FIX-07a; 3 vectors depend on it).
T-10: SPEC-02:38 fixes max_name_history_entries = 16384 as a consensus parameter "NOT an operator-configurable
      constructor knob", yet RUNNERS §2 exposes `max_history_steps` as a per-runner override and the only Tier-2
      NAME_HISTORY_UNAVAILABLE rows (d21-fix28-t2-max-history-steps-*) depend on overriding it to 1/2."""
import json, gzip, os, sys
W = os.path.dirname(os.path.abspath(__file__))
reg = {c["code"]: c for c in json.load(open("registry/refusal-codes.json"))["codes"]}
d = reg["NAME_WRITER_UNVERIFIED"]["description"]
prof = open("profiles/PROFILE-artifact-v1.md").read().split("\n")
uses = [n for n in (52, 68, 70) if "require_custody_chain" in prof[n - 1] and "NAME_WRITER_UNVERIFIED" in prof[n - 1]]
cs = json.load(gzip.open(os.path.join(W, "tier2_cases.json.gz"), "rt"))
dep = [c["id"] for c in cs if c.get("expected_refusal") == "NAME_WRITER_UNVERIFIED" and c["inputs"].get("require_custody_chain")]
t09 = ("custody" not in d.lower()) and uses and dep
print("T-09 registry description:", d)
print("     PROFILE lines using it for require_custody_chain:", uses, "| vectors:", dep, "->", bool(t09))
s02 = open("spec/SPEC-02-ledger-and-names.md").read().split("\n")[37]
run = open("vectors/RUNNERS.md").read()
knob = "NOT an operator-configurable constructor knob" in s02
over = "`max_history_steps` *(per-runner override on `name_resolve` / `tier2_name_history`)*" in run
mh = [(c["id"], c["inputs"]["max_history_steps"], c["expected_refusal"]) for c in cs if "max_history_steps" in c["inputs"]]
t10 = knob and over and mh and any(r == "NAME_HISTORY_UNAVAILABLE" for _, _, r in mh)
print("T-10 SPEC-02:38 'NOT an operator-configurable constructor knob':", knob, "| RUNNERS per-runner override:", over)
print("     tier2 rows using max_history_steps:", mh, "->", bool(t10))
ok = bool(t09) and bool(t10)
print("RESULT: %s %s" % ("CONFIRMED" if ok else "NOT-CONFIRMED", "registry NAME_WRITER_UNVERIFIED omits the custody-chain use; the 16384 'non-configurable' consensus bound is only tested through a harness override" if ok else ""))
sys.exit(0 if ok else 1)
