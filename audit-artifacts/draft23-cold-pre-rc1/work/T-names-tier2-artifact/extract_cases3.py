#!/usr/bin/env python3
"""Third pass: extract d23-fix04 / d23-fix07b / d23-fix01 / all name-related cases (any runner)."""
import json, os, gzip, re
W = os.path.dirname(os.path.abspath(__file__))
sc = json.load(open("vectors/security-conformance.json"))
cases = sc["cases"]
sel = [c for c in cases if re.match(r"d23-fix0(1|4|7a|7b)", c["id"])]
with gzip.open(os.path.join(W, "d23_scope_cases.json.gz"), "wt") as f:
    json.dump(sel, f)
for c in sel:
    print(c["runner"], c["module"], c["id"], c["expected_verdict"], c.get("expected_refusal"))
