#!/usr/bin/env python3
"""Second pass: extract all tier2_name_history (any module) cases and list ids/verdicts."""
import json, os, gzip, collections
W = os.path.dirname(os.path.abspath(__file__))
sc = json.load(open("vectors/security-conformance.json"))
cases = sc["cases"]
t2 = [c for c in cases if c.get("runner") == "tier2_name_history"]
with gzip.open(os.path.join(W, "tier2_cases.json.gz"), "wt") as f:
    json.dump(t2, f)
tk = [c for c in cases if c.get("runner") == "artifact_ticket"]
with gzip.open(os.path.join(W, "ticket_cases.json.gz"), "wt") as f:
    json.dump(tk, f)
print("tier2:", len(t2), "ticket:", len(tk))
for c in t2:
    print("T2", c["module"], c["id"], c["expected_verdict"], c.get("expected_refusal"))
for c in tk:
    print("TK", c["module"], c["id"], c["expected_verdict"], c.get("expected_refusal"))
