#!/usr/bin/env python3
"""Task 3 (90 refusal codes / Step mapping / fixed Step-9b order): extract the wire-pipeline step -> code mapping from
SPEC-01 §7 and compare it with (a) the Step-9b order stated in CONFORMANCE §2 item 1 and RUNNERS §3.3, (b) the
registry/refusal-codes.json category/owning_spec/description of every code SPEC-01 §7 emits, and (c) every
`expected_refusal` of the 175 raw_wire + 13 wire_raw vectors (all must be codes SPEC-01 §7 can emit).
Prints a table; exits 0 when consistent (verified-clean check), 1 otherwise."""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import read_text, load_json, LOGDIR, write_json

s01 = read_text("spec/SPEC-01-wire-and-crypto.md")
sec7 = s01[s01.index("## 7. Deterministic Wire Validation Pipeline"):s01.index("## 8. Security Considerations")]
reg = {c["code"]: c for c in load_json("registry/refusal-codes.json")["codes"]}
problems = []

# --- SPEC-01 §7: codes per numbered step
steps = {}
for m in re.finditer(r"^(\d+b?|\d+a)\. \*\*(.*)$", sec7, re.M):
    pass
lines = sec7.split("\n")
cur = None
for ln in lines:
    m = re.match(r"^(\d+b?)\. ", ln) or re.match(r"^(9a|9b|7b)\. ", ln)
    if m:
        cur = m.group(1)
    m2 = re.match(r"^\s+(\d)\. \*\*`([A-Z_]+)` pass", ln)
    if m2:
        steps["9b." + m2.group(1)] = [m2.group(2)]
        continue
    if cur:
        steps.setdefault(cur, [])
        for c in re.findall(r"`([A-Z][A-Z_]+)`", ln):
            if c in reg and c not in steps[cur]:
                steps[cur].append(c)
order_9b = [steps[f"9b.{i}"][0] for i in range(1, 7)]
print("SPEC-01 §7 step -> codes:")
for k in sorted(steps, key=lambda x: (int(re.match(r"\d+", x).group()), x)):
    print(f"   {k:5s} {steps[k]}")
print("SPEC-01 §7 Step 9b pass order:", order_9b)

conf = read_text("CONFORMANCE.md")
m = re.search(r"Step 9b fixed semantic order `([A-Z_ \->]+)`", conf)
conf_order = [x.strip() for x in m.group(1).split("->")] if m else None
run = read_text("vectors/RUNNERS.md")
m = re.search(r"`9b` Fixed semantic passes \(`([A-Z_ \->]+)`\)", run)
run_order = [x.strip() for x in m.group(1).split("->")] if m else None
print("CONFORMANCE §2 item 1 order:", conf_order)
print("RUNNERS §3.3 wire-ingress order:", run_order)
for name, o in (("CONFORMANCE", conf_order), ("RUNNERS", run_order)):
    if o != order_9b:
        problems.append(f"{name} 9b order {o} != SPEC-01 {order_9b}")

emitted = sorted({c for v in steps.values() for c in v})
print("codes SPEC-01 §7 can emit:", emitted)
for c in emitted:
    r = reg[c]
    print(f"   {c:26s} category={r['category']:10s} owning_spec={r['owning_spec']:12s} {r['description'][:110]}")
# registry descriptions that name a step must agree
for c in emitted:
    d = reg[c]["description"]
    if "Step 9b" in d and not any(c in steps[f"9b.{i}"] for i in range(1, 7)):
        problems.append(f"{c}: registry says Step 9b but SPEC-01 9b passes do not emit it")
    if "Step 8" in d and c not in steps.get("8", []):
        problems.append(f"{c}: registry says Step 8 but SPEC-01 Step 8 does not emit it")

# vectors: expected codes of raw_wire / wire_raw rows must be emit-able by SPEC-01 §7
rows = json.load(open(os.path.join(LOGDIR, "raw_wire_cases.json")))
exp = sorted({c["expected_refusal"] for c in rows["raw_wire"] if c["expected_refusal"]} |
             {c["expected_refusal"] for c in rows["matrix_wire_raw"]})
bad = [c for c in exp if c not in emitted]
print("raw_wire/wire_raw expected codes:", exp, "-> not emit-able by SPEC-01 §7:", bad)
if bad:
    problems.append(f"vector codes not emit-able by SPEC-01 §7: {bad}")
print("registered codes:", len(reg))
for p in problems:
    print("BAD ", p)
write_json(os.path.join(LOGDIR, "check_wire_order.json"), {"steps": steps, "order_9b": order_9b, "problems": problems})
print("RESULT:", "CONSISTENT" if not problems else "INCONSISTENT")
sys.exit(0 if not problems else 1)
