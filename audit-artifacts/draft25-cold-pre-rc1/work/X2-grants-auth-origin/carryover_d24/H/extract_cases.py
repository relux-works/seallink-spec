"""Extract selected security-conformance cases into a small JSON for analysis (read-only)."""
import json, sys
ROOT = (__import__('sys').argv[1] if len(__import__('sys').argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat")
OUT = ROOT + "/audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth/scratch/"
with open(ROOT + "/vectors/security-conformance.json", "rb") as f:
    data = json.load(f)
print(type(data), list(data.keys())[:20] if isinstance(data, dict) else len(data))
cases = data["cases"] if isinstance(data, dict) and "cases" in data else data
print("n cases", len(cases))
ids = sys.argv[1:]
sel = {}
for c in cases:
    cid = c.get("id") or c.get("case_id")
    blob = json.dumps(c)
    if any(i in cid for i in ids):
        sel[cid] = c
print("selected", len(sel))
json.dump(sel, open(OUT + "selected_cases.json", "w"), indent=1)
# also index: id -> keys, module, expected
idx = []
for c in cases:
    cid = c.get("id") or c.get("case_id")
    blob = json.dumps(c)
    idx.append({"id": cid, "module": c.get("module"), "entry": c.get("entrypoint") or c.get("verifier") or c.get("call"), "expect": c.get("expected") or c.get("expect"), "fido": ("fido2" in blob), "len": len(blob)})
json.dump(idx, open(OUT + "index.json", "w"))
