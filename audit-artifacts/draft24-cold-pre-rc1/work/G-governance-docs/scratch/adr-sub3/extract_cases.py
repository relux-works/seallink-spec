import json, sys
src, out = sys.argv[1], sys.argv[2]
d = json.load(open(src))
cases = d["cases"]
# index: id -> compact summary (non-chain fields)
with open(out, "w") as f:
    for c in cases:
        summ = {k: v for k, v in c.items() if k != "inputs"}
        inp = c.get("inputs", {})
        summ["input_keys"] = sorted(inp.keys()) if isinstance(inp, dict) else None
        f.write(json.dumps(summ, sort_keys=True)[:4000] + "\n")
print(len(cases))
