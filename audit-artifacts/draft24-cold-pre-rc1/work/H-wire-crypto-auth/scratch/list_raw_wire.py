import json, collections
ROOT = "/home/agent/seallink-spec-d24-cold-7a6ae2d2"
data = json.load(open(ROOT + "/vectors/security-conformance.json", "rb"))
by = collections.defaultdict(list)
for c in data["cases"]:
    if c["runner"] == "raw_wire":
        o = c["inputs"].get("object")
        t = None
        if isinstance(o, dict):
            t = (o.get("payload") or {}).get("type") if isinstance(o.get("payload"), dict) else o.get("type")
        by[c["expected_refusal"]].append((c["id"], t, sorted(c["inputs"].keys())))
for k, v in sorted(by.items(), key=lambda kv: str(kv[0])):
    print(k, len(v))
    for x in v[:6]:
        print("    ", x)
