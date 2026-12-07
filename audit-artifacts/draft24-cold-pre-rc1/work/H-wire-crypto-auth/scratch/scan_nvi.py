import json
ROOT = "/home/agent/seallink-spec-d24-cold-7a6ae2d2"
data = json.load(open(ROOT + "/vectors/security-conformance.json", "rb"))
for c in data["cases"]:
    if c["expected_refusal"] == "NAME_VALUE_INVALID":
        print(c["runner"], c["id"], "|", (c.get("note") or "")[:220])
