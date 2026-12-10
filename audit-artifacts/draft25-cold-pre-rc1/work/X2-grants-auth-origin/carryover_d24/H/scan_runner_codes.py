import json, collections, sys
ROOT = (__import__('sys').argv[1] if len(__import__('sys').argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat")
data = json.load(open(ROOT + "/vectors/security-conformance.json", "rb"))
runners = set(sys.argv[1].split(","))
codes = set(sys.argv[2].split(",")) if len(sys.argv) > 2 and sys.argv[2] else None
cnt = collections.Counter()
for c in data["cases"]:
    if c["runner"] in runners:
        cnt[(c["runner"], c["expected_verdict"], c["expected_refusal"])] += 1
        if codes is None or c["expected_refusal"] in codes:
            if codes is not None:
                print(c["runner"], c["id"], c["expected_verdict"], c["expected_refusal"], sorted(c["inputs"].keys()))
for k, v in sorted(cnt.items(), key=lambda kv: str(kv[0])):
    print(v, k)
