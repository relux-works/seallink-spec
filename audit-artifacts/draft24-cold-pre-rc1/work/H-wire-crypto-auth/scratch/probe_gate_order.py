import sys, copy, json
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth")
import hharness as H
cs = H.load_cases(["d20-ward-forbid-03-auth-challenge-refuse", "d20-ward-forbid-04-auth-upgrade-refuse", "d20-ward-forbid-05-owner-command-refuse"])
for cid, c in cs.items():
    print(cid, "baseline:", H.run(c), "expected:", H.expected(c))
    inp = c["inputs"]
    for k in ("auth_proof", "device_proof"):
        if k in inp:
            print("  ", k, "keys:", list(inp[k].keys()) if isinstance(inp[k], dict) else inp[k])
            c2 = copy.deepcopy(c); c2["inputs"][k] = {}
            print("   mut", k, "= {} ->", H.run(c2))
            c3 = copy.deepcopy(c); del c3["inputs"][k]
            try:
                print("   mut del", k, "->", H.run(c3))
            except Exception as e:
                print("   mut del", k, "-> EXC", type(e).__name__, e)
