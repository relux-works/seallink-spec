import sys, json
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth")
import hharness as H
cs = H.load_cases(["d13-c2-auth-proof-spent-seal-refuse", "branch-oc-level-exceeds-ceiling"])
for cid, c in cs.items():
    inp = c["inputs"]
    pf = inp.get("auth_proof") or inp.get("device_proof")
    st = pf["entry"]["seal"]["txid"]
    tx = inp["chain"]["txs"].get(st)
    print(cid, "seal tx:", json.dumps(tx)[:900])
