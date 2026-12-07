import sys, json
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth")
import hharness as H
c = H.load_cases(["d13-c2-auth-proof-spent-seal-refuse"])["d13-c2-auth-proof-spent-seal-refuse"]
txs = c["inputs"]["chain"]["txs"]
sp = txs.get("7c48c27085b7f29e86d9ca667124646f8d71bb483cef2c509599b791ae70df09")
print("spending tx:", json.dumps(sp)[:1200])
