import sys, json, copy
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth")
import hharness as H
ids = ["d13-c2-auth-proof-spent-seal-refuse", "branch-oc-level-exceeds-ceiling", "d15-hw-auth-upgrade-fido2-uv-unmet-refuse", "d15-hw-auth-challenge-fido2-uv-unmet-refuse"]
cs = H.load_cases(ids)
c = cs["d13-c2-auth-proof-spent-seal-refuse"]
ch = c["inputs"]["chain"]
print("chain keys:", sorted(ch.keys()))
for k in ("utxos", "spent", "spends", "spent_outpoints", "seals", "txindex"):
    if k in ch:
        print(k, json.dumps(ch[k])[:600])
ent = c["inputs"]["auth_proof"]["entry"]
print("auth entry seal:", ent.get("seal"))
for cid in ids[1:]:
    cc = cs[cid]
    print(cid, H.run(cc), H.expected(cc))
    inp = cc["inputs"]
    pf = inp.get("device_proof") or inp.get("auth_proof")
    print("   entry:", {k: v for k, v in pf["entry"].items() if k in ("seal", "ceiling", "presence", "alg")})
    chx = inp["chain"]
    print("   chain utxos keys sample:", list((chx.get("utxos") or {}).keys())[:3] if isinstance(chx.get("utxos"), dict) else type(chx.get("utxos")))
