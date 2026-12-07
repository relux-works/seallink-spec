import sys, copy, json
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth")
import hharness as H
sl, sv = H.sl, H.sv
cid = "d23-fix14-m21-policy-apply-wrong-statement-kind-refuse"
c = H.load_cases([cid])[cid]
ps = c["inputs"]["paired_statement"]
print("paired kind:", ps["payload"]["statement_kind"], "issuer:", ps["payload"]["issuer"]["name"], "trust_root:", c["inputs"]["trust_root_pin"]["name"])
print("subject:", json.dumps(ps["payload"]["subject"])[:300])
print("baseline:", H.run(c), H.expected(c))
# A8: issuer mismatch + wrong kind (+ wrong host) -> text order (1) NAME_OWNER_MISMATCH
c2 = copy.deepcopy(c); p2 = c2["inputs"]["paired_statement"]["payload"]
p2["issuer"] = copy.deepcopy(p2["issuer"]); p2["issuer"]["name"] = "id/someone-else"
c2["inputs"]["paired_statement"] = sl.sign_envelope(p2, [sl.deterministic_privkey("h-a8")])
print("A8 issuer-mismatch + wrong-kind ->", H.run(c2), "| SPEC-03:193 order (1) -> NAME_OWNER_MISMATCH")
