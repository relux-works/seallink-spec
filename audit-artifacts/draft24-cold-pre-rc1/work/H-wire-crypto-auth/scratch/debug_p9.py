import sys, copy, json
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth")
import hharness as H
sl, sv = H.sl, H.sv
c = H.load_cases(["d19-mc1-wire-auth-challenge-fido2-core-only"])["d19-mc1-wire-auth-challenge-fido2-core-only"]
ob = c["inputs"]["object"]
print(json.dumps(ob["payload"])[:600]); print(json.dumps(ob["signatures"]["policy"]))
bad = "02" + "00" * 31 + "05"
ob2 = copy.deepcopy(ob); ob2["payload"]["auth_pubkey"] = bad; ob2["signatures"]["policy"]["pks"] = [bad]; ob2["signatures"]["sigs"][0]["pk"] = bad
import jsonschema
reg = sv.registered_types()
sch = reg["seallink-auth-challenge/1"]["schema"]
print("schema ptr", sch)
err = sv.validate_against_schema(sch, ob2, require_jsonschema=True)
print("schema result:", err)
ob3 = copy.deepcopy(ob); ob3["payload"]["auth_pubkey"] = bad
print("only payload key changed:", sv.validate_against_schema(sch, ob3, require_jsonschema=True))
ob4 = copy.deepcopy(ob); ob4["signatures"]["policy"]["pks"] = [bad]
print("only policy pk changed:", sv.validate_against_schema(sch, ob4, require_jsonschema=True))
ob5 = copy.deepcopy(ob); ob5["signatures"]["sigs"][0]["pk"] = bad
print("only sig pk changed:", sv.validate_against_schema(sch, ob5, require_jsonschema=True))
