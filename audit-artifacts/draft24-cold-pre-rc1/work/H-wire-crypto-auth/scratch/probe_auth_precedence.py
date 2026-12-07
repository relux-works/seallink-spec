import sys, json, copy
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth")
import hharness as H
sl, sv = H.sl, H.sv
ids = ["branch-oc-level-exceeds-ceiling", "d15-hw-auth-upgrade-fido2-uv-unmet-refuse", "d15-hw-auth-challenge-fido2-uv-unmet-refuse",
       "d13-c2-auth-proof-spent-seal-refuse", "d7-obj-auth-upgrade-wrong-provisional-key-refuse", "d23-fix14-m21-policy-apply-wrong-statement-kind-refuse"]
cs = H.load_cases(ids)
spend_tpl = cs["d13-c2-auth-proof-spent-seal-refuse"]["inputs"]["chain"]["txs"]["7c48c27085b7f29e86d9ca667124646f8d71bb483cef2c509599b791ae70df09"]
def spend_seal(case, proof_key):
    inp = case["inputs"]; seal = inp[proof_key]["entry"]["seal"]
    txs = inp["chain"]["txs"]
    sp_txid = sl.sha256(("spend:" + seal["txid"]).encode()).hex()
    sp = copy.deepcopy(spend_tpl); sp["inputs"][0]["prev_txid"] = seal["txid"]; sp["inputs"][0]["prev_vout"] = seal["vout"]
    sp["inputs"][0]["prevout_script_pubkey_hex"] = txs[seal["txid"]]["outputs"][str(seal["vout"])]["script_pubkey_hex"]
    tip = inp["chain"]["tip_height"]; sp["confirmed_height"] = tip
    sp["block_hash"] = inp["chain"]["tip_hash"]; sp["block_time"] = inp["chain"].get("tip_header_time", sp["block_time"])
    txs[sp_txid] = sp
    txs[seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"] = sp_txid
for cid in ids:
    print(cid, "baseline:", H.run(cs[cid]), "expected:", H.expected(cs[cid]))
# A5 owner-command: ceiling failure + spent device seal
c = copy.deepcopy(cs["branch-oc-level-exceeds-ceiling"]); spend_seal(c, "device_proof")
print("A5 oc ceiling-fail + spent seal ->", H.run(c), "| text/RUNNERS:177 -> DEVICE_UNAUTHORIZED (seal only post-auth)")
# A6 auth-upgrade: UV unmet + spent auth seal
c = copy.deepcopy(cs["d15-hw-auth-upgrade-fido2-uv-unmet-refuse"]); spend_seal(c, "auth_proof")
print("A6 au UV-unmet + spent seal ->", H.run(c), "| text SPEC-03 §5 item 2/4 -> WIRE_SIGNATURE (seal strictly after auth)")
# A7 auth-challenge: UV unmet + spent auth seal (sibling)
c = copy.deepcopy(cs["d15-hw-auth-challenge-fido2-uv-unmet-refuse"]); spend_seal(c, "auth_proof")
print("A7 ac UV-unmet + spent seal ->", H.run(c), "| text -> WIRE_SIGNATURE")
# A10 auth-upgrade: wrong provisional key + expired
c = copy.deepcopy(cs["d7-obj-auth-upgrade-wrong-provisional-key-refuse"])
ch = c["inputs"]["chain"]; up = c["inputs"]["upgrade"]["payload"]
print("   au payload issued/expires:", up["issued_at"], up["expires_at"], "chain now", ch["now"])
ch["now"] = up["expires_at"] + 5
if ch.get("clock_watermark", 0) > ch["now"]: ch["clock_watermark"] = ch["now"]
print("A10 au wrong-provisional-key + expired ->", H.run(c), "| RUNNERS:176 order -> AUTH_CHALLENGE_EXPIRED before key auth")
