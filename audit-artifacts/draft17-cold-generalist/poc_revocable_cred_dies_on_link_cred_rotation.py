#!/usr/bin/env python3
"""PoC (companion to poc_revocable_lifecycle_untested.py): semantics the suite never pins.
(1) The reference verifier DOES admit a valid revocable credential (derived from vector
    d7-obj-credential-withdrawal-0x0a-refuse by simply removing the seal spend) -> a ready-made
    missing positive vector.
(2) A routine, owner-authored rotation of the issuer's link.cred (no compromise, no 0x0b, seal
    unspent) silently invalidates every outstanding `revocable` credential, because SPEC-05 §4.1
    verifies revocable issuers "current at tip".  SPEC-03 §1.2 "Per-role history isolation" only
    promises survival for eternal credentials; nothing warns that cred-key rotation == mass
    revocation, and no vector exercises it either way.
Run: python3 audit-artifacts/draft17-cold-generalist/poc_revocable_cred_dies_on_link_cred_rotation.py
"""
import copy, hashlib, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl            # noqa: E402

cases = json.loads((ROOT / "vectors/security-conformance.json").read_text())["cases"]
c = copy.deepcopy(next(x for x in cases if x["id"] == "d7-obj-credential-withdrawal-0x0a-refuse"))
cr = c["inputs"]["credential"]["payload"]
seal = cr["revocation_seal"]
c["inputs"]["chain"]["txs"][seal["txid"]]["outputs"][str(seal["vout"])].pop("spent_by_txid")
c["inputs"].pop("withdrawal_doc")
c["inputs"]["enabled_modules"] = ["core"]
ok_case = copy.deepcopy(c)
r1 = bss.execute_security_case(ok_case, require_jsonschema=True)
print("valid unspent revocable credential            ->", r1)

# Append an owner-authored SIGHASH_ALL self-update at h=750000 rotating link.cred to a new key.
iss = cr["issuer"]["name"]
nm = c["inputs"]["chain"]["names"][iss]
last = nm["updates"][-1]
new_cred = sl.xonly_pubkey(hashlib.sha256(b"rotated-cred-key").digest())
assert sl.is_valid_xonly_pubkey(new_cred)
new_val = sl.jcs_encode({"link": {"cred": new_cred}})
trailing = sl.parse_name_output(bytes.fromhex(last["output_script_hex"]))["trailing_spk"] \
    if "trailing_spk" in sl.parse_name_output(bytes.fromhex(last["output_script_hex"])) else bytes.fromhex(last["output_script_hex"])[-22:]
out_script = sl.encode_name_output("NAME_UPDATE", trailing, name=iss.encode(), value=new_val).hex()
blk = hashlib.sha256(b"poc-rot-block").hexdigest()
txid = hashlib.sha256(b"poc-rot-tx").hexdigest()
rot = {"block_hash": blk, "block_time": 1795220000, "confirmed_height": 750000, "op": "NAME_UPDATE",
       "output_script_hex": out_script, "owner_policy": last["owner_policy"], "txid": txid, "vout": 0,
       "prev_input": {"sighash_bytes": [1], "txid": last["txid"], "vout": last["vout"], "witness_policy": last["owner_policy"]}}
nm["updates"].append(rot)
c["inputs"]["chain"]["blocks"][blk] = 750000
r2 = bss.execute_security_case(c, require_jsonschema=True)
print("same credential after routine link.cred rotation ->", r2)
# Control: the SAME chain (with the rotation) still admits an ETERNAL credential from the same issuer,
# proving the injected update is well-formed and the refusal is specific to revocable "at tip" semantics.
ctl = next(x for x in cases if x["id"] == "d7-d6-credential-subject-origin-mode-admit")
ctl = copy.deepcopy(ctl); ctl["inputs"]["enabled_modules"] = ["core"]
assert ctl["inputs"]["credential"]["payload"]["issuer"]["name"] == iss
ctl["inputs"]["chain"]["names"][iss]["updates"].append(copy.deepcopy(rot))
ctl["inputs"]["chain"]["blocks"][blk] = 750000
r3 = bss.execute_security_case(ctl, require_jsonschema=True)
print("control: eternal credential, same issuer, same rotation ->", r3)
if r1 == ("ADMIT", None) and r2[0] == "REFUSE" and r3 == ("ADMIT", None):
    print("\nCONFIRMED: reference admits valid revocable creds, and a routine cred-key rotation revokes them all; neither is in any vector.")
    sys.exit(1)
print("not reproduced")
