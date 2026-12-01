#!/usr/bin/env python3
"""PoC (sub-audit A, re-verified by the lead auditor): vector `d14-h05-journaled-guardian-slot-reappointment-admit` (security-conformance.json) anchors its Stage-2
0x0e GUARDIAN_ACTIVATION frame with content_addr(seallink-guardian/1), but SPEC-04:123 and
registry/opreturn-actions.json:202 define the 0x0e commitment as id(seallink-guardian/1) = SHA256(JCS(payload)).
Consequence: the advertised "0x0d -> 0x0e -> active re-appointment" never happens (prose AND reference code
burn the slot); the case still expects ADMIT_WARD, so it tests nothing. Prose side: stdlib only."""
import hashlib, json, sys
ROOT = str(__import__("pathlib").Path(__file__).resolve().parents[2])
def jcs(v):
    if isinstance(v, dict):
        return "{" + ",".join(json.dumps(k) + ":" + jcs(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    if isinstance(v, list): return "[" + ",".join(jcs(x) for x in v) + "]"
    return json.dumps(v, ensure_ascii=False)
h = lambda o: hashlib.sha256(jcs(o).encode()).hexdigest()
case = next(c for c in json.load(open(f"{ROOT}/vectors/security-conformance.json"))["cases"]
            if c["id"] == "d14-h05-journaled-guardian-slot-reappointment-admit")
step = case["inputs"]["steps"][4]
appt = step["origin_bundle"]["guardian_records"][1]
assert appt["payload"]["activation_mode"] == "appointed"
gid, gca = h(appt["payload"]), h(appt)
print("note:", case["note"]); print("expected:", case["expected_verdict"], "| step4 want:", step["want_verdict"])
print("id(appointed guardian/1)          =", gid, "  <- required by SPEC-04/registry for 0x0e")
print("content_addr(appointed guardian/1) =", gca)
for txid, tx in step["chain"]["txs"].items():
    s = tx.get("opreturn_hex", "")
    if s[12:14] in ("0d", "0e"):
        print(f"0x{s[12:14]} frame in tx {txid[:16]}.. commits {s[18:82]}",
              "(= content_addr)" if s[18:82] == gca else "(= id)" if s[18:82] == gid else "")
if True:  # show what the reference verifier derives for slot 1
    sys.path.insert(0, f"{ROOT}/tools"); import seallink_verifier as sv
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=case["inputs"]["trusted_origin_issuer_pins"], require_jsonschema=False)
    j = sv.FencedJournal.from_dict(case["inputs"]["journal"], default_chain_scope=(v.pinned_network, v.pinned_genesis))
    st, err = v.verify_origin_and_status(step["origin_bundle"], sv.ChainView(step["chain"]), journal=j)
    print("reference verifier: err =", err, "| capacity =", st["capacity"], "| slot 1 state =", (st["slots"].get(1) or st["slots"].get("1"))["state"])

_f0e = [tx.get("opreturn_hex", "")[18:82] for tx in step["chain"]["txs"].values() if tx.get("opreturn_hex", "")[12:14] == "0e"]
_slot = (st["slots"].get(1) or st["slots"].get("1"))["state"]
if _f0e and _f0e[0] == gca != gid and _slot != "active" and str(step["want_verdict"]).startswith("ADMIT"):
    print("\nCONFIRMED: vector claims re-appointment succeeds, but its 0x0e commits content_addr (not id); slot is", _slot, "and the case still passes.")
    sys.exit(1)
print("not reproduced")
