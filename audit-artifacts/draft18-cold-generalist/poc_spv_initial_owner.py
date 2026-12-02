#!/usr/bin/env python3
"""PoC (F-1): Tier-2 Page-1 `expected_owner_policy` means the REGISTRATION-TIME owner, Tier-1 `expected_owner_policy`
means the owner AT THE EVALUATED HEIGHT.  After any supported cold rotation / transfer the same NamePin yields
opposite verdicts in Tier-1 and Tier-2 on the SAME chain, and the closed page schema cannot carry the initial policy.

Data: the REAL nc28.0 regtest fixture conformance/traces-regtest/trace-07-tier2-spv-fixture.json
(id/t7-notary-1: FIRSTUPDATE(key K) -> UPDATE(K) -> K->2-of-2 P2WSH rotation -> 2-of-2 self-update).
The live trace signs every post-rotation 0x14 checkpoint with issuer NamePin.owner_policy = 2-of-2 (not_role_pin_v2,
run_traces_regtest.py:3782/3788), i.e. the policy a Tier-2 gatekeeper actually receives on the wire.
"""
import argparse
import copy
import json
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

fx = json.load(open(a.repo + "/conformance/traces-regtest/trace-07-tier2-spv-fixture.json"))
K = fx["expected_initial_owner_policy"]      # registration-time owner (P2WPKH)
M = fx["expected_final_owner_policy"]        # current owner after cold rotation (P2WSH 2-of-2)
page = fx["full_page"]
tc = fx["trusted_checkpoint"]
NAME = page["name"]
REG = page["registration"]

v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=fx["genesis"], enforce_schemas=True,
                     require_jsonschema=True, enabled_modules=["core", "artifact-notarization"])

def t2(pg, pol, **kw):
    r = v.verify_tier2_name_history_page(pg, pol, trusted_checkpoint=tc, **kw)
    return r.verdict, r.refusal_code, (r.details or {})

print("=== Tier-2 (PROFILE-artifact-v1 §3) on the real nc28.0 page ===")
vd, rc, det = t2(page, K)
print(f"[T2] expected_owner_policy = initial K (P2WPKH)    -> {vd} {rc}; final_owner_policy.kind = {det.get('final_owner_policy', {}).get('kind')}")
t2_initial = (vd, rc)
vd, rc, _ = t2(page, M)
print(f"[T2] expected_owner_policy = current M (2-of-2)     -> {vd} {rc}")
t2_current = (vd, rc)

# Can the presenter carry the registration-time policy on Page 1?  (a) cursor_owner_policy is forbidden on Page 1,
# (b) any new member is rejected by the closed schema (additionalProperties: false).
pg_a = copy.deepcopy(page)
pg_a.update({"cursor_owner_policy": K, "cursor_txid": REG["txid"], "cursor_vout": REG["vout"], "cursor_height": 651})
vd, rc, _ = t2(pg_a, M)
print(f"[T2] Page 1 + cursor_owner_policy=K (to convey the initial owner)  -> {vd} {rc}")
pg_b = copy.deepcopy(page)
pg_b["initial_owner_policy"] = K
vd, rc, _ = t2(pg_b, M)
print(f"[T2] Page 1 + new member initial_owner_policy=K                    -> {vd} {rc}")
carry_blocked = (rc in ("TICKET_PROOF_INVALID", "WIRE_MEMBER"))

# ---- Tier-1 mirror of the SAME four confirmed name operations (SPEC-02 §2.2 ChainViewLineage) ----
def wit_policy(w):
    if len(w) == 2:
        return {"kind": "key", "pk": w[1].hex()}
    return sl.parse_p2wsh_multisig_script(w[-1])

hdr_hash = {h["height"]: sl.dsha256(bytes.fromhex(h["header_hex"]))[::-1].hex() for h in page["headers"]}
owners = [K, K, M, M]
updates = []
prev = None
for i, u in enumerate(page["updates"]):
    tx = sl.parse_raw_tx(bytes.fromhex(u["tx_hex"]))
    n_out = next(o for o in tx["vout"] if o["script_pubkey"][:1] in (b"\x52", b"\x53"))
    rec = {
        "txid": tx["txid"], "vout": n_out["n"], "op": "NAME_FIRSTUPDATE" if i == 0 else "NAME_UPDATE",
        "confirmed_height": u["block_height"], "block_hash": u["block_hash"], "block_time": 1796205200 + i,
        "output_script_hex": n_out["script_pubkey"].hex(), "owner_policy": owners[i],
    }
    if i == 0:
        rec["firstupdate_self_funded"] = False   # registrar-funded (fixture expected_owner_authored[0] == false)
    else:
        vin = next(x for x in tx["vin"] if (x["prev_txid"], x["prev_vout"]) == (prev["txid"], prev["vout"]))
        sigs = [w for w in vin["witness"][:-1] if w]
        rec["prev_input"] = {"txid": prev["txid"], "vout": prev["vout"],
                             "sighash_bytes": [s[-1] for s in sigs], "witness_policy": wit_policy(vin["witness"])}
    updates.append(rec)
    prev = rec
tip_h = page["headers"][-1]["height"]
chain = {
    "network": "regtest", "genesis": fx["genesis"], "tip_height": tip_h, "tip_hash": hdr_hash[tip_h],
    "blocks": {bh: h for h, bh in hdr_hash.items()},
    "names": {NAME: {"registration": REG, "history_truncated": False, "updates": updates}},
}
cv = sv.ChainView(chain)
print("\n=== Tier-1 (SPEC-02 §3.3 resolve_name) on the same lineage ===")
for lbl, pol in (("current M (2-of-2)", M), ("initial K (P2WPKH)", K)):
    nrec, err = v.resolve_name(NAME, cv, expected_owner_policy=pol, expected_registration=REG, require_writer=True, require_history=True)
    print(f"[T1] expected_owner_policy = {lbl:18s} -> {'ADMIT' if err is None else 'REFUSE'} {err}")
t1_cur = v.resolve_name(NAME, cv, expected_owner_policy=M, expected_registration=REG)[1]
t1_ini = v.resolve_name(NAME, cv, expected_owner_policy=K, expected_registration=REG)[1]

split = (t2_initial[0] == "ADMIT" and t2_current == ("REFUSE", "TICKET_PROOF_INVALID")
         and t1_cur is None and t1_ini == "NAME_OWNER_MISMATCH" and carry_blocked)
print("\nPin M (what every post-rotation SealLink object carries): Tier-1 ADMIT vs Tier-2 REFUSE;"
      " pin K: Tier-1 REFUSE vs Tier-2 ADMIT.")
print("RESULT: CONFIRMED Tier-1/Tier-2 split on the same nc28.0 chain: Page-1 expected_owner_policy must be the "
      "registration-time owner, which no NamePin/wire field supplies" if split else "RESULT: NOT CONFIRMED")
