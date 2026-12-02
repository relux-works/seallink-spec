#!/usr/bin/env python3
"""PoC: SPEC-06 §6.5 attended recovery ("start anew" + recovery entry + 7200 s boundary) does not
bound replay because seallink-invocation/1 lifetime (exp - iat) is unbounded; a consumed
single_use grant (on-chain branch-0 T_use + 0x11 still in place) is re-admitted as `ready_once`.

Steps (reference verifier, real Tier1Verifier/FencedJournal):
 1. single_use grant, invocation with exp = iat + 10 years (accepted: no lifetime bound anywhere).
 2. Journal J1: admit_and_reserve -> commit_result(executed) -> single_use_consumed recorded.
    Re-presenting the invocation returns the cached receipt; a fresh nonce -> INVOKE_REPLAY. (correct)
 3. J1 is LOST (JOURNAL_LOST). Operator performs §6.5 attended recovery "start anew":
    new journal J2, append `recovery{fenced_at=now}`, J2 is JOURNAL_FENCED until a `boundary`
    with header_time > fenced_at + 7200 is appended.
 4. After the boundary (now + 7300 s) the SAME invocation + SAME use_txid is ADMITted again
    (outcome=reserved => second execution of a single-use grant).
"""
import argparse
import copy
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402

GEN = rm.GENESIS_MAIN
H, kp = rm._h32, rm._kp
fx = rm._base_invocation_fixture()

# single_use grant (same construction as vector d8-r3-b2-single-use-unified-...)
su_iss_k, su_gr_k = kp("poc-su-iss"), kp("poc-su-gr")
su_pol = {"keys": {"grantee": su_gr_k["comp"], "issuer": su_iss_k["comp"]}, "kind": "branch", "template": "single_use_1_of_2"}
gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
gp["revocation"]["kind"] = "single_use"
gp["revocation"]["seal"]["script_policy"] = su_pol
g_env = sl.sign_envelope(gp, [fx["_keys"]["alice_gr"]["sk"]])
gid = sl.object_id(gp)
itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
prep = {"genesis": GEN, "grant_content_addr": sl.content_addr(g_env), "grant_id": gid, "type": "seallink-issuance/1"}
fx["chain"]["txs"][itx]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest(prep).hex(), 0x00).hex()
fx["bundle"]["grants"] = [g_env]

# long-lived invocation: exp = iat + 10 years
inv_p = copy.deepcopy(fx["invocation"]["payload"])
inv_p["proof_path"] = [{"grant_id": gid, "issuance_txid": itx}]
inv_p["exp"] = inv_p["iat"] + 10 * 365 * 86400
inv = sl.sign_envelope(inv_p, [fx["_keys"]["agent_req"]["sk"]])
inv_id = sl.object_id(inv_p)

# grantee T_use: branch 0 + OP_RETURN 0x11 committing content_addr(invocation)
use_tx = H("poc-su-use-tx")
fx["chain"]["txs"][gp["revocation"]["seal"]["txid"]]["outputs"]["0"] = {"script_pubkey_hex": rm._spk_hex(su_pol), "spent_by_txid": use_tx}
fx["chain"]["txs"][use_tx] = {
    "confirmed_height": 750006,
    "inputs": [sv.make_single_use_spend_input(gp["revocation"]["seal"], 0)],
    "opreturn_hex": sl.encode_opreturn(0x11, sl.content_addr(inv)).hex(),
    "outputs": {},
}
rm.normalize_chain_fixture(fx["chain"])

v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True)
scope = ("main", GEN)
ch = sv.ChainView(fx["chain"])
meta = {"folder": "Invoices"}

# ---- Journal J1: first (legitimate) execution ------------------------------------------
J1 = sv.FencedJournal(H("poc-rec-j1"), chain_scope=scope)
p1 = v.admit_and_reserve(inv, fx["bundle"], ch, J1, fx["executor_cfg"], use_txid=use_tx, actual_message_meta=meta)
print("J1 phase-1 (exp - iat = %d s)              ->" % (inv_p["exp"] - inv_p["iat"]), p1.verdict, p1.refusal_code, p1.outcome)
rcpt = sl.sign_envelope({
    "action": "mail/read", "executor_name": fx["executor_cfg"]["name"], "genesis": GEN, "grant_id": gid,
    "invocation_id": inv_id, "network": "main", "outcome": "executed", "recorded_at": fx["chain"]["now"],
    "result_sha256": H("poc-su-res"), "settlements": [], "tip_hash": fx["chain"]["tip_hash"],
    "tip_height": fx["chain"]["tip_height"], "type": "seallink-receipt/1",
}, [fx["_keys"]["host_rcpt"]["sk"]])
p2 = v.commit_result(rcpt, J1, fx["executor_cfg"], invocation_id=inv_id, grant_id=gid)
su_marked = any(e["kind"] == "settlement" and e["body"].get("single_use_consumed") for e in J1.entries)
print("J1 phase-2 executed, single_use_consumed     ->", p2.verdict, p2.refusal_code, su_marked)
r_again = v.admit_and_reserve(inv, fx["bundle"], ch, J1, fx["executor_cfg"], use_txid=use_tx, actual_message_meta=meta)
print("J1 same invocation again (expect cached)     ->", r_again.verdict, r_again.refusal_code, r_again.details.get("cached_receipt"))

# ---- J1 LOST -> §6.5 attended recovery "start anew" ------------------------------------
chain2 = copy.deepcopy(fx["chain"])
fenced_at = chain2["now"]
J2 = sv.FencedJournal(H("poc-rec-j2-new-epoch"), chain_scope=scope)
J2.append("recovery", {"fenced_at": fenced_at, "new_write_token": 2, "prev_write_token": 1})
print("J2 after recovery entry: check_continuity    ->", J2.check_continuity())
J2.append("boundary", {"block_hash": H("poc-boundary-blk"), "block_height": chain2["tip_height"], "header_time": fenced_at + 7201})
print("J2 after boundary(header_time=fenced_at+7201)->", J2.check_continuity())

# advance the decision clock past the 7200 s recovery wait (fresh tip)
dt = 7300
for k in ("now", "tip_header_time", "tip_first_sight", "tip_median_time_past"):
    chain2[k] = chain2[k] + dt
ch2 = sv.ChainView(chain2)
r_replay = v.admit_and_reserve(inv, fx["bundle"], ch2, J2, fx["executor_cfg"], use_txid=use_tx, actual_message_meta=meta)
print("J2 SAME single-use invocation at now+%ds   ->" % dt, r_replay.verdict, r_replay.refusal_code, r_replay.outcome)

if p1.verdict == "ADMIT" and p2.verdict == "ADMIT" and su_marked and r_replay.verdict == "ADMIT" and r_replay.outcome == "reserved":
    print("RESULT: CONFIRMED consumed single_use invocation is re-admitted (second execution) after §6.5 attended recovery; invocation lifetime is unbounded so the 7200 s wait bounds nothing")
else:
    print("RESULT: NOT CONFIRMED")
