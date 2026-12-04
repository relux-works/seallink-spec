#!/usr/bin/env python3
"""LOGS-01 PoC — a routine, owner-authored, backdated `0x0b(role="notary")` compromise break turns the HONEST
operator's own post-`h_c` SMT state record into a third-party `seallink-log-fraud/1` (Mode 3) that permanently
closes the whole log (`LOG_COMPROMISED`, 100% of acts — including every act anchored BEFORE `h_c`).

Timeline (one honest notary, one log, nothing malformed, no equivocation, no omission):
  749200  cp1  batches act B (old, untouched) and act A
  749300  cp2  heartbeat                      <- denial slot of A is "absent"
  749400  cp3  operator revokes A: rec = seallink-log-revocation/1 (state_seq 1) signed by link.notary = K1
  749450  name update: routine rotation link.notary K1 -> K2
  749500  name update carrying 0x0b(role="notary", compromised_policy=K1, h_c=749250)   (K1 leaked at ~749250)
  749600  cp4  operator continues under K2

SPEC-05 §4.1(4) promises objects anchored at h_anchor < h_c survive. The spine (cp2, cp3) is exempt from the role
break by design. But SPEC-05 §6 item 4 (Mode 3, absent-slot, delta == 1) treats `rec_b` whose signature check fails
`CRED_ISSUER_CLOSED` at EVERY height of the closed window [h_a, h_b] as *conclusive* fraud. After the break is
published, [h_a, h_b] = [749300, 749400] lies entirely at >= h_c, so ANY third party can close the log.
"""
from __future__ import annotations

import copy
import sys

sys.dont_write_bytecode = True
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import loglab
from loglab import Lab, finish, res_str


def main() -> None:
    repo = loglab.parse_repo_arg()
    lab = Lab(repo)
    iss = lab.issuer("kill", ("notary",))
    k1 = iss.role_kp["notary"]
    k2 = lab.kp("kill-role-notary-K2")
    log = lab.new_log(iss, "notary", "kill-L0", gen_height=749100)

    act_b = lab.notary_act(log, "kill-old-act-B")
    act_a = lab.notary_act(log, "kill-act-A")
    cp1 = log.checkpoint(749200, entries=[act_b["leaf"], act_a["leaf"]])
    cp2 = log.checkpoint(749300)
    rev = lab.revocation(log, act_a["dk"], state_seq=1)  # honest revocation signed by K1
    cp3 = log.checkpoint(749400, entries=[rev["leaf"]], set_kv={act_a["dk"]: rev["ca"]})

    # The third party's fraud proof uses ONLY public, honest on-chain material: cp2 (slot absent) -> cp3 (slot = rev).
    fraud = lab.fraud_base(log, "illegal_reversion")
    fraud.update({
        "cp_a": copy.deepcopy(cp2.env), "cp_a_txid": cp2.txid, "smt_proof_a": log.smt_proof(cp2, act_a["dk"]),
        "cp_b": copy.deepcopy(cp3.env), "cp_b_txid": cp3.txid, "smt_proof_b": log.smt_proof(cp3, act_a["dk"]),
        "rec_b": copy.deepcopy(rev["env"]),
    })
    assert fraud["smt_proof_a"]["state"] == "absent" and fraud["smt_proof_b"]["state"] == "included"

    v = lab.verifier()

    # ---- (1) BEFORE the break is published: the proof is (correctly) not fraud --------------------------------
    j_pre = lab.journal("pre")
    ch_pre = lab.chain(upto_height=749420)
    r_pre = v.verify_log_fraud(copy.deepcopy(fraud), ch_pre, journal=j_pre)
    print(f"[1] tip=749420 (no 0x0b yet)  verify_log_fraud(Mode 3 absent-slot, honest rec)  -> {res_str(r_pre)}  closures={len(j_pre.closures)}")

    # ---- owner reacts to the K1 leak exactly as SPEC-05 §4.1(4) prescribes -------------------------------------
    lab.name_update(iss, 749450, link={"notary": k2["xonly"]}, tag="rotate-K2")
    lab.publish_role_break(iss, "notary", {"m": 1, "pks": [k1["xonly"]]}, h_c=749250, confirm_h=749500)
    log.role_kp = k2
    cp4 = log.checkpoint(749600)

    ch = lab.chain()
    j = lab.journal("post")

    # ---- (2) the spec's promise: act B (anchored 749200 < h_c) still verifies after the break ------------------
    ctx_b = lab.item_log_ctx(log, act_b, cp1, log, cp4)
    r_b0 = v.verify_notary_act(copy.deepcopy(act_b["env"]), None, ch, log_ctx=ctx_b, journal=j)
    print(f"[2] tip=750010 (0x0b(notary, K1, h_c=749250) confirmed @749500)  old act B (h_anchor=749200 < h_c) -> {res_str(r_b0)}")
    r_cp = v.verify_log_checkpoint(copy.deepcopy(cp3.env), cp3.txid, ch, is_head=False)
    print(f"    spine checkpoint cp3 (h=749400 >= h_c, signed K1) -> {res_str(r_cp)}   (spine is exempt from the role break)")

    # ---- (3) ANY third party now replays the very same proof ---------------------------------------------------
    n_cl = len(j.closures)
    r_post = v.verify_log_fraud(copy.deepcopy(fraud), ch, journal=j)
    print(f"[3] same fraud proof after the break -> {res_str(r_post)}  details={ {k: r_post.details.get(k) for k in ('fraud_proven', 'closure_cause', 'fraud_mode')} }  new closures={len(j.closures) - n_cl}")

    # ---- (4) consequence: the whole log is dead, including pre-h_c history --------------------------------------
    r_b1 = v.verify_notary_act(copy.deepcopy(act_b["env"]), None, ch, log_ctx=lab.item_log_ctx(log, act_b, cp1, log, cp4), journal=j)
    print(f"[4] old act B again (same verifier, after the third-party proof) -> {res_str(r_b1)}")
    r_h = v.verify_log_checkpoint(copy.deepcopy(cp4.env), cp4.txid, ch, journal=j)
    print(f"    current head cp4 (signed by the NEW key K2) -> {res_str(r_h)}")

    ok = (
        r_pre.verdict == "REFUSE" and r_pre.refusal_code == "CHAIN_FRAME_INVALID" and len(j_pre.closures) == 0
        and r_b0.verdict == "ADMIT"
        and r_post.verdict == "ADMIT" and r_post.details.get("closure_cause") == "LOG_COMPROMISED"
        and r_b1.verdict == "REFUSE" and r_b1.refusal_code == "LOG_COMPROMISED"
        and r_h.verdict == "REFUSE" and r_h.refusal_code == "LOG_COMPROMISED"
    )
    finish(
        ok,
        "after an honest backdated 0x0b(role) break, a third party closes the honest log (LOG_COMPROMISED) with a Mode 3 proof built "
        "from the operator's own honest pre-publication revocation; pre-h_c acts die too."
        if ok else
        "the reference did not close the honest log in this scenario (see lines above).",
    )


if __name__ == "__main__":
    main()
