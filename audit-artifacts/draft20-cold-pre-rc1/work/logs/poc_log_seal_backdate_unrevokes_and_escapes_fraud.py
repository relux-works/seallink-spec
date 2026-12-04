#!/usr/bin/env python3
"""LOGS-02 PoC — a backdated owner-authored `0x0b(role="log_seal", h_c)` freeze is an unbounded, unprovable rollback
of the denial state, usable with ONLY the cold `name_owner` key (no `link.<role>` key, no log-seal key):

  Part A (revocation bypass): an act revoked in a confirmed checkpoint at height >= h_c becomes ADMIT again, for a
          cold verifier AND for a stateful verifier that had already persisted the revoking head, with
          `allow_reinstatement = False` and with `heartbeat_max_blocks` set (the frozen head is exempt forever).
  Part B (fraud escape): a genuine, provable Mode 3 (3a) deletion fraud stops being provable (`CRED_ISSUER_CLOSED`,
          zero closures) once the operator backdates a freeze to the fraudulent checkpoint's height; verifiers that
          saw the proof first keep the log closed, verifiers that see the freeze first never close it.

Timeline:
  749200 cp1  act A batched            749300 cp2  heartbeat
  749400 cp3  A revoked (state_seq 1)  749500 cp4  heartbeat
  749600 cp5  [Part B only] operator DELETES the revocation leaf (illegal reversion to "absent")
  749700      owner publishes 0x0b(role="log_seal", h_c = X)   (A: X = 749350;  B: X = 749600)
"""
from __future__ import annotations

import copy
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import loglab
from loglab import Lab, finish, res_str


def build(repo: str, label: str, *, with_fraud_cp5: bool):
    lab = Lab(repo)
    iss = lab.issuer(label, ("notary",))
    log = lab.new_log(iss, "notary", f"{label}-L0", gen_height=749100)
    act = lab.notary_act(log, f"{label}-act-A")
    cp1 = log.checkpoint(749200, entries=[act["leaf"]])
    cp2 = log.checkpoint(749300)
    rev = lab.revocation(log, act["dk"], state_seq=1)
    cp3 = log.checkpoint(749400, entries=[rev["leaf"]], set_kv={act["dk"]: rev["ca"]})
    cp4 = log.checkpoint(749500)
    cp5 = None
    if with_fraud_cp5:
        log.kv.pop(act["dk"])  # dishonest operator silently drops the revocation leaf
        cp5 = log.checkpoint(749600)
    return lab, iss, log, act, rev, (cp1, cp2, cp3, cp4, cp5)


def part_a(repo: str) -> bool:
    print("== Part A: revocation bypass by backdated log_seal freeze (cold owner key only) ==")
    lab, iss, log, act, rev, (cp1, cp2, cp3, cp4, _) = build(repo, "unrev", with_fraud_cp5=False)
    v = lab.verifier()

    # stateful verifier observes the honest log up to cp4 and refuses the revoked act
    j = lab.journal("unrev")
    ch_pre = lab.chain(upto_height=749650)
    r0 = v.verify_notary_act(copy.deepcopy(act["env"]), None, ch_pre, journal=j, allow_reinstatement=False, heartbeat_max_blocks=200,
                             log_ctx=lab.item_log_ctx(log, act, cp1, log, cp4, state_record=rev["env"]))
    print(f"[A1] tip=749650, head cp4: revoked act A, allow_reinstatement=False -> {res_str(r0)}   (journal head seq={j.log_heads[log.log_id]['max_seq']})")
    r0b = v.verify_notary_act(copy.deepcopy(act["env"]), None, ch_pre, allow_reinstatement=False,
                              log_ctx=lab.item_log_ctx(log, act, cp1, log, cp2))
    print(f"[A2] tip=749650, presenter offers the stale pre-revocation head cp2 (cold verifier) -> {res_str(r0b)}   (stale head is refused, as designed)")

    # owner key (and nothing else) backdates a freeze to just before the revocation
    lab.publish_log_seal_freeze(iss, h_c=749350, confirm_h=749700)
    ch = lab.chain()
    ctx_roll = lab.item_log_ctx(log, act, cp1, log, cp2)
    r_cold = v.verify_notary_act(copy.deepcopy(act["env"]), None, ch, allow_reinstatement=False, heartbeat_max_blocks=6, log_ctx=copy.deepcopy(ctx_roll))
    print(f"[A3] tip=750010 after 0x0b(log_seal, h_c=749350) @749700: same act, head cp2, COLD verifier, allow_reinstatement=False, heartbeat_max_blocks=6 -> {res_str(r_cold)}")
    r_warm = v.verify_notary_act(copy.deepcopy(act["env"]), None, ch, journal=j, allow_reinstatement=False, heartbeat_max_blocks=6, log_ctx=copy.deepcopy(ctx_roll))
    print(f"[A4] same, STATEFUL verifier whose journal already holds the revoking lineage (max_seq=4) -> {res_str(r_warm)}")
    r_new = v.verify_notary_act(copy.deepcopy(act["env"]), None, ch, allow_reinstatement=False,
                                log_ctx=lab.item_log_ctx(log, act, cp1, log, cp4, state_record=rev["env"]))
    print(f"[A5] presenting the real last head cp4 (h=749500 >= h_c) -> {res_str(r_new)}")
    return (
        r0.verdict == "REFUSE" and r0.refusal_code == "LOG_ENTRY_REVOKED"
        and r0b.verdict == "REFUSE"
        and r_cold.verdict == "ADMIT" and r_warm.verdict == "ADMIT"
    )


def part_b(repo: str) -> bool:
    print("== Part B: genuine deletion fraud escapes proof after a backdated freeze ==")
    lab, iss, log, act, rev, (cp1, cp2, cp3, cp4, cp5) = build(repo, "esc", with_fraud_cp5=True)
    v = lab.verifier()
    fraud = lab.fraud_base(log, "illegal_reversion")
    fraud.update({
        "cp_a": copy.deepcopy(cp4.env), "cp_a_txid": cp4.txid, "smt_proof_a": log.smt_proof(cp4, act["dk"]), "rec_a": copy.deepcopy(rev["env"]),
        "cp_b": copy.deepcopy(cp5.env), "cp_b_txid": cp5.txid, "smt_proof_b": log.smt_proof(cp5, act["dk"]),
    })
    ch_pre = lab.chain(upto_height=749650)
    j1 = lab.journal("esc-early")
    r_admit = v.verify_notary_act(copy.deepcopy(act["env"]), None, ch_pre, allow_reinstatement=False, log_ctx=lab.item_log_ctx(log, act, cp1, log, cp5))
    print(f"[B1] tip=749650: revoked act A against fraudulent head cp5 (leaf deleted) -> {res_str(r_admit)}   (the fraud pays off for cold verifiers)")
    r_f1 = v.verify_log_fraud(copy.deepcopy(fraud), ch_pre, journal=j1)
    print(f"[B2] verifier V1 receives the Mode 3 (3a) proof before the freeze -> {res_str(r_f1)} closure={r_f1.details.get('closure_cause')} closures={len(j1.closures)}")

    lab.publish_log_seal_freeze(iss, h_c=749600, confirm_h=749700)
    ch = lab.chain()
    j2 = lab.journal("esc-late")
    r_f2 = v.verify_log_fraud(copy.deepcopy(fraud), ch, journal=j2)
    print(f"[B3] verifier V2 receives the SAME proof after 0x0b(log_seal, h_c=749600) @749700 -> {res_str(r_f2)} closures={len(j2.closures)} of cause LOG_COMPROMISED={sum(1 for c in j2.closures.values() if c.get('cause') == 'LOG_COMPROMISED') if isinstance(j2.closures, dict) else 'n/a'}")
    act_ctx = lab.item_log_ctx(log, act, cp1, log, cp2)
    other = lab.item_log_ctx(log, act, cp1, log, cp4, state_record=rev["env"])
    r_v1 = v.verify_log_checkpoint(copy.deepcopy(cp4.env), cp4.txid, ch, journal=j1)
    r_v2 = v.verify_log_checkpoint(copy.deepcopy(cp4.env), cp4.txid, ch, journal=j2)
    print(f"[B4] frozen head cp4 on V1 (saw proof first) -> {res_str(r_v1)} ; on V2 (saw freeze first) -> {res_str(r_v2)}   (permanent split between conformant verifiers)")
    _ = (act_ctx, other)
    lc_closures_v2 = [c for c in (j2.closures.values() if isinstance(j2.closures, dict) else j2.closures) if isinstance(c, dict) and c.get("cause") == "LOG_COMPROMISED"]
    return (
        r_admit.verdict == "ADMIT"
        and r_f1.verdict == "ADMIT" and r_f1.details.get("closure_cause") == "LOG_COMPROMISED"
        and r_f2.verdict == "REFUSE" and r_f2.refusal_code == "CRED_ISSUER_CLOSED" and not lc_closures_v2
        and r_v1.verdict == "REFUSE" and r_v1.refusal_code == "LOG_COMPROMISED"
        and r_v2.verdict == "ADMIT"
    )


def main() -> None:
    repo = loglab.parse_repo_arg()
    a = part_a(repo)
    b = part_b(repo)
    print(f"Part A reproduced: {a} ; Part B reproduced: {b}")
    finish(
        a and b,
        "a backdated 0x0b(log_seal) freeze (cold owner key only) re-admits a revoked act (cold and stateful, allow_reinstatement=False, heartbeat exempt) "
        "and makes a genuine Mode 3 deletion fraud unprovable (CRED_ISSUER_CLOSED, zero closures), splitting verifiers by arrival order."
        if (a and b) else "one of the two parts did not reproduce (see lines above).",
    )


if __name__ == "__main__":
    main()
