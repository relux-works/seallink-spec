#!/usr/bin/env python3
"""LOGS-03 PoC — the mandatory stateful catch-up proof (`head_inclusion_proof` / `reorg_prev_*`, SPEC-05 §6 item 2,
"Mandatory 4-site stateful jump & catch-up rule", D20-DEC-9) is keyed to the verifier's PRIVATE journal state
(`ex_head.max_seq`), which no presenter can know and which no normative message discloses.

Result: an honest presenter of an honest log is refused (`CHAIN_FRAME_INVALID`, non-closing, zero feedback) by every
stateful verifier whose persisted `log-head` is >= 2 checkpoints behind, while a cold verifier ADMITs the very same
presentation. Each proof-carrying site has exactly ONE proof slot, so a static bundle (ticket) can satisfy at most
one of the `seq - 2` possible verifier states.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import loglab
from loglab import Lab, finish, res_str


def main() -> None:
    repo = loglab.parse_repo_arg()
    lab = Lab(repo)
    sl = lab.sl
    iss = lab.issuer("cu", ("notary",))
    log = lab.new_log(iss, "notary", "cu-L0", gen_height=749100)
    act_a = lab.notary_act(log, "cu-act-A")
    act_b = lab.notary_act(log, "cu-act-B")
    cp1 = log.checkpoint(749200, entries=[act_a["leaf"]])
    cp2 = log.checkpoint(749300)
    cp3 = log.checkpoint(749400)
    cp4 = log.checkpoint(749500, entries=[act_b["leaf"]])
    cp5 = log.checkpoint(749600)
    v = lab.verifier()

    # Executor E (stateful) admitted presenter P1's act A when the head was cp1.
    j = lab.journal("executor-E")
    r1 = v.verify_notary_act(copy.deepcopy(act_a["env"]), None, lab.chain(upto_height=749250), journal=j,
                             log_ctx=lab.item_log_ctx(log, act_a, cp1, log, cp1))
    print(f"[1] tip=749250  E admits act A at head cp1 -> {res_str(r1)} ; E's private journal log-head max_seq = {j.log_heads[log.log_id]['max_seq']}")

    ch = lab.chain()
    ctx_b = lab.item_log_ctx(log, act_b, cp4, log, cp5)  # honest presenter P2: act B, item cp4, current head cp5
    r_cold = v.verify_notary_act(copy.deepcopy(act_b["env"]), None, ch, log_ctx=copy.deepcopy(ctx_b))
    print(f"[2] tip=750010  P2 presents act B (head cp5), COLD verifier -> {res_str(r_cold)}")
    n0 = len(j.entries)
    r_st = v.verify_notary_act(copy.deepcopy(act_b["env"]), None, ch, journal=j, log_ctx=copy.deepcopy(ctx_b))
    print(f"[3] same presentation, stateful E -> {res_str(r_st)}  details={r_st.details}  journal writes={len(j.entries) - n0}")

    # P2 guesses that E is one checkpoint behind (the most plausible guess) and supplies that proof.
    ctx_guess = copy.deepcopy(ctx_b)
    ctx_guess["head_inclusion_proof"] = log.ckpt_proof(cp3, cp5)   # proves C(3) in cp5.checkpoints_root
    r_guess = v.verify_notary_act(copy.deepcopy(act_b["env"]), None, ch, journal=j, log_ctx=ctx_guess)
    print(f"[4] P2 adds a VALID head_inclusion_proof for seq 3 (wrong guess of E's state) -> {res_str(r_guess)}")

    # Only the proof for E's exact private max_seq works.
    results = {}
    for anc in (cp1, cp2, cp3):
        jj = lab.journal("executor-E")  # fresh copy of E's state for each attempt
        v.verify_notary_act(copy.deepcopy(act_a["env"]), None, lab.chain(upto_height=749250), journal=jj, log_ctx=lab.item_log_ctx(log, act_a, cp1, log, cp1))
        c = copy.deepcopy(ctx_b)
        c["head_inclusion_proof"] = log.ckpt_proof(anc, cp5)
        results[anc.seq] = res_str(v.verify_notary_act(copy.deepcopy(act_b["env"]), None, ch, journal=jj, log_ctx=c))
    print(f"[5] proof-for-seq -> verdict on E (E is privately at seq 1): {results}")

    # Schema facts: exactly one proof slot per site.
    rc = json.load(open(os.path.join(repo, "schemas", "runner-contract.schema.json")))["$defs"]["LogCtx"]["properties"]
    pa = json.load(open(os.path.join(repo, "schemas", "profile-artifact.schema.json")))["$defs"]
    slots = {
        "LogCtx.head_inclusion_proof": rc["head_inclusion_proof"].get("$ref"),
        "NotarizationTicketEntry.head_inclusion_proof": pa["NotarizationTicketEntry"]["properties"]["head_inclusion_proof"].get("$ref"),
        "AbsentNotaryProof.head_inclusion_proof": pa["AbsentNotaryProof"]["properties"]["head_inclusion_proof"].get("$ref"),
        "ArtifactTicket.release_head_inclusion_proof": pa["ArtifactTicket"]["properties"]["release_head_inclusion_proof"].get("$ref"),
    }
    single = all(isinstance(r, str) and r.endswith("CheckpointsInclusionProof") for r in slots.values())
    print(f"[6] every catch-up site carries ONE CheckpointsInclusionProof object (not a list): {single}  {list(slots)}")
    prose = open(os.path.join(repo, "spec", "SPEC-05-contracts-and-credentials.md"), encoding="utf-8").read()
    has_may = "the presenter MAY supply EITHER the compact RFC 9162 `head_inclusion_proof` proving `C(ex_head.max_seq, ex_head.checkpoint_state_id)`" in prose
    print(f"[7] prose keys the proof to the verifier's `ex_head.max_seq` and says only 'the presenter MAY supply': {has_may}")
    prof = open(os.path.join(repo, "profiles", "PROFILE-artifact-v1.md"), encoding="utf-8").read()
    prof_optional = prof.count("optional 4-site stateful catch-up `head_inclusion_proof` / `reorg_prev_*`")
    print(f"[8] PROFILE-artifact-v1 calls the catch-up proof 'optional' at {prof_optional} site(s)")
    import build_security_suite as bss  # type: ignore  # pure executor; never writes
    vc = loglab.vector_case(repo, "d19-dec1b-stateful-jump-missing-proof-refuse")
    ex = next(e["body"] for e in vc["inputs"]["journal"]["initial_entries"] if e["kind"] == "log-head")
    active = ex["block_hash"] in vc["inputs"]["chain"].get("blocks", {})
    supplied = [k for k in ("head_inclusion_proof", "reorg_prev_checkpoint", "reorg_prev_checkpoints_proof") if k in vc["inputs"]]
    got = bss.execute_security_case(vc)
    print(f"[9] vector d19-dec1b-stateful-jump-missing-proof-refuse: ex_head.block_hash on active chain (non-reorg case) = {active}, "
          f"catch-up fields supplied = {supplied}, expected {vc['expected_verdict']} {vc.get('expected_refusal')}, reference -> {got}")
    _ = sl

    ok = (
        r1.verdict == "ADMIT" and r_cold.verdict == "ADMIT"
        and r_st.verdict == "REFUSE" and r_st.refusal_code == "CHAIN_FRAME_INVALID"
        and r_guess.verdict == "REFUSE"
        and results[1].startswith("ADMIT") and results[2].startswith("REFUSE") and results[3].startswith("REFUSE")
        and single and has_may and prof_optional >= 1
        and active and not supplied and got == ("REFUSE", "CHAIN_FRAME_INVALID")
    )
    finish(
        ok,
        "an honest head presentation ADMITted by a cold verifier is refused CHAIN_FRAME_INVALID by a stateful verifier >= 2 checkpoints behind "
        "unless the presenter supplies the one inclusion proof matching the verifier's private ex_head.max_seq (single slot, no disclosure channel)."
        if ok else "behaviour differs from the description (see lines above).",
    )


if __name__ == "__main__":
    main()
