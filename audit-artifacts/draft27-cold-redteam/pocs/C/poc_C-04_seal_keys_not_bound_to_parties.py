#!/usr/bin/env python3
"""C-04 — Contract seal keys are never bound to parties and `keys.arbiter` is outside the
neutrality slice, so one party can hold the "neutral" or "mutual" termination authority.

Base fixture: build_refusal_matrix._contract_fx() (2 autonomous parties client-1 = alice,
worker-1 = agent; assents anchored via 0x01, seal funded before signing).  The drafter (alice)
re-seals the contract:
  (A) arbiter_or_both{a, b, arbiter = 02||x(alice's own party signing key)}, with a neutral
      BIP-340 arbiter_signing_policy (passes the off-chain neutrality check);
  (B) both_of_2{02||x(alice's signing key), alice's 2nd key} (worker's key absent).
Exploit: verify_contract_assents ADMITS both although the overlap with a party key is
mechanically detectable; alice then spends the seal through the arbiter branch (contract seal ->
SEAL_SPENT, i.e. every grant ends, SPEC-05:70/80), and for (B) verify_termination ADMITS a
"both_together" (mutual) termination that only alice signed and co-spent.
Negative control: the SAME alice key used as arbiter_signing_policy is refused WIRE_SIGNATURE,
and a genuinely third-party keys.arbiter contract is admitted (baseline).
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import GEN, H, finalize, h32, kp, rm, run, sl, spk_hex  # noqa: E402

R = H.Result("C-04")
f = rm._contract_fx()
K = f["_keys"]
alice_x = K["alice_gr"]["xonly"]
cseal_a, cseal_b = kp("cseal-a"), kp("cseal-b")
neutral = kp("c04-neutral-arbiter")
SIG = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def build(pol: dict, arb_sign_x: str | None, tag: str):
    c = copy.deepcopy(f["bundle"]["contract"])
    c["seal"] = {"script_policy": pol, "txid": h32(f"c04-seal-{tag}"), "vout": 0}
    if arb_sign_x:
        c["arbiter_signing_policy"] = {"m": 1, "pks": [arb_sign_x]}
    cid = sl.object_id(c)
    ch = copy.deepcopy(f["chain"])
    ch["txs"][c["seal"]["txid"]] = {"block_time": 1795218980, "confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": spk_hex(pol)}}}
    assents, anchors = [], {}
    for pid, role, k in (("client-1", "client", K["alice_gr"]), ("worker-1", "worker", K["agent_req"])):
        a = sl.sign_envelope({"expires_at": 1795400000, "genesis": GEN, "issued_at": 1795219000, "network": "main",
                              "nonce": h32(f"c04-{tag}-{pid}"), "party_id": pid, "party_role": role, "target_id": cid,
                              "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k["sk"]])
        atx = h32(f"c04-{tag}-{pid}-0x01")
        ch["txs"][atx] = {"block_time": 1795219485, "confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(a)).hex(), "outputs": {}}
        assents.append(a)
        anchors[pid] = {"txid": atx}
    return c, ch, {"chain": ch, "contract": c, "assents": assents, "assent_anchors": anchors}


def spend(ch, c, wit_prefix, tag, tp):
    pol = c["seal"]["script_policy"]
    _, ws = sl.compile_script_policy(pol)
    stx = h32(f"c04-spend-{tag}")
    ch["txs"][c["seal"]["txid"]]["outputs"]["0"]["spent_by_txid"] = stx
    ch["txs"][stx] = {"confirmed_height": 750005, "inputs": [{"prev_txid": c["seal"]["txid"], "prev_vout": 0, "prevout_script_pubkey_hex": spk_hex(pol),
                      "script_sig_hex": "", "witness": wit_prefix + [ws.hex()]}],
                      "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(tp).hex()).hex(), "outputs": {}}
    return stx


ab = sl.canonical_branch_pair(cseal_a["comp"], cseal_b["comp"])
# ---- baseline / negative controls
_, _, ok_in = build({"keys": {"a": ab["a"], "arbiter": kp("c04-third-party")["comp"], "b": ab["b"]}, "kind": "branch", "template": "arbiter_or_both"}, neutral["xonly"], "base")
R.check("baseline: third-party keys.arbiter + neutral signer admits", run("contract_assents", finalize(ok_in)), ("ADMIT", None))
_, _, ctl_in = build({"keys": {"a": ab["a"], "arbiter": kp("c04-third-party2")["comp"], "b": ab["b"]}, "kind": "branch", "template": "arbiter_or_both"}, alice_x, "ctl")
R.check("CONTROL: alice's key as off-chain arbiter_signing_policy is refused", run("contract_assents", finalize(ctl_in)), ("REFUSE", "WIRE_SIGNATURE"))

# ---- (A) on-chain arbiter key == alice's own party key
pol_a = {"keys": {"a": ab["a"], "arbiter": "02" + alice_x, "b": ab["b"]}, "kind": "branch", "template": "arbiter_or_both"}
ca, cha, ina = build(pol_a, neutral["xonly"], "arb")
R.check("EXPLOIT (A): contract whose on-chain keys.arbiter IS alice's party key is ADMITTED", run("contract_assents", finalize(copy.deepcopy(ina))), ("ADMIT", None))
tpa = {"contract_id": sl.object_id(ca), "genesis": GEN, "issued_at": 1795220000, "network": "main", "reason": "unilateral", "termination_branch": "arbiter", "type": "seallink-termination/1"}
spend(cha, ca, [SIG, ""], "arb", tpa)  # ELSE ('') arbiter branch, signed with alice's key
R.check("EXPLOIT (A): alice's arbiter-branch spend terminates the contract (seal SEAL_SPENT)", run("seal", finalize({"chain": cha, "seal": ca["seal"]}, positive=False)), ("REFUSE", "SEAL_SPENT"))

# ---- (B) both_of_2 whose two keys are both alice's
pol_b = {"keys": sl.canonical_branch_pair("02" + alice_x, kp("c04-alice-2nd")["comp"]), "kind": "branch", "template": "both_of_2"}
cb, chb, inb = build(pol_b, None, "both")
R.check("EXPLOIT (B): both_of_2 with both keys held by alice is ADMITTED", run("contract_assents", finalize(copy.deepcopy(inb))), ("ADMIT", None))
tpb = {"contract_id": sl.object_id(cb), "genesis": GEN, "issued_at": 1795220000, "network": "main", "reason": "mutual?", "termination_branch": "both_together", "type": "seallink-termination/1"}
stx_b = spend(chb, cb, ["", SIG, SIG], "both", tpb)
R.check("EXPLOIT (B): alice-only 'both_together' (mutual) termination + co-spend is ADMITTED",
        run("termination", finalize({"chain": chb, "contract": cb, "spend_txid": stx_b, "termination": sl.sign_envelope(tpb, [K["alice_gr"]["sk"]])})), ("ADMIT", None))
R.note("spec: SPEC-05:76 (ii) slice = keys.a/keys.b only, no seal-key->party mapping; :78 keys.arbiter only forbidden as off-chain signer; :79(a)/:80 co-spend/seal spend = termination")
R.note("code: tools/seallink_verifier.py:17623-17637 (_contract_seal_party_xonly_pks drops keys.arbiter), 11138-11154 (only arbiter_signing_policy/moderator checked), 17874-17884, 17899-17940")
R.finish("CLASS I MEDIUM CONFIRMED")
