#!/usr/bin/env python3
"""Adversarial probes for the areas reported "VERIFIED -- NO EXPLOIT FOUND" in REPORT.md.

Every probe is a negative (attack) case paired with a positive control. All of them must hold both on the
unmodified verifier AND with S2L_APPLY_FIXES=1 (so the proposed fixes regress none of these defences).

  P1  predecessor_chain: trailing unused entry, skipped hop                    -> CHAIN_FRAME_INVALID
  P2  handover laundering: successor cp1 claims an EMPTY predecessor_terminal_denials_root (drops L0's
      revocation) with a consistently recomputed log_id                         -> CHAIN_FRAME_INVALID
  P3  closed predecessor log (journal LOG_COMPROMISED on L0) poisons L2 head    -> LOG_COMPROMISED
  P4  superseded head (vout 1 spent by a matured 0x14 successor) as is_head     -> CHAIN_FRAME_INVALID
  P5  same-seq equivocation on chain: second seq=2 checkpoint spending the already-spent seal -> CHAIN_FRAME_INVALID
  P6  shadow log vs expected_log_id pin                                         -> CHAIN_FRAME_INVALID
  P7  LOG_ENTRY_REVOKED is non-closing: allow_reinstatement=false refuses, then =true admits on the SAME journal
  P8  heartbeat_max_blocks exact boundary (tip - h_head == limit admits, limit-1 refuses)
  P9  0x15..0x1f critical_forward_only and 0x20..0x2f advisory frames in the issuer's name history at
      h_frame < / == / > the checkpoint heights; non-SIGHASH_ALL frames are inert
"""
from __future__ import annotations

import copy

from _common import (
    GENESIS_MAIN, banner, bd11, bd14, chain_view, check, finish, h32, log_closed, mk_journal, mk_verifier, res_tuple, sl,
    spk_hex, sv,
)

banner("Probes for VERIFIED areas (attack + positive control each)")
v = mk_verifier()

# ------------------------------------------------------------------------------------------------- P1..P4
ho = bd14._mk_handover_log_chain("s2l-p09")
eco0 = ho["eco0"]
pc = ho["pred_chain_for_l2"]


def l2_head(chain=None, pred=None, journal=None, env=None, txid=None):
    return res_tuple(v.verify_log_checkpoint(env or ho["l2_cp2_env"], txid or ho["l2_cp2_tx"], chain_view(chain or ho["chain"]),
                                             predecessor_chain=pc if pred is None else pred, journal=journal))


print("\n[P1] predecessor_chain shape")
check("control: exact 2-hop chain admits", l2_head(), ("ADMIT", None))
check("trailing unused entry refused", l2_head(pred=pc + [copy.deepcopy(pc[-1])]), ("REFUSE", "CHAIN_FRAME_INVALID"))
check("skipped hop (L1 omitted) refused", l2_head(pred=[pc[1]]), ("REFUSE", "CHAIN_FRAME_INVALID"))
check("reordered hops refused", l2_head(pred=[pc[1], pc[0]]), ("REFUSE", "CHAIN_FRAME_INVALID"))

print("\n[P2] handover cannot launder predecessor revocations")
sk0 = eco0["iss_role"]["sk"]
l2x_lid = sl.compute_log_id("main", GENESIS_MAIN, "notary", eco0["iss_name"], eco0["iss_reg"], ho["l2_gen_op"],
                            predecessor_log_id=ho["l1_lid"], predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
l2x_p = copy.deepcopy(ho["l2_cp1_env"]["payload"])
l2x_p.update({"denials_root": sl.SMT_EMPTY_ROOT, "log_id": l2x_lid, "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT})
l2x_env = sl.sign_envelope(l2x_p, [sk0])
ch_x = copy.deepcopy(ho["chain"])
ch_x["txs"].pop(ho["l2_cp2_tx"])
ch_x["txs"][ho["l2_cp1_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(l2x_env)).hex()
ch_x["txs"][ho["l2_cp1_tx"]]["outputs"]["1"].pop("spent_by_txid", None)
check("successor cp1 dropping L0's revocation via empty predecessor_terminal_denials_root refused",
      l2_head(chain=ch_x, env=l2x_env, txid=ho["l2_cp1_tx"]), ("REFUSE", "CHAIN_FRAME_INVALID"))

print("\n[P3] closed predecessor log")
jc = mk_journal("p09-closed-pred")
jc.record_closure({"log_id": eco0["log_id"], "role": "notary", "subject_kind": "log"}, "LOG_COMPROMISED", observed_at=0, observed_height=0)
check("L2 head refused because predecessor L0 is closed", l2_head(journal=jc), ("REFUSE", "LOG_COMPROMISED"))

print("\n[P4] superseded head")
check("control: L2 cp1 as non-head admits", res_tuple(v.verify_log_checkpoint(ho["l2_cp1_env"], ho["l2_cp1_tx"], chain_view(ho["chain"]), predecessor_chain=pc, is_head=False)), ("ADMIT", None))
check("L2 cp1 presented as head after matured cp2 refused", res_tuple(v.verify_log_checkpoint(ho["l2_cp1_env"], ho["l2_cp1_tx"], chain_view(ho["chain"]), predecessor_chain=pc)), ("REFUSE", "CHAIN_FRAME_INVALID"))

# ------------------------------------------------------------------------------------------------- P5..P8
eco = bd11._build_log_ecosystem("s2l-p09c", role="cred", with_4_checkpoints=True)
dk = eco["denial_key"]
print("\n[P5] same-seq equivocation is blocked by single-use-seal uniqueness")
cp2x_p = copy.deepcopy(eco["cp2_env"]["payload"])
cp2x_p["denials_root"] = sl.smt_root({dk: eco["rev1_ca"]})
cp2x_env = sl.sign_envelope(cp2x_p, [eco["iss_role"]["sk"]])
ch5 = copy.deepcopy(eco["chain_at_cp2"])
t2x = h32("p09-cp2x")
ch5["txs"][t2x] = {"block_hash": h32("p09-blk2x"), "confirmed_height": 749991, "inputs": [sv.make_segwit_input(eco["cp1_tx"], 1)],
                   "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2x_env)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_hex(eco["seal_pol"])}}}
check("control: honest cp2 admits", res_tuple(v.verify_log_checkpoint(eco["cp2_env"], eco["cp2_tx"], chain_view(ch5))), ("ADMIT", None))
check("equivocating cp2' spending the already-spent seal refused", res_tuple(v.verify_log_checkpoint(cp2x_env, t2x, chain_view(ch5))), ("REFUSE", "CHAIN_FRAME_INVALID"))

ctx4 = {
    "batch_proof": eco["b1_proof"], "checkpoint": eco["cp1_env"], "checkpoint_txid": eco["cp1_tx"],
    "checkpoints_proof": sl.rfc9162_inclusion_proof(eco["leaves_3"], 0), "head_checkpoint": eco["cp4_env"],
    "head_checkpoint_txid": eco["cp4_tx"], "smt_proof": sl.smt_prove(eco["kv4"], dk), "state_record": eco["reinst2_env"],
}


def cred(chain, ctx=ctx4, **kw):
    return res_tuple(v.verify_credential(eco["item_env"], None, chain_view(chain), log_ctx=ctx, **kw))


print("\n[P6] shadow log vs expected_log_id")
shadow = bd11._build_log_ecosystem("s2l-p09-shadow", role="cred", with_4_checkpoints=False)
sh_ctx = {"batch_proof": shadow["b1_proof"], "checkpoint": shadow["cp1_env"], "checkpoint_txid": shadow["cp1_tx"],
          "checkpoints_proof": shadow["cp1_in_cp2_proof"], "head_checkpoint": shadow["cp2_env"], "head_checkpoint_txid": shadow["cp2_tx"],
          "smt_proof": sl.smt_prove({}, shadow["denial_key"])}
check("control: shadow-log credential admits without a pin", res_tuple(v.verify_credential(shadow["item_env"], None, chain_view(shadow["chain"]), log_ctx=sh_ctx)), ("ADMIT", None))
check("shadow-log credential refused when expected_log_id pins the announced log",
      res_tuple(v.verify_credential(shadow["item_env"], None, chain_view(shadow["chain"]), log_ctx=sh_ctx, expected_log_id=eco["log_id"])), ("REFUSE", "CHAIN_FRAME_INVALID"))

print("\n[P7] LOG_ENTRY_REVOKED is non-closing; reinstatement policy")
j7 = mk_journal("p09-reinst")
check("allow_reinstatement=false refuses reinstated credential", cred(eco["chain"], journal=j7, allow_reinstatement=False), ("REFUSE", "LOG_ENTRY_REVOKED"))
check("no durable closure written by LOG_ENTRY_REVOKED", len(j7.closures), 0)
check("same journal, allow_reinstatement=true admits", cred(eco["chain"], journal=j7, allow_reinstatement=True), ("ADMIT", None))
ctx3 = dict(ctx4, checkpoints_proof=sl.rfc9162_inclusion_proof(eco["leaves_2"], 0), head_checkpoint=eco["cp3_env"],
            head_checkpoint_txid=eco["cp3_tx"], smt_proof=sl.smt_prove(eco["kv3"], dk), state_record=eco["rev1_env"])
check("active revocation refuses even with allow_reinstatement=true", cred(eco["chain_at_cp3"], ctx=ctx3, allow_reinstatement=True), ("REFUSE", "LOG_ENTRY_REVOKED"))

print("\n[P8] heartbeat_max_blocks boundary (head cp3 at 749994, tip 750010)")
gap = eco["chain_at_cp3"]["tip_height"] - 749994
check("tip - h_head == limit admits (revoked => reaches SMT)", cred(eco["chain_at_cp3"], ctx=ctx3, heartbeat_max_blocks=gap), ("REFUSE", "LOG_ENTRY_REVOKED"))
check("limit - 1 refuses on freshness", cred(eco["chain_at_cp3"], ctx=ctx3, heartbeat_max_blocks=gap - 1), ("REFUSE", "CRED_WINDOW_CLOSED"))

# ------------------------------------------------------------------------------------------------- P9
print("\n[P9] 0x15..0x1f / 0x20..0x2f frames in the issuer name history (item cp1 @749200, head cp2 @749990)")
e2 = bd11._build_log_ecosystem("s2l-p09f", role="cred", with_4_checkpoints=False)
ctx2 = {"batch_proof": e2["b1_proof"], "checkpoint": e2["cp1_env"], "checkpoint_txid": e2["cp1_tx"], "checkpoints_proof": e2["cp1_in_cp2_proof"],
        "head_checkpoint": e2["cp2_env"], "head_checkpoint_txid": e2["cp2_tx"], "smt_proof": sl.smt_prove({}, e2["denial_key"])}


def frame(action: int, payload: bytes) -> str:
    return (bytes([0x6A, 0x05]) + b"SLNK" + bytes([action, len(payload)]) + payload).hex()


def with_frame(h_frame: int, op_hex: str, *, sighash: int = 0x01, clean_followup_at: int | None = None) -> dict:
    ch = copy.deepcopy(e2["chain"])
    hist = ch["names"][e2["iss_name"]]

    def _append(h: int, op: str | None, sh: int, tag: str) -> None:
        prev = hist["updates"][-1]
        u = {
            "confirmed_height": h, "op": "NAME_UPDATE", "output_script_hex": prev["output_script_hex"],
            "owner_policy": copy.deepcopy(prev["owner_policy"]), "txid": h32(f"p09-{tag}-{h}-{op_hex[:16]}-{sighash}"), "vout": 0,
            "prev_input": {"sighash_bytes": [sh], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": copy.deepcopy(prev["owner_policy"])},
        }
        if op is not None:
            u["opreturn_hex"] = op
        hist["updates"].append(u)

    _append(h_frame, op_hex, sighash, "frame")
    if clean_followup_at is not None:  # owner-authored SIGHASH_ALL self-update restores writer_verified (SL-LDGR-007)
        _append(clean_followup_at, None, 0x01, "clean")
    return ch


def c2(ch):
    return res_tuple(v.verify_credential(e2["item_env"], None, chain_view(ch), log_ctx=ctx2))


f15 = frame(0x15, b"\x01" + b"\x33" * 32 + b"\x00")
f1f = frame(0x1F, b"\xff" * 7)
adv_ok = frame(0x20, b"\x01" + b"\x44" * 32 + b"\x00")
adv_bad = frame(0x20, b"\x01" + b"\x44" * 31)
check("control: no frame admits", c2(e2["chain"]), ("ADMIT", None))
check("0x15 @750005 (> h_head): historical facts survive", c2(with_frame(750005, f15)), ("ADMIT", None))
check("0x15 @749990 (== h_head): fail closed", c2(with_frame(749990, f15)), ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"))
check("0x1f (opaque payload) @749500 (h_item < h_frame <= h_head): head fails closed", c2(with_frame(749500, f1f)), ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"))
check("0x15 @749150 SIGHASH_ALL + clean follow-up @749160: fails closed for h_item >= h_frame",
      c2(with_frame(749150, f15, clean_followup_at=749160)), ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"))
check("same frame in a non-SIGHASH_ALL (non-owner-authored) update + clean follow-up: inert",
      c2(with_frame(749150, f15, sighash=0x83, clean_followup_at=749160)), ("ADMIT", None))
check("non-SIGHASH_ALL frame update without follow-up: refused by writer verification (not by the frame)",
      c2(with_frame(749150, f15, sighash=0x83)), c2(with_frame(749150, frame(0x20, b"\x01" + b"\x66" * 32 + b"\x00"), sighash=0x83)))
check("0x20 advisory well-formed @749200: ignored", c2(with_frame(749200, adv_ok)), ("ADMIT", None))
check("0x20 advisory malformed @749200: CHAIN_FRAME_INVALID", c2(with_frame(749200, adv_bad)), ("REFUSE", "CHAIN_FRAME_INVALID"))
check("0x20 advisory malformed @750005 (> h_head): forward-only, admits", c2(with_frame(750005, adv_bad)), ("ADMIT", None))
check("0x06 reserved @749200: CHAIN_FRAME_INVALID", c2(with_frame(749200, frame(0x06, b"\x01" + b"\x55" * 32 + b"\x00"))), ("REFUSE", "CHAIN_FRAME_INVALID"))

finish("poc_09_verified_probes", "every attack probe refused, every positive control admitted")
