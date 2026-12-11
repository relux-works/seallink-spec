#!/usr/bin/env python3
"""C-13 — TEA historical-item scope.  CLASS II (LOW).

(i) Pre-TEA suffix vs stop-at-TEA: DEFENDED.  The reference splits `predecessor_chain` at the
    TEA (tools/seallink_verifier.py:11903-11925) and consumes the pre-TEA suffix only for pre-TEA
    items with zero trailing entries; pinned by published vectors (d26m-s4-pretea-2hop-l0-valid-admit,
    d26-fix05-pre-tea-nonroot-seq1-valid-admit) which this script re-runs.
(ii) `anchor_target_cp` undefined: SPEC-05:162(i) defines the checkpoints_proof target for a
    same-epoch item (`cp_item.log_id == anchor.log_id`) ONLY as head_checkpoint (head in the same
    epoch) or the anchor (anchor terminal).  Fixture (bd14._mk_handover_log_chain): non-terminal
    TEA at L0 seq 2, L0 later hands over at seq 3, head = L2 seq 2, item = notary act in L0 seq 1.
    The reference silently uses L0's authenticated terminal (pred_cps_map, code 15869-15890):
    a proof into L0_term.checkpoints_root authenticates the item (reaches the SMT, which says
    revoked -> LOG_ENTRY_REVOKED) while a proof into the anchor's root is refused.  A spec-literal
    implementation (only two defined targets; the TEA is the remaining pinned root for that epoch)
    resolves the opposite way -> verifiers split on identical input.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import H, finalize, run, sl  # noqa: E402
import build_draft14_suite as bd14  # noqa: E402

R = H.Result("C-13")
R.check("(i) DEFENDED: published 2-hop pre-TEA item vector admits", H.run(H.case("d26m-s4-pretea-2hop-l0-valid-admit")), ("ADMIT", None))
R.check("(i) DEFENDED: published pre-TEA non-root seq1 vector admits", H.run(H.case("d26-fix05-pre-tea-nonroot-seq1-valid-admit")), ("ADMIT", None))

ho = bd14._mk_handover_log_chain("c13poc")
e0 = ho["eco0"]
ch = copy.deepcopy(ho["chain"])
cp2p = e0["cp2_env"]["payload"]
tea = {"checkpoint_state_id": e0["cp2_sid"], "checkpoint_txid": e0["cp2_tx"], "checkpoints_root": cp2p["checkpoints_root"], "denials_root": cp2p["denials_root"],
       "genesis_seal_outpoint": e0["gen_op"], "issuer_name": e0["iss_name"], "issuer_registration": e0["iss_reg"], "log_id": e0["log_id"],
       "log_root_height": int(ch["txs"][e0["cp1_tx"]]["confirmed_height"]), "next_log_policy": e0["seal_pol"], "next_log_vout": 1,
       "root_log_id": e0["log_id"], "seq": 2, "terminal": False}
leaves2 = [sl.ckpt_leaf(1, e0["cp1_sid"]), sl.ckpt_leaf(2, e0["cp2_sid"])]
base = {"batch_proof": e0["b1_proof"], "checkpoint": e0["cp1_env"], "checkpoint_txid": e0["cp1_tx"], "head_checkpoint": ho["l2_cp2_env"],
        "head_checkpoint_txid": ho["l2_cp2_tx"], "predecessor_chain": ho["pred_chain_for_l2"],
        "smt_proof": sl.smt_prove(e0["kv3"], e0["denial_key"]), "state_record": e0["rev1_env"]}
PROOF_EPOCH_TERMINAL = sl.rfc9162_inclusion_proof(leaves2, 0)       # into L0_term (seq 3) root, tree 2
PROOF_ANCHOR = sl.rfc9162_inclusion_proof(leaves2[:1], 0)           # into TEA (seq 2) root, tree 1


def na(ctx, with_tea=True):
    inp = {"chain": copy.deepcopy(ch), "notary": e0["item_env"], "log_ctx": ctx}
    if with_tea:
        inp["trusted_epoch_anchor"] = tea
    return run("notary_act", finalize(inp, positive=False))


R.check("(ii) reference: proof into epoch-terminal root authenticates the item (reaches SMT: revoked)", na({**base, "checkpoints_proof": PROOF_EPOCH_TERMINAL}), ("REFUSE", "LOG_ENTRY_REVOKED"))
R.check("(ii) reference: proof into the TEA's own root is refused", na({**base, "checkpoints_proof": PROOF_ANCHOR}), ("REFUSE", "CHAIN_FRAME_INVALID"))


def spec_literal_target(item_lid, head_lid, anchor):
    """SPEC-05:162(i): head when same epoch as head; anchor when anchor is a terminal predecessor; else undefined."""
    if item_lid == head_lid:
        return "head"
    if anchor["terminal"]:
        return "anchor"
    return None


tgt = spec_literal_target(e0["log_id"], ho["l2_cp2_env"]["payload"]["log_id"], tea)
R.check("CLASS II: spec-literal SPEC-05:162(i) leaves anchor_target_cp undefined for this lineage", tgt, None)
R.check("  verify both proofs are cryptographically valid against their roots",
        (sl.rfc9162_verify_inclusion(leaves2[0], 0, 2, PROOF_EPOCH_TERMINAL["hashes"], ho["l0_term_env"]["payload"]["checkpoints_root"]),
         sl.rfc9162_verify_inclusion(leaves2[0], 0, 1, PROOF_ANCHOR["hashes"], tea["checkpoints_root"])), (True, True))
R.note("spec: SPEC-05:162 (i)/(ii), :164 (stop-at-TEA)")
R.note("code: tools/seallink_verifier.py:11903-11925 (_split_predecessor_chain_at_tea), 15869-15912 (anchor_target_cp = head / pred_cps_map epoch terminal / pre-TEA terminal / journal head)")
R.finish("CLASS II LOW CONFIRMED")
