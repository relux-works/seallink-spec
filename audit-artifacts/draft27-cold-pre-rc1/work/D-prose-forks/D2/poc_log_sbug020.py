"""D2 PoC SBUG-020: pre-TEA branch (ii) 0x0b(log_seal) scope + TEA step-1 ancestor_log_ids invariants.

Anchors: SPEC-05:162 branch (ii) "evaluate 0x0b(log_seal) freeze/fraud checks across the item checkpoint's ancestor
lineage prefix (while head_checkpoint verification independently checks 0x0b(log_seal) across the full handover
lineage) strictly against anchor.log_root_height"; SPEC-05:163 step 1 (mandatory ancestor_log_ids when
predecessor_log_id != root_log_id + endpoint/exclusion invariants -> CHAIN_FRAME_INVALID).
Base: pinned S2 d26m-s9-pretea-b1-2hop-valid-admit (item L0 seq1 @749901; L1 interior; TEA = L2 seq1 @749905
[pred L1, ancestor_log_ids [L0, L1]]; head = L2 seq2 @749906).
Reference note: the item-level check runs with known_lineage_lids = head lineage {L0, L1, L2} (a superset of the
item prefix {L0}). Because the head check runs FIRST over the full lineage and h_item <= h_TEA <= h_head is enforced
before the item freeze check, every closure that the superset sees at h_item also freezes the head -> identical
verdict/code. Variants (durable log_seal closures seeded into a fresh journal):
  f1 scope L2 (not in item prefix), cutoff = h_item      -> text: head frozen -> CRED_ISSUER_CLOSED
  f2 scope L1 (interior, not in prefix), cutoff = h_item -> CRED_ISSUER_CLOSED
  f3 scope L0 (prefix), h_item < cutoff <= h_head        -> head frozen (descendant) -> CRED_ISSUER_CLOSED
  f4 scope L0, cutoff = h_head + 1                       -> ADMIT
  t1 TEA without ancestor_log_ids (pred L1 != root L0)   -> CHAIN_FRAME_INVALID
  t2 ancestor_log_ids reversed (endpoint violation)       -> CHAIN_FRAME_INVALID
  t3 ancestor_log_ids containing TEA.log_id (exclusion)   -> CHAIN_FRAME_INVALID
  t4 ancestor_log_ids with a duplicate                    -> CHAIN_FRAME_INVALID
RESULT: CONFIRMED iff the reference contradicts a prescribed outcome; REFUTED (= verified clean) otherwise.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402

L = "spec/SPEC-05-contracts-and-credentials.md"
d2lib.assert_text(L, 162, "evaluate `0x0b(log_seal)` freeze/fraud checks across the item checkpoint's ancestor lineage prefix (while `head_checkpoint` verification independently checks `0x0b(log_seal)` across the full handover lineage)")
d2lib.assert_text(L, 163, "mandatory `ancestor_log_ids` when `predecessor_log_id != root_log_id`, AND the `ancestor_log_ids` endpoint/exclusion invariants (`CHAIN_FRAME_INVALID` on defect, `D27-FIX-06` / `SBUG-020`)")

base = d2lib.case(2, "d26m-s9-pretea-b1-2hop-valid-admit")
inp = base["inputs"]
tea = inp["trusted_epoch_anchor"]
L0, L1 = tea["ancestor_log_ids"]
L2 = tea["log_id"]
txs = inp["chain"]["txs"]
h_item = txs[inp["log_ctx"]["checkpoint_txid"]]["confirmed_height"]
h_head = txs[inp["log_ctx"]["head_checkpoint_txid"]]["confirmed_height"]
iss = inp["log_ctx"]["checkpoint"]["payload"]["issuer"]
assert d2lib.run(base) == ("ADMIT", None)


def with_closure(lid, cutoff):
    c = copy.deepcopy(base)
    subj = {"cutoff_height": cutoff, "log_id": lid, "name": iss["name"], "registration": iss["registration"], "subject_kind": "log_seal"}
    reg = iss["registration"]
    key = f"log_seal:CRED_ISSUER_CLOSED:{iss['name']}:{reg['txid']}:{reg['vout']}:{lid}"
    c["inputs"]["journal"] = {"journal_id": "d2" * 32,
                              "closures": {key: {"cause": "CRED_ISSUER_CLOSED", "observed_at": 1795220000, "observed_height": h_head, "subject": subj}}}
    return c


def with_tea(mut):
    c = copy.deepcopy(base)
    mut(c["inputs"]["trusted_epoch_anchor"])
    return c


res = {
    "f1_scope_L2_cut_h_item": (d2lib.run(with_closure(L2, h_item)), ("REFUSE", "CRED_ISSUER_CLOSED")),
    "f2_scope_L1_cut_h_item": (d2lib.run(with_closure(L1, h_item)), ("REFUSE", "CRED_ISSUER_CLOSED")),
    "f3_scope_L0_cut_between": (d2lib.run(with_closure(L0, h_item + 1)), ("REFUSE", "CRED_ISSUER_CLOSED")),
    "f4_scope_L0_cut_above_head": (d2lib.run(with_closure(L0, h_head + 1)), ("ADMIT", None)),
    "t1_missing_ancestor_log_ids": (d2lib.run(with_tea(lambda t: t.pop("ancestor_log_ids"))), ("REFUSE", "CHAIN_FRAME_INVALID")),
    "t2_reversed_endpoints": (d2lib.run(with_tea(lambda t: t.__setitem__("ancestor_log_ids", [L1, L0]))), ("REFUSE", "CHAIN_FRAME_INVALID")),
    "t3_contains_tea_log_id": (d2lib.run(with_tea(lambda t: t.__setitem__("ancestor_log_ids", [L0, L2, L1]))), ("REFUSE", "CHAIN_FRAME_INVALID")),
    "t4_duplicate_entry": (d2lib.run(with_tea(lambda t: t.__setitem__("ancestor_log_ids", [L0, L0, L1]))), ("REFUSE", "CHAIN_FRAME_INVALID")),
}
bad = False
for k, (got, exp) in res.items():
    print(f"{k}: got={got} text-prescribed={exp}")
    bad |= tuple(got) != exp
d2lib.verdict(bad, "reference diverges from SBUG-020 text" if bad else "reference outcome-equivalent to SBUG-020 text on all 8 variants")
