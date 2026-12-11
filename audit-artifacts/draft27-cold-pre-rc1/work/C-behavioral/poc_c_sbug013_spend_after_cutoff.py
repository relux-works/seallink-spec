"""C-SBUG013: historical (h_anchor) guardian_slot closure scoping is bypassed whenever the halt spend is VISIBLE.

Prose (SPEC-04:104 Pass 1, SPEC-05:45, D27-FIX-04.5): on historical h_anchor evaluation, "ONLY a durable
guardian_slot closure with observed_height <= limit_h halts the slot"; SPEC-04:129 spend-first: "if NO confirmed
clean active -> vacant spend exists (mempool, shallow, absent_from_utxo, evicted/reorged) the durable SEAL_SPENT
closure holds the slot permanently in halted".

Base row d27-sbug013-hist-guardian-slot-closure-le-hanchor-refuse (closure observed_height == h_anchor == 750050,
expected REFUSE GUARDIAN_INACTIVE). We keep the SAME closure and only make the halt spend visible:
  (A) halt tx confirmed at 750060 (> h_anchor, <= tip 750100)
  (B) halt tx genuinely in mempool
At h_anchor there is no confirmed spend in either variant, and the closure is observed <= h_anchor, so the prose
yields halted -> GUARDIAN_INACTIVE. CONFIRMED iff the reference ADMITs (closure ignored because a spend is visible).
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

import seallink_ref as sl  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402

BASE = "d27-sbug013-hist-guardian-slot-closure-le-hanchor-refuse"
case0 = C.load_case(BASE, 2)
print("base row:", BASE, "expected", (case0["expected_verdict"], case0.get("expected_refusal")), "ref", C.run(case0))

inp = case0["inputs"]
ch = inp["chain"]
gpol = inp["origin_bundle"]["origin"]["payload"]["guardian_policy"]
g1_rec = next(g for g in inp["origin_bundle"]["guardian_records"] if g["payload"]["slot"] == 1)
act_pol_1 = g1_rec["payload"]["active_policy"]
cl_body = inp["journal"]["initial_entries"][0]["body"]
aop = cl_body["subject"]["outpoint"]
print("slot-1 active outpoint", aop, "closure observed_height", cl_body["observed_height"], "h_anchor", inp["anchor_height"])
vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(gpol["disposer_pk"], gpol["arbiter_pk"])}
vac_spk = sl.compile_script_policy(vac_pol)[0].hex()
halt_txid = sl.sha256(b"c-sbug013-halt").hex()
halt_in = rm.make_policy_input(aop["txid"], aop["vout"], act_pol_1)


def variant(confirmed: bool) -> tuple:
    c = copy.deepcopy(case0)
    chv = c["inputs"]["chain"]
    tx = {"inputs": [copy.deepcopy(halt_in)], "outputs": {"0": {"script_pubkey_hex": vac_spk, "value_sat": 10000}}}
    if confirmed:
        bh = sl.sha256(b"c-sbug013-blk-750060").hex()
        chv["blocks"][bh] = 750060
        tx.update({"block_hash": bh, "block_time": 1795219800, "confirmed_height": 750060})
    else:
        tx.update({"in_mempool": True})
    chv["txs"][halt_txid] = tx
    chv["txs"][aop["txid"]]["outputs"][str(aop["vout"])]["spent_by_txid"] = halt_txid
    return C.run(c)


got_a = variant(True)
got_b = variant(False)
print("(A) halt confirmed at 750060 > h_anchor, closure observed 750050 <= h_anchor -> ref", got_a, "| prose: ('REFUSE', 'GUARDIAN_INACTIVE')")
print("(B) halt in mempool,                   closure observed 750050 <= h_anchor -> ref", got_b, "| prose: ('REFUSE', 'GUARDIAN_INACTIVE')")
C.result(got_a == ("ADMIT", None) or got_b == ("ADMIT", None))
