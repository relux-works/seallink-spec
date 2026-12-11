"""D1 PoC (SBUG-011): uniform step3_u_idx barrier for a PHASE-1 Step-3 activation block.

Start: S1 `d11-0x13-awaiting-activation-forbids-second-0x13`: B_1 id/alice-v1 0x13 @749600 (D=144, matures 749744);
B_2 id/alice-v2: second 0x13 (B_2->B_3) @749750 (u_idx 2, inert: awaiting_activation), Step-3 activation update
@749780 (u_idx 3, h_act > h_13 + D => Phase 1).
Text (SPEC-04:259 Phase 1, :263 Phase 4, draft.27 SBUG-011): Phase 1 records step3_u_idx "uniformly with Phase 2b so any
Phase-4 0x13 ... at u_idx <= step3_u_idx in block H is ignored as preceding activation"; Phase 4 requires
u_idx > step3_u_idx in a Phase-1 or Phase-2b Step-3 activation block.
  VA: move the second 0x13 into block 749780 BEFORE the activation (u_idx 2 < 3)  -> must stay inert (== base)
  VB: same block but AFTER the activation (re-chain: activation u_idx 2, 0x13 u_idx 3) -> must be processed
      (a new pending_reb opens at 749780 => outcome differs from base)
Hypothesis tested (divergence): "the Phase-1 activation block does not apply the step3_u_idx barrier as the text says".
RESULT: REFUTED (= no finding; barrier uniform) iff VA == base == VC (control) and VB != base.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

idx, base = pc.case("S1", "d11-0x13-awaiting-activation-forbids-second-0x13")
ch = base["inputs"]["chain"]
ups = ch["names"]["id/alice-v2"]["updates"]
u_prev, u13, uact = ups[1], ups[2], ups[3]
assert u13["opreturn_hex"].startswith("6a05534c4e4b13") and uact["confirmed_height"] == 749780


def move_to_block(c, u_txid, src_upd):
    chn = c["inputs"]["chain"]
    for u in chn["names"]["id/alice-v2"]["updates"]:
        if u["txid"] == u_txid:
            u.update({k: src_upd[k] for k in ("confirmed_height", "block_hash", "block_time") if k in src_upd})
    tx = chn["txs"][u_txid]
    tx.update({k: src_upd[k] for k in ("confirmed_height", "block_hash", "block_time") if k in src_upd})


va = copy.deepcopy(base)
move_to_block(va, u13["txid"], uact)

vb = copy.deepcopy(va)
chb = vb["inputs"]["chain"]
L = chb["names"]["id/alice-v2"]["updates"]
a13, aact = L[2], L[3]
# re-chain: activation spends u_prev, the 0x13 spends the activation's name output
for upd, prev in ((aact, u_prev), (a13, aact)):
    upd["prev_input"]["txid"], upd["prev_input"]["vout"] = prev["txid"], prev["vout"]
    for inp in chb["txs"][upd["txid"]]["inputs"]:
        if inp["prev_txid"] in (u_prev["txid"], u13["txid"], uact["txid"]) and inp.get("prevout_script_pubkey_hex", "").startswith("53"):
            inp["prev_txid"], inp["prev_vout"] = prev["txid"], prev["vout"]
for t in (u_prev["txid"], u13["txid"], uact["txid"]):
    for o in chb["txs"][t]["outputs"].values():
        o.pop("spent_by_txid", None)
chb["txs"][u_prev["txid"]]["outputs"][str(u_prev["vout"])]["spent_by_txid"] = uact["txid"]
chb["txs"][uact["txid"]]["outputs"][str(uact["vout"])]["spent_by_txid"] = u13["txid"]
L[2], L[3] = aact, a13

def open_(c):
    c = copy.deepcopy(c)
    c["inputs"].pop("expect_rebind_outcome", None)  # keep expect_active_name=id/alice-v2
    return c


# control VC: VB re-chaining but the post-activation update carries NO 0x13 frame (plain owner update)
vc = copy.deepcopy(vb)
chc = vc["inputs"]["chain"]
u13c = next(u for u in chc["names"]["id/alice-v2"]["updates"] if u["txid"] == u13["txid"])
u13c.pop("opreturn_hex", None)
txc = chc["txs"][u13["txid"]]
for k in [k for k, o in txc["outputs"].items() if o["script_pubkey_hex"].startswith("6a05534c4e4b13")]:
    txc["outputs"].pop(k)
r0, ra, rb, rc = pc.run(base), pc.run(open_(va)), pc.run(open_(vb)), pc.run(open_(vc))
ra_pinned = pc.run(va)
print(f"S1:{idx} base (0x13 @749750, activation @749780)        : {r0}")
print(f"VA 0x13 in activation block, BEFORE activation (u_idx 2<3): {ra}  (pinned rebind-outcome check: {ra_pinned} -> event 'rejected')")
print(f"VB 0x13 in activation block, AFTER activation  (u_idx 3>2): {rb}")
print(f"VC control: VB re-chain without the 0x13 frame          : {rc}")
clean = ra == r0 == rc and rb != r0
pc.verdict(not clean,
           "divergence hypothesis; observed: same-block 0x13 at u_idx<=step3_u_idx rejected/inert, at u_idx>step3_u_idx processed "
           "(barrier uniform with Phase 2b) -> SBUG-011 closed in code")
