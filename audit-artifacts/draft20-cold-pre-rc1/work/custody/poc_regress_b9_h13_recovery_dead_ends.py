#!/usr/bin/env python3
"""Draft.19 B-9 and H-13 regression ports to v1.0.0-draft.20 (custody slice).

B-9 (draft.19): 0x0c was not self-describing, so (A) a matured 0x0c over a garbage/unknown digest, (B) a target whose
FIRSTUPDATE confirms after h_rec and (C) an honest rescue of a pending 0x13 confirming one block late (at h_13 + D) were
permanent dead ends. draft.20 (D20-DEC-8): 78-byte 0x0c (version || binding_id || target_reg_txid || vout_le32 || loc),
on-chain maturity check, `aborted_rec_invalid` preserving B_k, final-B_k-only JSON.
H-13 (draft.19): after a hostile 0x13 matured, the thief (owner of b2_reg) vetoes every rescue with 0x10 on b2_reg.
draft.20 (D20-FIX-05): 0x10 on b2_reg denied while awaiting_activation == true; SPEC-04 §6.1 now states the
"operational security boundary" once Step-3 activation clears awaiting_activation.

All scenarios are built from published vectors (mutated in memory; binding JSONs are unsigned content-addressed objects,
so re-issued JSONs and their 78-byte frames are recomputed with seallink_ref) and decided by the real Tier1Verifier.
"""
from __future__ import annotations

import copy

import _custody_lib as L

sl, sv, REPO = L.sl, L.sv, L.REPO
ok = True


def check(cond: bool, msg: str) -> None:
    global ok
    print(("  [ok]   " if cond else "  [FAIL] ") + msg)
    ok = ok and bool(cond)


def run(inp, chain, bundle=None, **kw):
    st, err = L.run_origin(inp, chain=chain, bundle=bundle, **kw)
    rb = [e.get("outcome") for e in (st or {}).get("voluntary_rebind_events", [])]
    rc = [e.get("outcome") for e in (st or {}).get("recovery_events", [])]
    return L.verdict(st, err) + f" rebind={rb} recovery={rc}", err, st


def set_frame(ch, txid, frame_hex):
    for o in ch["txs"][txid]["outputs"].values():
        if o.get("script_pubkey_hex", "").startswith("6a05534c4e4b0c"):
            o["script_pubkey_hex"] = frame_hex
    if "opreturn_hex" in ch["txs"][txid]:
        ch["txs"][txid]["opreturn_hex"] = frame_hex


def move_tx(ch, txid, h):
    tx = ch["txs"][txid]
    tx["confirmed_height"] = h
    tx["block_hash"] = L.block_hash(ch, h)


# ------------------------------------------------------------------------------------------------ B-9 (B) + retry
print("B-9 (B): defective target (FIRSTUPDATE after h_rec) and retry — published vector d20-dec8-0x0c-aborted-rec-invalid-preserves-b1-and-allows-later-0x0c-admit")
c8 = L.load_case("d20-dec8-0x0c-aborted-rec-invalid-preserves-b1-and-allows-later-0x0c-admit")
inp8, ch8, ob8 = c8["inputs"], c8["inputs"]["chain"], c8["inputs"]["origin_bundle"]
v, e, st = run(inp8, ch8)
print("    published                    :", v)
v_mid, e_mid, st_mid = run(inp8, ch8, at_height=749400)
print("    at_height 749400 (after abort):", v_mid)
check(e is None and L.outcomes(st) == ["aborted_rec_invalid", "promoted"] and e_mid is None and st_mid["binding"]["name"] == "id/child-leo",
      "B-9(B): late-FIRSTUPDATE target -> aborted_rec_invalid with B_1 still admitting; a second 0x0c on the continuation seal promotes")

# ------------------------------------------------------------------------------------------------ B-9 (A)
print("\nB-9 (A): first 0x0c matures with a GARBAGE commitment (no JSON preimage exists) over a valid target; later valid 0x0c")
chA = copy.deepcopy(ch8)
oid = ob8["origin"]["payload"] if "origin_id" not in ob8["name_binding"] else None
origin_id = ob8["name_binding"]["origin_id"]
b1_id = sl.object_id(ob8["name_binding"])
pol_g = {"kind": "key", "pk": L.kp("garbage-target")["comp"]}
L.add_name(chA, "id/child-leo-g", pol_g, {"link": {"origin": origin_id}}, 749150)
g_fu = chA["names"]["id/child-leo-g"]["registration"]["txid"]
H_g = L.h32("garbage-commitment-no-preimage")
t_rec1 = next(t for t, tx in chA["txs"].items() if tx.get("confirmed_height") == 749200 and any(o.get("script_pubkey_hex", "").startswith("6a05534c4e4b0c") for o in tx["outputs"].values()))
t_rec2 = next(t for t, tx in chA["txs"].items() if tx.get("confirmed_height") == 749500 and any(o.get("script_pubkey_hex", "").startswith("6a05534c4e4b0c") for o in tx["outputs"].values()))
set_frame(chA, t_rec1, L.frame_0x0c(H_g, g_fu, 0))
B3 = copy.deepcopy(ob8["recovery_bindings"][0])
B3["seq"] = 3
B3["supersedes_binding_id"] = H_g
B3_id = sl.object_id(B3)
set_frame(chA, t_rec2, L.frame_0x0c(B3_id, B3["registration"]["txid"], B3["registration"]["vout"]))
obA = copy.deepcopy(ob8)
obA["recovery_bindings"] = [B3]
vA1, eA1, _ = run(inp8, chA, bundle=obA, at_height=749400)
vA2, eA2, stA2 = run(inp8, chA, bundle=obA)
print("    at_height 749400 (garbage binding active, no JSON exists):", vA1)
print("    live tip (second 0x0c, JSON seq=3 supersedes H_g)          :", vA2)
check(eA1 == "ORIGIN_STATUS_INCOMPLETE" and eA2 is None and stA2["binding"]["name"] == "id/child-leo-ok2" and stA2["binding"]["seq"] == 3,
      "B-9(A): a matured garbage-preimage 0x0c is no longer a dead end — the next 0x0c is evaluated on chain and promotes (only final B_k JSON needed)")

# ------------------------------------------------------------------------------------------------ B-9 (C) and H-13
print("\nB-9 (C): honest rescue of a pending 0x13 confirms ONE block late (at h_13 + D) — vector d11-0x13-0x0c-intercept-phase3-wins-no-burn")
ci = L.load_case("d11-0x13-0x0c-intercept-phase3-wins-no-burn")
inpi, chi, obi = ci["inputs"], ci["inputs"]["chain"], ci["inputs"]["origin_bundle"]
cand_id = sl.object_id(obi["voluntary_rebind_bindings"][0])
h13, D = 749600, 144
t_rec = next(t for t, tx in chi["txs"].items() if tx.get("confirmed_height") == 749620 and any(o.get("script_pubkey_hex", "").startswith("6a05534c4e4b0c") for o in tx["outputs"].values()))
chC = copy.deepcopy(chi)
move_tx(chC, t_rec, h13 + D)
Brc = copy.deepcopy(obi["recovery_bindings"][0])
Brc["seq"] = 3
Brc["supersedes_binding_id"] = cand_id
Brc_id = sl.object_id(Brc)
set_frame(chC, t_rec, L.frame_0x0c(Brc_id, Brc["registration"]["txid"], Brc["registration"]["vout"]))
obC = copy.deepcopy(obi)
obC["recovery_bindings"] = [Brc]
vC, eC, stC = run(inpi, chC, bundle=obC)
print("    0x0c at 749744 (= h_13 + D), passive thief:", vC)
check(eC is None and stC["binding"]["name"] == "id/alice-rec", "B-9(C): a one-block-late rescue now promotes (0x13 matures first, b2 veto denied while awaiting_activation)")

print("\nH-13: same late rescue, but the thief (owner of b2 = id/alice-v2) is ACTIVE")
chH = copy.deepcopy(chC)
L.set_tip(chH, 749950)
L.append_update(chH, "id/alice-v2", h13 + D, value={"link": {"origin": obi["name_binding"]["origin_id"]}})   # Step-3 activation in the maturity block (Phase 2b)
L.append_update(chH, "id/alice-v2", h13 + D + 6, opreturn_hex=L.frame_0x10(Brc_id))                        # then veto the rescue
vH, eH, stH = run(inpi, chH, bundle=obC)
print("    thief activates b2 at 749744 (Phase 2b) and posts 0x10(H_rec) on b2 at 749750:", vH)
chH2 = copy.deepcopy(chC)
L.set_tip(chH2, 749950)
L.append_update(chH2, "id/alice-v2", h13 + D + 6, opreturn_hex=L.frame_0x10(Brc_id))                       # veto WITHOUT activating first
vH2, eH2, stH2 = run(inpi, chH2, bundle=obC)
print("    thief posts 0x10(H_rec) on b2 at 749750 while still awaiting_activation           :", vH2)
thief_wins = eH is None and stH["binding"]["name"] == "id/alice-v2" and L.outcomes(stH)[-1] != "promoted"
denied = eH2 is None and stH2["binding"]["name"] == "id/alice-rec"
check(denied, "D20-FIX-05 holds while awaiting_activation: an un-activated thief's 0x10 is ignored")
check(thief_wins, "H-13 residual: a thief who activates b2 in the maturity block regains the veto and keeps the origin (documented as an 'operational security boundary', SPEC-04 §6.1)")

print()
if ok:
    L.finish(True, "B-9 dead ends (A)(B)(C) are FIXED on draft.20; H-13 is reduced to a documented boundary — an active thief who performs Step-3 "
                   "activation in the maturity block (Phase 2b) still vetoes every later rescue, contrary to ADR-021's 'zero stolen-P_1 recovery deadlock'.")
L.finish(False, "see [FAIL] lines above")
