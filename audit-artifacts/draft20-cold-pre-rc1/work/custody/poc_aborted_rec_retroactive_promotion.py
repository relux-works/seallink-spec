#!/usr/bin/env python3
"""CUSTODY-03 PoC — an `aborted_rec_invalid` 0x0c recovery is retroactively turned into a PROMOTION by a later, unrelated
NAME_UPDATE on the target registration (no new delay window, no 0x10 veto possible).

Root cause (tools/seallink_verifier.py `_promote_pending_rec`, and the same pattern for the initial B_1 check):

    if len(cand_nrec_0c.get("updates", [])) > 1:      # <- counts ALL updates in the snapshot, not updates <= h_rec / h_promo
        cfu_val, cfu_err = self._parse_update_value_jcs_only(cfu0, rec_name)     # lenient: <= 520 B Restricted JCS
    else:
        cfu_val, cfu_err = self._parse_update_value(cfu0, rec_name)              # strict: name-value schema + SL-IDEN-003 disjointness

so the verdict of the maturity check at H = h_rec + delay ("purely on-chain target invariant") depends on whether the target
registration received a 2nd update at ANY later height. The automaton is therefore not a monotone function of the chain:
the same confirmed prefix yields `aborted_rec_invalid` (B_k active) today and `promoted` (B_k superseded since h_promo) tomorrow.
"""
from __future__ import annotations

import copy

import _custody_lib as L

sl, REPO = L.sl, L.REPO
ok = True


def check(cond: bool, msg: str) -> None:
    global ok
    print(("  [ok]   " if cond else "  [FAIL] ") + msg)
    ok = ok and bool(cond)


def find(path: str, needle: str) -> int:
    for i, ln in enumerate((REPO / path).read_text(encoding="utf-8").split("\n"), 1):
        if needle in ln:
            return i
    return 0


print("A. What the tag promises / what the reference does")
s4 = "spec/SPEC-04-origin-and-guardianship.md"
p1 = find(s4, "MUST be a **100% pure function of blockchain data alone**")
p2 = find(s4, "the automaton transitions deterministically to **`aborted_rec_invalid`**")
p3 = find(s4, "making retroactive repudiation impossible")
p4 = find("spec/SPEC-03-identity-and-custody.md", "full `schemas/name-value.schema.json` + `SL-IDEN-003` key-disjointness applies strictly to the evaluated target update")
src = (REPO / "tools" / "seallink_verifier.py").read_text(encoding="utf-8").split("\n")
c1 = next((i for i, ln in enumerate(src, 1) if 'if len(cand_nrec_0c.get("updates", [])) > 1:' in ln), 0)
c2 = next((i for i, ln in enumerate(src, 1) if 'if len(b_nrec["updates"]) > 1:' in ln), 0)
check(p1 > 0 and p2 > 0, f"SPEC-04:{p1} '100% pure function of blockchain data alone'; SPEC-04:{p2} 'transitions deterministically to aborted_rec_invalid'")
check(p3 > 0, f"SPEC-04:{p3} 'making retroactive repudiation impossible'")
check(p4 > 0, f"SPEC-03:{p4} strict name-value validation 'applies strictly to the evaluated target update' (not defined for automaton transitions)")
check(c1 > 0 and c2 > 0, f"tools/seallink_verifier.py:{c1} (0x0c target) and :{c2} (initial B_1): strict-vs-lenient chosen by len(ALL updates) > 1")

print("\nB. Recovery ceremony on the D20-DEC-8 vector fixture (ward, B_1 = id/child-leo healthy, delay 144)")
case = L.load_case("d20-dec8-0x0c-aborted-rec-invalid-preserves-b1-and-allows-later-0x0c-admit")
inp = case["inputs"]
ch0, ob = inp["chain"], inp["origin_bundle"]
oid = ob["name_binding"]["origin_id"]
b1_id = sl.object_id(ob["name_binding"])
b2 = ob["recovery_bindings"][0]
b2_id = sl.object_id(b2)
T = b2["name"]                                   # id/child-leo-ok2, target of T_rec#2 at h_rec = 749500, maturity 749644
rec = ch0["names"][T]
pol = rec["updates"][0]["owner_policy"]
fu = rec["updates"][0]
rand = sl.parse_name_output_raw(bytes.fromhex(fu["output_script_hex"]))["rand_bytes"]
# FIRSTUPDATE value: valid Restricted JCS, link.origin == origin_id, but link.grant re-uses the owner key (SL-IDEN-003 violation)
bad_val = {"link": {"grant": pol["pk"][2:], "origin": oid}}
fu["output_script_hex"] = L.name_script("NAME_FIRSTUPDATE", T, sl.jcs_encode(bad_val), pol, rand=rand)
rec["updates"] = rec["updates"][:1]              # T has exactly ONE confirmed update when the recovery matures
ok_j, _ = sl.jcs_validate(sl.jcs_encode(bad_val), max_bytes=520, allow_typed_lf=False)
check(ok_j, "target FIRSTUPDATE value is <= 520 B valid Restricted JCS with link.origin == origin_id (only SL-IDEN-003 disjointness is violated)")

print("\n  Phase 1 — chain as of tip 750100 (456 blocks after maturity 749644); T has 1 update")
res1 = {}
for label, kw in [("live tip 750100", {}), ("at_height 749700", {"at_height": 749700}), ("at_height 750100", {"at_height": 750100})]:
    st, err = L.run_origin(inp, **kw)
    res1[label] = (st, err)
    print(f"    {label:18s}: {L.verdict(st, err)}  recovery_events={L.outcomes(st)}")
st_a, err_a = L.run_origin(inp, assert_binding_id=b1_id)
print(f"    assert_binding_id=B_1 : {L.verdict(st_a, err_a)}")
check(all(e is None and s["binding"]["name"] == "id/child-leo" and L.outcomes(s)[-1] == "aborted_rec_invalid" for s, e in res1.values()) and err_a is None,
      "every verifier reports the 0x0c as aborted_rec_invalid and ADMITs B_1 (live and historical)")

print("\n  Phase 2 — 556 blocks after maturity the key holder of T posts ONE ordinary NAME_UPDATE (750200); nothing else changes")
ch1 = copy.deepcopy(ch0)
L.set_tip(ch1, 750300)
L.append_update(ch1, T, 750200, value={"link": {"origin": oid}})
res2 = {}
for label, kw in [("live tip 750300", {}), ("at_height 749700", {"at_height": 749700}), ("at_height 750100", {"at_height": 750100})]:
    st, err = L.run_origin(inp, chain=ch1, **kw)
    res2[label] = (st, err)
    print(f"    {label:18s}: {L.verdict(st, err)}  recovery_events={L.outcomes(st)}")
st_b, err_b = L.run_origin(inp, chain=ch1, assert_binding_id=b1_id, at_height=750100)
print(f"    assert_binding_id=B_1 at_height 750100 : {L.verdict(st_b, err_b)}")
check(all(e is None and s["binding"]["name"] == T and L.outcomes(s)[-1] == "promoted" for s, e in res2.values()),
      "the SAME heights (749700, 750100) now evaluate to promoted / active = T: the decided abort was rewritten retroactively")
check(err_b == "ORIGIN_BINDING_INVALID", "acts admitted under B_1 between 749644 and 750200 are now refused ORIGIN_BINDING_INVALID (retroactive repudiation)")

print("\n  Phase 3 — the live owner of B_1 cannot veto any more (the [h_rec, h_rec+delay) window closed 700 blocks ago)")
ch2 = copy.deepcopy(ch1)
L.set_tip(ch2, 750400)
L.append_update(ch2, "id/child-leo", 750350, opreturn_hex=L.frame_0x10(b2_id))
st_c, err_c = L.run_origin(inp, chain=ch2)
print(f"    B_1 owner posts 0x10(H) at 750350 -> {L.verdict(st_c, err_c)}  recovery_events={L.outcomes(st_c)}")
check(err_c is None and st_c["binding"]["name"] == T, "a late 0x10 does not restore B_1: the identity moved to T without any open veto window")

print("\n  Controls")
ch3 = copy.deepcopy(ch0)
ch3["names"][T]["updates"][0]["output_script_hex"] = L.name_script("NAME_FIRSTUPDATE", T, b"{not json", pol, rand=rand)
st_d, err_d = L.run_origin(inp, chain=ch3)
ch3b = copy.deepcopy(ch3)
L.set_tip(ch3b, 750300)
L.append_update(ch3b, T, 750200, value={"link": {"origin": oid}})
st_e, err_e = L.run_origin(inp, chain=ch3b)
print(f"    non-JCS FIRSTUPDATE value, 1 update : {L.verdict(st_d, err_d)} {L.outcomes(st_d)}")
print(f"    non-JCS FIRSTUPDATE value, 2 updates: {L.verdict(st_e, err_e)} {L.outcomes(st_e)}")
check(L.outcomes(st_d)[-1] == "aborted_rec_invalid" and L.outcomes(st_e)[-1] == "aborted_rec_invalid", "control: a target that fails even the JCS-only rule stays aborted (stable)")

print("\nC. Same pattern on the initial binding B_1 (verify_origin_and_status initial 0x0c check)")
case2 = L.load_case("d20-dec8-0x0c-aborted-rec-invalid-preserves-b1-and-allows-later-0x0c-admit")
inp2 = case2["inputs"]
chb = inp2["chain"]
b1rec = chb["names"]["id/child-leo"]
pol1 = b1rec["updates"][0]["owner_policy"]
rand1 = sl.parse_name_output_raw(bytes.fromhex(b1rec["updates"][0]["output_script_hex"]))["rand_bytes"]
bad1 = {"link": {"grant": pol1["pks"][0][2:], "origin": oid}}
b1rec["updates"][0]["output_script_hex"] = L.name_script("NAME_FIRSTUPDATE", "id/child-leo", sl.jcs_encode(bad1), pol1, rand=rand1)
upd_tail = b1rec["updates"][1:]
b1rec["updates"] = b1rec["updates"][:1]
# Chain X: B_1 never renewed (1 update in the snapshot). Chain Y: identical up to height 749014, plus the shipped 749015 renewal.
chb_x = copy.deepcopy(chb)
st_f, err_f = L.run_origin(inp2, chain=chb_x, at_height=749012)
chb_y = copy.deepcopy(chb)
chb_y["names"]["id/child-leo"]["updates"] += upd_tail
st_g, err_g = L.run_origin(inp2, chain=chb_y, at_height=749012)
print(f"    at_height 749012, B_1 has 1 update in the snapshot        : {L.verdict(st_f, err_f)}")
print(f"    at_height 749012, snapshot also holds the 749015 renewal  : {L.verdict(st_g, err_g)}")
check(err_f == "ORIGIN_BINDING_INVALID" and err_g is None, "initial binding: REFUSE ORIGIN_BINDING_INVALID at height 749012 becomes ADMIT at the same height once a later renewal exists")

print()
L.finish(ok, "the 0x0c maturity verdict (aborted_rec_invalid vs promoted) and the initial-binding verdict depend on updates confirmed AFTER the evaluated "
             "height, so a recovery every verifier reported as aborted is later promoted retroactively with no veto window.")
