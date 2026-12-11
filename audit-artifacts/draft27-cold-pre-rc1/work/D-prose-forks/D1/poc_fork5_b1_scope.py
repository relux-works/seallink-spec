"""D1 PoC (D27-FORK-5 / SBUG-015): B_1 JSON CHAIN_MISMATCH scope & position.

Text (SPEC-04:211 and SPEC-04:253, draft.27): off-chain name-binding JSON is required ONLY for the FINAL active
binding; "when active_seq == 1 [initial B_1]: missing OR invalid initial B_1 JSON refuses ORIGIN_BINDING_INVALID
[or CHAIN_MISMATCH when a wire-valid B_1 carries wrong network/genesis]; when active_seq >= 2 ... B_k ...".
SPEC-04:196: status_seal walk (SUBJECT_ENDED) runs right after INITIAL binding_seal validation
(ORIGIN_UNVERIFIED / ORIGIN_BINDING_INVALID / ORIGIN_STATUS_INCOMPLETE) and before the automaton.
SPEC-02:39 (general): "every object binds strictly to ONE (network, genesis) pair (CHAIN_MISMATCH on mismatch)".

Code (tools/seallink_verifier.py ~L7326-7331): ANY presented wire-valid `name_binding` (B_1) whose genesis != pinned
refuses CHAIN_MISMATCH immediately (before binding_seal, status walk, automaton), whatever active_seq is; a MISSING
B_1 is only refused post-automaton (~L9466).

Checks:
 (A) 4 pinned ADMIT_AUTONOMOUS rows with active_seq >= 2 (B_1 superseded): omitting B_1 -> still ADMIT (text: not
     required), but presenting the superseded B_1 with a wrong genesis -> REFUSE CHAIN_MISMATCH. FORK-5 per-mode text
     scopes the B_1 CHAIN_MISMATCH to active_seq == 1, SPEC-02:39 says every object -> CHAIN_MISMATCH: two answers.
 (B) active_seq == 1 ended subject (S1 d7-bnd-status-spend-depth-eq-2-subject-ended): "missing B_1" -> SUBJECT_ENDED
     but "wire-valid wrong-genesis B_1" -> CHAIN_MISMATCH, although the text puts both in ONE clause (same position).
 (C) a presented-but-edited final B_k (object_id != active_id) is treated exactly like a withheld one
     (ORIGIN_STATUS_INCOMPLETE) although SPEC-04:253 lists object_id(B_k) == active_id as a B_k validity condition.
CONFIRMED iff (A) flips ADMIT->REFUSE CHAIN_MISMATCH, (B) yields different first refusals for the two variants, and (C)
returns ORIGIN_STATUS_INCOMPLETE for the edited B_k.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

WRONG_GENESIS = "11" * 32
ok_a = True
for cid in (
    "d7-bnd-emancipation-handover-seq2-2-updates-autonomous",
    "d9-m5-capacity-followed-by-0x0c-k1-to-k2-recovery-autonomous",
    "d10-h5-post-majority-0x0c-handover-admits-autonomous",
    "d11-0x13-awaiting-activation-allows-emergency-0x0c-admit",
):
    idx, c = pc.case("S1", cid)
    r_base = pc.run(c)
    c_omit = copy.deepcopy(c)
    c_omit["inputs"]["origin_bundle"].pop("name_binding")
    r_omit = pc.run(c_omit)
    c_bad = copy.deepcopy(c)
    c_bad["inputs"]["origin_bundle"]["name_binding"]["genesis"] = WRONG_GENESIS
    r_bad = pc.run(c_bad)
    print(f"(A) S1:{idx} {cid}: pinned={c['expected_verdict']} base={r_base} B_1-omitted={r_omit} superseded-B_1-wrong-genesis={r_bad}")
    ok_a &= r_base[0].startswith("ADMIT") and r_omit[0].startswith("ADMIT") and r_bad == ("REFUSE", "CHAIN_MISMATCH")

idx, e = pc.case("S1", "d7-bnd-status-spend-depth-eq-2-subject-ended")
e_missing = copy.deepcopy(e)
e_missing["inputs"]["origin_bundle"].pop("name_binding")
e_badgen = copy.deepcopy(e)
e_badgen["inputs"]["origin_bundle"]["name_binding"]["genesis"] = WRONG_GENESIS
r_m, r_g = pc.run(e_missing), pc.run(e_badgen)
print(f"(B) S1:{idx} ended subject, active_seq==1: missing B_1 -> {r_m}; wire-valid wrong-genesis B_1 -> {r_g}")
ok_b = r_m == ("REFUSE", "SUBJECT_ENDED") and r_g == ("REFUSE", "CHAIN_MISMATCH")

# (C) "missing" vs "invalid" final B_k: a PRESENTED B_k whose object_id != active_id (any field edited, still wire-valid)
#     is treated as MISSING (ORIGIN_STATUS_INCOMPLETE), although SPEC-04:253 lists `object_id(B_k) == active_id` among
#     the B_k JSON validity conditions ("invalid final active B_k refuses ORIGIN_BINDING_INVALID").
_, rc = pc.case("S1", "d9-m5-capacity-followed-by-0x0c-k1-to-k2-recovery-autonomous")
rc_t = copy.deepcopy(rc)
for b in rc_t["inputs"]["origin_bundle"]["recovery_bindings"]:
    b["name"] = b["name"] + "x"
rc_w = copy.deepcopy(rc)
rc_w["inputs"]["origin_bundle"]["recovery_bindings"] = []
r_t, r_w = pc.run(rc_t), pc.run(rc_w)
print(f"(C) recovery B_k presented but edited (object_id != active_id) -> {r_t}; B_k withheld -> {r_w}")
ok_c = r_t == r_w == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
t3 = pc.text_has("spec/SPEC-04-origin-and-guardianship.md", "(`object_id(B_k) == active_id`, `seq == active_seq`", 253)
t1 = pc.text_has("spec/SPEC-04-origin-and-guardianship.md", "when `active_seq == 1` [initial `B_1`]: missing OR invalid initial `B_1` JSON refuses **`ORIGIN_BINDING_INVALID`** [or **`CHAIN_MISMATCH`**", 211)
t2 = pc.text_has("spec/SPEC-02-ledger-and-names.md", "every object binds strictly to ONE `(network, genesis)` pair (`CHAIN_MISMATCH` on mismatch)", 39)
print(f"SPEC-04:211 per-mode clause present: {t1}; SPEC-02:39 general every-object rule present: {t2}")
pc.verdict(ok_a and ok_b and ok_c and t1 and t2 and t3,
           "code applies B_1 CHAIN_MISMATCH at every active_seq and before SUBJECT_ENDED, unlike FORK-5's active_seq==1 final-binding clause")
