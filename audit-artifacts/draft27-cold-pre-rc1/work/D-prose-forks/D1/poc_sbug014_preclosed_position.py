"""D1 PoC (SBUG-014): ORIGIN_UNVERIFIED is not a single stage before SUBJECT_ENDED.

Text: SPEC-06:154 (draft.27) "check in strict order: ORIGIN_UNVERIFIED, ORIGIN_BINDING_INVALID, ORIGIN_STATUS_INCOMPLETE,
SUBJECT_ENDED, RECOVERY_FORBIDDEN (on a live-tip pre-closed journal carrying a durable origin SUBJECT_ENDED closure,
SUBJECT_ENDED short-circuits immediately before binding_seal and automaton evaluation; on a fresh journal, status_seal
seallink-end/1 -> SUBJECT_ENDED runs strictly before the 0x0c/0x13 automaton ...)"; SPEC-04:196 same wording;
registry ORIGIN_UNVERIFIED covers "untrusted issuer policy ... mismatched majority_commitment opening".
Code (verify_origin_and_status): durable-closure short-circuit at ~L7254 runs BEFORE verify_issuer_role_at_height
(~L7261, issuer link.cred/custody -> ORIGIN_UNVERIFIED); the status walk (SUBJECT_ENDED, ~L7423-7523) runs BEFORE the
majority_commitment opening check (~L7570-7584 -> ORIGIN_UNVERIFIED).
  (1) S1 `d8-mk-origin-persisted-closure` (pre-closed) with the origin issuer lineage removed: code SUBJECT_ENDED; the
      same input on a fresh journal refuses ORIGIN_UNVERIFIED  -> text order (ORIGIN_UNVERIFIED first) violated.
  (2) S1 `d7-bnd-status-spend-depth-eq-2-subject-ended` (fresh journal, end record) with a tampered
      opened_majority_unix: code SUBJECT_ENDED; without the end record the same tamper refuses ORIGIN_UNVERIFIED.
CONFIRMED iff both dual-condition inputs return SUBJECT_ENDED while their single-condition controls return ORIGIN_UNVERIFIED.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

i1, c = pc.case("S1", "d8-mk-origin-persisted-closure")
iss = c["inputs"]["origin_bundle"]["origin"]["payload"]["issuer"]["name"]
pre = copy.deepcopy(c)
pre["inputs"]["chain"]["names"].pop(iss)
fresh = copy.deepcopy(pre)
fresh["inputs"].pop("journal")
r0, r_pre, r_fresh = pc.run(c), pc.run(pre), pc.run(fresh)
print(f"(1) S1:{i1} pinned={c['expected_refusal']} run={r0}")
print(f"    pre-closed journal + origin issuer lineage missing : {r_pre}")
print(f"    control: fresh journal + issuer lineage missing     : {r_fresh}")

i2, e = pc.case("S1", "d7-bnd-status-spend-depth-eq-2-subject-ended")
e_t = copy.deepcopy(e)
e_t["inputs"]["origin_bundle"]["opened_majority_unix"] += 1
ctrl = copy.deepcopy(c)  # same origin, not ended, fresh journal
ctrl["inputs"].pop("journal")
ctrl["inputs"]["origin_bundle"]["opened_majority_unix"] += 1
r_e, r_et, r_ctrl = pc.run(e), pc.run(e_t), pc.run(ctrl)
print(f"(2) S1:{i2} pinned={e['expected_refusal']} run={r_e}")
print(f"    ended subject + tampered majority opening           : {r_et}")
print(f"    control: not ended + tampered majority opening      : {r_ctrl}")
t = pc.text_has("spec/SPEC-06-grants-and-delegation.md", "check in strict order: `ORIGIN_UNVERIFIED`, `ORIGIN_BINDING_INVALID`, `ORIGIN_STATUS_INCOMPLETE`, **`SUBJECT_ENDED`, `RECOVERY_FORBIDDEN`**", 154)
pc.verdict(t and r_pre == ("REFUSE", "SUBJECT_ENDED") and r_fresh == ("REFUSE", "ORIGIN_UNVERIFIED")
           and r_et == ("REFUSE", "SUBJECT_ENDED") and r_ctrl == ("REFUSE", "ORIGIN_UNVERIFIED"),
           "two ORIGIN_UNVERIFIED sources (issuer certificate, majority opening) are ordered AFTER SUBJECT_ENDED in code, "
           "against SPEC-06:154's strict order")
