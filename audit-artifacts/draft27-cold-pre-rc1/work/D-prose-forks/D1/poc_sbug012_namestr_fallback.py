"""D1 PoC (SBUG-012): NameStr invariant on 0x0c target_reg is skipped on the missing-name-history fallback path.

Text (SPEC-04:209-210, draft.27): target_reg's target name MUST be valid UTF-8 conforming to NameStr; if ANY purely
on-chain target invariant fails (incl. "non-UTF-8 or non-NameStr target name") the automaton -> aborted_rec_invalid
(B_k preserved), "using fail-closed positive-absence rules identical to 0x13".
Code: _promote_pending_rec (tools/seallink_verifier.py ~L8188-8227) checks NameStr ONLY when the name lineage is found
in chain.names; on the fallback path (lineage missing, FIRSTUPDATE tx present) it checks UTF-8 only and returns
ORIGIN_STATUS_INCOMPLETE for a UTF-8-valid but non-NameStr name -- while the 0x13 twin (_validate_0x13_onchain
~L8541-8548) does check NameStr on the parsed output and goes inert.

Start: S1 `d14-b10-0x0c-candidate-firstupdate-exact-hr-admit` (0x0c to id/d14-pw-rec promotes, ADMIT_AUTONOMOUS).
 (a) rename the target to 'id/D14-PW-REC' (UTF-8, not NameStr) in every script + names key  -> aborted_rec_invalid path
 (b) same, but drop the target's names lineage (history unavailable; FIRSTUPDATE tx still present)
 (c) control: non-UTF-8 target name bytes, lineage dropped (D21-FIX-08 path)
CONFIRMED iff (a) and (c) both reach the abort outcome while (b) refuses ORIGIN_STATUS_INCOMPLETE.
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

idx, base = pc.case("S1", "d14-b10-0x0c-candidate-firstupdate-exact-hr-admit")
_, aborted_ref = pc.case("S1", "d14-b10-0x0c-candidate-firstupdate-after-hr-aborted-admit")
OLD = "id/d14-pw-rec".encode().hex()


def rename(case, new_hex, drop_lineage):
    c = copy.deepcopy(case)
    ch = c["inputs"]["chain"]
    s = json.dumps(ch)
    assert OLD in s
    ch = json.loads(s.replace(OLD, new_hex))
    lineage = ch["names"].pop("id/d14-pw-rec")
    if not drop_lineage:
        ch["names"][bytes.fromhex(new_hex).decode("utf-8")] = lineage
    c["inputs"]["chain"] = ch
    # B_1 (id/alice-v1) must stay active and the recovery event must be aborted_rec_invalid on the abort path
    c["inputs"]["expect_active_name"] = "id/alice-v1"
    c["inputs"]["expect_recovery_outcome"] = "aborted_rec_invalid"
    return c


r_base = pc.run(base)
r_ref = pc.run(aborted_ref)
r_a = pc.run(rename(base, "id/D14-PW-REC".encode().hex(), drop_lineage=False))
r_b = pc.run(rename(base, "id/D14-PW-REC".encode().hex(), drop_lineage=True))
r_c = pc.run(rename(base, "ff642f6431342d70772d726563", drop_lineage=True))  # non-UTF-8 (0xff lead byte)
c_ctrl = copy.deepcopy(base)
c_ctrl["inputs"]["chain"]["names"].pop("id/d14-pw-rec")
c_ctrl["inputs"].pop("expect_active_name", None)
r_ctrl = pc.run(c_ctrl)
print(f"S1:{idx} base (valid target, promotes; expect_active_name={base['inputs'].get('expect_active_name')}) : {r_base}")
print(f"reference abort row (aborted_rec_invalid)         : {r_ref}")
print(f"(a) non-NameStr target, lineage present [abort, B_1 kept]: {r_a}")
print(f"(b) non-NameStr target, lineage missing           : {r_b}")
print(f"(c) non-UTF-8 target, lineage missing [abort, B_1 kept]  : {r_c}")
print(f"(ctrl) valid NameStr target, lineage missing      : {r_ctrl}  (INCOMPLETE is correct here: no positive proof)")
t = pc.text_has("spec/SPEC-04-origin-and-guardianship.md", "including non-UTF-8 or non-`NameStr` target name", 210)
pc.verdict(
    t and r_a == ("ADMIT_AUTONOMOUS", None) and r_c == r_a and r_b == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"),
    "non-NameStr 0x0c target aborts only when its lineage is indexed; on the fallback path the code fails closed INCOMPLETE "
    "although NameStr is a purely on-chain invariant (non-UTF-8 on the same path aborts)",
)
