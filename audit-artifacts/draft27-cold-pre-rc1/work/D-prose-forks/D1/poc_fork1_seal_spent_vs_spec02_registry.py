"""D1 PoC (D27-FORK-1): pinned row S3 `d19-mc2-su-recovery-boundary-eq` vs the rest of the normative corpus.

FORK-1 text (SPEC-06:163 and :217, draft.27): a confirmed single_use 0x11 spend at spend_h <= recovery_boundary_height
"MUST be treated as already consumed (refusing SEAL_SPENT with zero closure written)".
Unreconciled passages (all part of the 41-file corpus, none touched by D27-FIX-02):
  * SPEC-02:314 (SL-LDGR-012 table, owning section of SEAL_SPENT): branch 0 + matching 0x11, confirmed >= effective_depth,
    NOT yet reserved or settled in journal -> `ready_once` -> **Admit** (no boundary carve-out);
  * SPEC-02:315: `consumed` + different invocation_id -> INVOKE_REPLAY;
  * SPEC-02:317: "The **sole** non-closing SEAL_SPENT case in SealLink v1.0 is the single-use branch 0 mismatching-0x11
    anti-DoS row";
  * registry/refusal-codes.json SEAL_SPENT: creates_closure=true, "... EXCEPT on the anti-DoS mismatching-presentation
    branch" (only exception listed); INVOKE_REPLAY: "... or already-consumed single-use grant";
  * SPEC-00:50 (SL-ARCH-002): "Where a verification helper returns a refusal tuple for a closing cause, the durable
    closure entry MUST be committed before returning" (SEAL_SPENT given as the example closing cause).
Execution: the row (journal = one clearing `recovery` entry, matching 0x11 @750005 == boundary_height) returns
SEAL_SPENT with 0 closures / 0 writes; the SAME row minus the recovery entry ADMITs, proving it satisfies every SPEC-02:314
`ready_once` condition -- so SPEC-02 alone derives ADMIT, the registry/SPEC-02:315 reading of "already consumed" derives
INVOKE_REPLAY (the draft.26 Go peer's answer), and a SEAL_SPENT implementation following SL-ARCH-002/registry writes a
closure. CONFIRMED iff the executions and all text anchors hold.
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

idx, c = pc.case("S3", "d19-mc2-su-recovery-boundary-eq")
z = copy.deepcopy(c)
z["inputs"]["expect_zero_closures"] = True
z["inputs"]["expect_zero_writes"] = True
r_row = pc.run(z)
no_rec = copy.deepcopy(c)
no_rec["inputs"]["journal"]["initial_entries"] = []
r_norec = pc.run(no_rec)
print(f"S3:{idx} pinned={c['expected_verdict']}/{c['expected_refusal']} rules={c['rules']}")
print(f"  row with zero-closure/zero-write assertion : {r_row}")
print(f"  same row without the recovery entry        : {r_norec}  (=> spend is branch-0, matching 0x11, deep enough)")

reg = {e["code"]: e for e in json.load(open(os.path.join(pc.WT, "registry/refusal-codes.json")))["codes"]}
anchors = {
    "SPEC-06:163 SEAL_SPENT zero closure": pc.text_has("spec/SPEC-06-grants-and-delegation.md", "MUST be treated as already consumed (refusing **`SEAL_SPENT`** with zero closure written", 163),
    "SPEC-06:217 SEAL_SPENT zero closure": pc.text_has("spec/SPEC-06-grants-and-delegation.md", "MUST be treated as already consumed (refusing **`SEAL_SPENT`** with zero closure written", 217),
    "SPEC-02:314 ready_once -> Admit": pc.text_has("spec/SPEC-02-ledger-and-names.md", "NOT yet reserved or settled in journal. | `ready_once` |", 314),
    "SPEC-02:315 consumed -> INVOKE_REPLAY": pc.text_has("spec/SPEC-02-ledger-and-names.md", "Different `invocation_id`: refuse. | Cached receipt or `INVOKE_REPLAY` |", 315),
    "SPEC-02:317 sole non-closing SEAL_SPENT": pc.text_has("spec/SPEC-02-ledger-and-names.md", "The **sole** non-closing `SEAL_SPENT` case in SealLink v1.0 is the single-use branch `0` mismatching-`0x11` anti-DoS row", 317),
    "SPEC-02 never mentions the recovery boundary": not pc.text_has("spec/SPEC-02-ledger-and-names.md", "boundary_height"),
    "registry SEAL_SPENT creates_closure + only anti-DoS exception": reg["SEAL_SPENT"]["creates_closure"] is True and "EXCEPT on the anti-DoS mismatching-presentation branch" in reg["SEAL_SPENT"]["description"] and "recovery" not in reg["SEAL_SPENT"]["description"],
    "registry INVOKE_REPLAY covers already-consumed single-use": "already-consumed single-use grant" in reg["INVOKE_REPLAY"]["description"],
    "SPEC-00:50 SL-ARCH-002 closing cause must commit closure": pc.text_has("spec/SPEC-00-architecture.md", "Where a verification helper returns a refusal tuple for a closing cause, the durable closure entry MUST be committed before returning", 50),
}
for k, v in anchors.items():
    print(f"  [{'x' if v else ' '}] {k}")
pc.verdict(
    r_row == ("REFUSE", "SEAL_SPENT") and r_norec == ("ADMIT", None) and all(anchors.values()),
    "S3 row's SEAL_SPENT/zero-closure verdict is derivable only from SPEC-06; SPEC-02 §6.2 derives ADMIT, registry/"
    "SPEC-02:315 derive INVOKE_REPLAY, SL-ARCH-002/registry require a closure for SEAL_SPENT (SL-ARCH-010 defect)",
)
