#!/usr/bin/env python3
"""H-12(a) regression port / CUSTODY-05: inert 0x13 frames on the active lineage still consume a hidden automaton loop ceiling.

SPEC-04 §6.1 item 1: an inert 0x13 frame causes "no state transition, zero charge against MAX_AUTOMATON_STEPS, and no DoS";
item 3 documents only MAX_AUTOMATON_STEPS = 1024 state-changing heights (+ 256/257 spine caps, + the 16384 history bound).
Reference: tools/seallink_verifier.py `max_loop_iters = max(self.max_history_steps * 4, self.max_automaton_steps * 16) + 1024`
(66,560 with the fixed defaults 16384 / 1024) and every owner-authored 0x13 on the ACTIVE lineage is scheduled as a loop
height (`evs_13` bisect scheduling) — inert or not — and loop exhaustion returns ORIGIN_STATUS_INCOMPLETE.

This PoC uses small constructor knobs (max_history_steps=2, max_automaton_steps=4 -> ceiling = 1088 iterations; the `+ 1024`
term cannot be configured away) on the published ward-recovery vector d20-dec8-0x0c-aborted-rec-invalid-...-admit with its
valid second 0x0c moved later, appends N self-updates of the hostile-held ward name B_1 each carrying one well-formed 0x13
(inert: the ward is not State 4) and shows the verdict flip between N = 1000 and N = 1100; the default ceiling is read from source.
"""
from __future__ import annotations

import copy
import re
import time

import _custody_lib as L

sl, sv, REPO = L.sl, L.sv, L.REPO
ok = True


def check(cond: bool, msg: str) -> None:
    global ok
    print(("  [ok]   " if cond else "  [FAIL] ") + msg)
    ok = ok and bool(cond)


src = (REPO / "tools" / "seallink_verifier.py").read_text(encoding="utf-8").split("\n")
ln = next((i for i, s in enumerate(src, 1) if "max_loop_iters = max(self.max_history_steps * 4, self.max_automaton_steps * 16) + 1024" in s), 0)
ln2 = next((i for i, s in enumerate(src, 1) if "if not automaton_completed:" in s), 0)
check(ln > 0 and ln2 > 0 and "ORIGIN_STATUS_INCOMPLETE" in src[ln2], f"tools/seallink_verifier.py:{ln} hidden ceiling; :{ln2}-{ln2+1} exhaustion -> ORIGIN_STATUS_INCOMPLETE")
s4 = (REPO / "spec" / "SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
check("zero charge against `MAX_AUTOMATON_STEPS`, and no DoS" in s4 and "max_loop_iters" not in s4, "SPEC-04 promises inert frames are free; no loop ceiling is stated")
a35 = next(REPO.glob("decisions/ADR-035-*.md")).read_text(encoding="utf-8")
check("max_loop_iters" not in a35 and "66560" not in a35 and "66,560" not in a35, "ADR-035 (walk ceilings) does not list it either")

case = L.load_case("d20-dec8-0x0c-aborted-rec-invalid-preserves-b1-and-allows-later-0x0c-admit")
inp = case["inputs"]
b1 = "id/child-leo"
# Move the second (valid) recovery T_rec#2 from 749500 to 751000 (target id/child-leo-ok2 FIRSTUPDATE 749450 <= h_rec, unexpired),
# so that the hostile-held ward name B_1 stays the ACTIVE lineage for ~1,650 blocks before the recovery matures at 751144.
H_REC2 = 751000


def flood(n: int):
    ch = copy.deepcopy(inp["chain"])
    t2 = next(t for t, tx in ch["txs"].items() if tx.get("confirmed_height") == 749500
              and any(o.get("script_pubkey_hex", "").startswith("6a05534c4e4b0c") for o in tx["outputs"].values()))
    ch["txs"][t2]["confirmed_height"] = H_REC2
    ch["txs"][t2]["block_hash"] = L.block_hash(ch, H_REC2)
    L.set_tip(ch, 752000)
    for i in range(n):       # the guardian (holder of B_1's key) self-updates B_1 once per block, each with one inert 0x13
        L.append_update(ch, b1, 749700 + i, value=b"{}", version=0x7100,
                        opreturn_hex=L.frame_0x13(L.h32(f"c{i}"), L.h32(f"b2-{i}"), 0, 1))   # ward (not State 4) -> inert
    return ch


KN = dict(max_history_steps=2, max_automaton_steps=4)   # ceiling = max(2*4, 4*16) + 1024 = 1088 loop iterations
res = {}
for n in (0, 1000, 1100):
    ch = flood(n)
    t0 = time.time()
    st, err = L.run_origin(inp, chain=ch, **KN)
    res[n] = (st, err)
    print(f"    N = {n:5d} inert 0x13 on the active ward name B_1 (ceiling 1088): {L.verdict(st, err)} recovery={L.outcomes(st)}  ({time.time()-t0:.1f}s)")
check(res[0][1] is None and res[0][0]["binding"]["name"] == "id/child-leo-ok2" and res[1000][1] is None and res[1000][0]["binding"]["name"] == "id/child-leo-ok2",
      "control: with 0 or 1000 inert frames the later valid 0x0c recovery promotes (ADMIT id/child-leo-ok2)")
check(res[1100][1] == "ORIGIN_STATUS_INCOMPLETE", "1100 inert frames by the B_1 key holder exhaust the hidden ceiling: the valid recovery never takes effect (ORIGIN_STATUS_INCOMPLETE)")
dflt = max(16384 * 4, 1024 * 16) + 1024
print(f"    default ceiling with the fixed consensus parameters: max(16384*4, 1024*16) + 1024 = {dflt} scheduled heights")
print()
L.finish(ok, f"inert 0x13 frames are not free: they consume the undocumented automaton loop ceiling (default {dflt}) whose exhaustion is a "
             "permanent ORIGIN_STATUS_INCOMPLETE, contrary to SPEC-04 §6.1 'zero charge ... and no DoS'.")
