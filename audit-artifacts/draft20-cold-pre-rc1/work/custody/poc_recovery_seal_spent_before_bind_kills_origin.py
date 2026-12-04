#!/usr/bin/env python3
"""CUSTODY-06: a recovery_seal spend confirmed before h_bind kills the whole origin (permanent ORIGIN_STATUS_INCOMPLETE);
the outcome is fixed only by the reference + one vector, and contradicts SPEC-04 §7.

Prose: the recovery table (SPEC-04 §6) has no row for a recovery_seal spend preceding the initial binding; §6 only says
"inspect every active recovery_seal spend regardless of rec_spend_h < cur_h" (no outcome); §7 says "a malformed spend of
recovery_seal burns only future recovery (recovery_burned) without killing the active binding B_k".
Reference: tools/seallink_verifier.py automaton loop `if rec_spend_h is not None and rec_spend_h < cur_h: return ORIGIN_STATUS_INCOMPLETE`
with cur_h starting at h_bind. Vectors: d17-mut-0x10-cancel-rebind-rec-spent-before-b1 (REFUSE ORIGIN_STATUS_INCOMPLETE) vs
d17-mut-0x10-cancel-rebind-rec-spent-at-exact-b1 (ADMIT_AUTONOMOUS).
"""
from __future__ import annotations

import _custody_lib as L

sl, sv, REPO = L.sl, L.sv, L.REPO
ok = True


def check(cond: bool, msg: str) -> None:
    global ok
    print(("  [ok]   " if cond else "  [FAIL] ") + msg)
    ok = ok and bool(cond)


s4 = (REPO / "spec" / "SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8").split("\n")
l1 = next((i for i, s in enumerate(s4, 1) if "inspect every active `recovery_seal` spend regardless of `rec_spend_h < cur_h`" in s), 0)
l2 = next((i for i, s in enumerate(s4, 1) if "a malformed spend of `recovery_seal` burns only future recovery (`recovery_burned`) without killing the active binding `B_k`" in s), 0)
check(l1 > 0 and l2 > 0, f"SPEC-04:{l1} 'inspect ... regardless of rec_spend_h < cur_h' (no outcome); SPEC-04:{l2} 'malformed spend of recovery_seal burns only future recovery'")
src = (REPO / "tools" / "seallink_verifier.py").read_text(encoding="utf-8").split("\n")
c1 = next((i for i, s in enumerate(src, 1) if "if rec_spend_h is not None and rec_spend_h < cur_h:" in s), 0)
check(c1 > 0 and "ORIGIN_STATUS_INCOMPLETE" in src[c1], f"tools/seallink_verifier.py:{c1}-{c1+1}: spend before the automaton cursor (cur_h starts at h_bind) -> ORIGIN_STATUS_INCOMPLETE")

for cid, want in (("d17-mut-0x10-cancel-rebind-rec-spent-before-b1", "REFUSE ORIGIN_STATUS_INCOMPLETE"),
                  ("d17-mut-0x10-cancel-rebind-rec-spent-at-exact-b1", "ADMIT")):
    c = L.load_case(cid)
    st, err = L.run_origin(c["inputs"])
    got = L.verdict(st, err)
    print(f"    {cid}: {got}   (vector expects {c['expected_verdict']} {c.get('expected_refusal') or ''})")
    check(got.startswith(want), f"{cid} -> {want}")
    if cid.endswith("before-b1"):
        for at in (st or {}), :
            pass
        ch = c["inputs"]["chain"]
        later = dict(c["inputs"])
        later_chain = __import__("copy").deepcopy(ch)
        L.set_tip(later_chain, int(ch["tip_height"]) + 50000)
        st2, err2 = L.run_origin(c["inputs"], chain=later_chain)
        print(f"      same chain, tip + 50000 blocks: {L.verdict(st2, err2)}")
        check(err2 == "ORIGIN_STATUS_INCOMPLETE", "permanent: no later event can change it (the loop refuses before reaching any later height)")
print()
L.finish(ok, "a recovery_seal spend before h_bind (only disposer+arbiter can make it) permanently kills the origin with ORIGIN_STATUS_INCOMPLETE — "
             "an outcome stated nowhere in the prose, pinned only by a d17 mutation vector, and contrary to SPEC-04 §7.")
