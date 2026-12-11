#!/usr/bin/env python3
"""D-16 Class III check: per-use bearer re-resolution of root `link.grant` is NOT a point-in-time read.

Hypothesis: SPEC-06:190 "Re-resolve root issuer link.grant using exact root_recent_height" could be read as resolving
the policy AT root_recent_height, so an emergency link.grant rotation after the session opened (with no
NAME_ROLE_CHANGED closure yet persisted) would not stop bearer uses; and session-state.root_recent_height is optional.

Check (UNMODIFIED reference, published fixture d7-obj-session-open-full-lifecycle-admit + the exact mempool
rotation tx of published vector d10-l1-mempool-role-rotation-refuse):
  1. open -> bearer use on unchanged chain: ADMIT (baseline)
  2. open -> MEMPOOL link.grant rotation (no closure persisted) -> bearer use: refused SESSION_INVALID and a durable
     NAME_ROLE_CHANGED closure is written (continuity root_recent_height -> tip -> mempool is enforced)
  3. same as 1/2 but the persisted session-state is stripped of root_recent_height and replayed: identical verdicts
     (the reference derives root_recent_h from grant.recent_block on the live ChainView; the persisted field is only
     a consistency check).
Confirmed (block) rotation after open is already covered by published vector d10-b2-bearer-after-grant-rotation-refuse.
Exit 1 = defence confirmed; exit 2 = harness error.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import _util as U  # noqa: E402

    H, sl, sv = U.H, U.sl, U.sv
    case = H.case("d7-obj-session-open-full-lifecycle-admit")
    inp = case["inputs"]
    open_st, use_st = inp["steps"][1], inp["steps"][2]
    mp = H.case("d10-l1-mempool-role-rotation-refuse")["inputs"]["chain"]["names"]["id/alice"]["mempool_updates"]
except Exception as exc:  # pragma: no cover
    print(f"RESULT D-16: HARNESS ERROR {exc!r}")
    sys.exit(2)

R = U.Result("D-16")


def run(rotate: bool, drop_rrh: bool):
    v = U.verifier(enabled_modules=["core", "bearer-sessions"])
    j = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)
    r1 = v.verify_session_open(open_st["session_open"], open_st["bundle"], sv.ChainView(open_st["chain"]), j, inp["executor_cfg"], bearer_token=open_st.get("bearer_token"))
    tok = r1.details.get("bearer_token")
    if drop_rrh:
        jb = sv.FencedJournal(j.journal_id, chain_scope=j.chain_scope, enabled_modules=v.enabled_modules)
        for e in json.loads(json.dumps(j.entries)):
            if e["kind"] == "session-state":
                e["body"].pop("root_recent_height", None)
            jb.append(e["kind"], e["body"], check_external_witness=False)
        j = sv.FencedJournal.replay_persisted_entries(jb.journal_id, json.loads(json.dumps(jb.entries)), chain_scope=jb.chain_scope,
                                                      witness_pos=jb.pos, witness_commitment=jb.commitment, enabled_modules=v.enabled_modules)
        assert j.check_continuity() is None and "root_recent_height" not in next(iter(j.sessions_by_id.values()))
    ch = copy.deepcopy(use_st["chain"])
    if rotate:
        ch["names"]["id/alice"]["mempool_updates"] = copy.deepcopy(mp)
    r2 = v.verify_bearer_session(
        tok, use_st["slot_binding"], sv.ChainView(ch), j, grant_env=use_st["grant_env"],
        presented_manifests=use_st.get("manifests", inp.get("manifests")), action=use_st["action"], target=use_st["target"],
        arguments=use_st["arguments"], actual_message_meta=use_st.get("actual_message_meta"),
        executor_cfg=use_st.get("executor_cfg", inp.get("executor_cfg")),
    )
    causes = [e["body"]["cause"] for e in j.entries if e["kind"] == "closure"]
    return r1, r2, causes


try:
    for drop in (False, True):
        tag = " [session-state WITHOUT root_recent_height, replayed]" if drop else ""
        r1, r2, cs = run(False, drop)
        R.check("baseline bearer use" + tag, (r1.verdict, r2.verdict, r2.refusal_code), ("ADMIT", "ADMIT", None))
        r1, r2, cs = run(True, drop)
        R.check("bearer use after MEMPOOL link.grant rotation is refused" + tag, (r2.verdict, r2.refusal_code), ("REFUSE", "SESSION_INVALID"))
        R.check("durable NAME_ROLE_CHANGED closure persisted by that use" + tag, cs, ["NAME_ROLE_CHANGED"])
except Exception as exc:  # pragma: no cover
    print(f"RESULT D-16: HARNESS ERROR {exc!r}")
    sys.exit(2)

print("== D-16")
for line in R.lines:
    print(line)
print("  - Spec: SPEC-03:44 (SL-IDEN-004: link.grant hash MUST remain unchanged 'from the grant's recent_block through the tip',"
      " 'ALWAYS inspecting mempool_updates[]'); SPEC-06:189-190 (per-use re-resolution 'using exact root_recent_height' + role closures).")
print("  - Code: tools/seallink_verifier.py:22344-22346 (root_recent_h derived from live ChainView; persisted field only a"
      " consistency check), :22491 resolve_role_policy(..., recent_block_height=root_recent_h), :4512-4600 (continuity"
      " through tip + mempool scan at :4593), closure write :22497-22520.")
if R.ok:
    print("RESULT D-16: CLASS III (defended) — NOT REPRODUCED")
    sys.exit(1)
print("RESULT D-16: CHECK FAILED (defence not confirmed; investigate)")
sys.exit(2)
