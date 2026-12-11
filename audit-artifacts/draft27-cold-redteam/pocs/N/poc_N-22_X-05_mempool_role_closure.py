#!/usr/bin/env python3
"""N-22 / X-05 — mempool-observed link.grant rotation writes a durable NAME_ROLE_CHANGED closure.

Spec: SPEC-02:157 (a SIGHASH_ALL mempool self-update changing link.<role> "immediately accelerates role
revocation locally"), SPEC-03:44 (closure epoch `tip_height + 1` for a mempool update; durable closure),
registry NAME_ROLE_CHANGED creates_closure=true; SPEC-06 §6 closure monotonicity.
Reference: tools/seallink_verifier.py:4705-4750 (_first_role_change_height -> tip+1 on mempool-only change),
:20896-20914 (closure write), :2151-2154 (_closure_is_subsumed: a larger retired_before_height is NOT
subsumed, so the epoch tightens to max()).

Fixture: published vector d10-l1-mempool-role-rotation-refuse (owner-authored SIGHASH_ALL mempool
OP_NAME_UPDATE rotating id/alice link.grant; grant signed by the old key, recent_block < tip).
  step 1  stateful verifier S (journal J) and fresh verifier F see the mempool rotation -> both refuse;
          J records NAME_ROLE_CHANGED(retired_before_height = tip+1).
  N-22    the rotation is RBF-replaced and never confirms (the replacement keeps link.grant):
          F -> ADMIT, S (same J) -> REFUSE NAME_ROLE_CHANGED forever  => permanent stateful/fresh split,
          created by any single holder of a 1-of-n / either_of_2 owner key with no on-chain trace.
  X-05    the rotation instead confirms at h' = tip+5: S and F agree (both refuse) and J's epoch tightens
          from tip+1 to h' (the "never tightens / idempotent duplicate" sub-claim is refuted).
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv = U.H, U.sl, U.sv
R = H.Result("N-22/X-05")
BASE = H.case("d10-l1-mempool-role-rotation-refuse")
INP = BASE["inputs"]
TIP = INP["chain"]["tip_height"]


def verifier():
    return sv.Tier1Verifier(pinned_network="main", pinned_genesis=U.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)


def fresh_journal(v):
    return sv.FencedJournal.from_dict(copy.deepcopy(INP["journal"]), default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)


def invoke(v, j, chain):
    r = v.verify_invocation(copy.deepcopy(INP["invocation"]), copy.deepcopy(INP["bundle"]), sv.ChainView(copy.deepcopy(chain)), j,
                            copy.deepcopy(INP["executor_cfg"]), actual_message_meta=copy.deepcopy(INP.get("actual_message_meta")))
    return r.verdict, r.refusal_code


def role_closures(j):
    out = []
    for c in j.closures.values():
        if c.get("cause") == "NAME_ROLE_CHANGED":
            out.append(c.get("subject", {}).get("retired_before_height"))
    return out


ch_mempool = copy.deepcopy(INP["chain"])
rec = ch_mempool["names"]["id/alice"]
mem_u = rec["mempool_updates"][0]

# ---- step 1: stateful S observes the mempool rotation --------------------------------------------
vS = verifier()
jS = fresh_journal(vS)
R.check("step 1: S refuses on the mempool rotation", invoke(vS, jS, ch_mempool), ("REFUSE", "NAME_ROLE_CHANGED"))
R.check("step 1: S journal holds NAME_ROLE_CHANGED(retired_before_height = tip+1)", role_closures(jS), [TIP + 1])
jS_x05 = copy.deepcopy(jS)

# ---- N-22: RBF replacement keeps link.grant; rotation never confirms -----------------------------
ch_rbf = copy.deepcopy(INP["chain"])
ch_rbf["names"]["id/alice"]["mempool_updates"] = []
vF = verifier()
R.check("N-22: fresh verifier F (no mempool rotation) ADMITs the grant", invoke(vF, fresh_journal(vF), ch_rbf), ("ADMIT", None))
R.check("N-22: stateful S keeps refusing NAME_ROLE_CHANGED (durable closure, never confirmed)", invoke(vS, jS, ch_rbf), ("REFUSE", "NAME_ROLE_CHANGED"))
U.advance_tip(ch_rbf, TIP + 50, "n22")
R.check("N-22: ... still refusing 50 blocks later", invoke(vS, jS, ch_rbf), ("REFUSE", "NAME_ROLE_CHANGED"))

# ---- X-05: the rotation confirms at h' = tip + 5 -----------------------------------------------------
H_CONF = TIP + 5
ch_conf = copy.deepcopy(INP["chain"])
r2 = ch_conf["names"]["id/alice"]
cu = copy.deepcopy(mem_u)
cu.update(confirmed_height=H_CONF, block_hash=U.h32("x05-blk"), block_time=ch_conf["now"] - 600)
cu.pop("in_mempool", None)
r2["updates"].append(cu)
r2["mempool_updates"] = []
U.advance_tip(ch_conf, TIP + 10, "x05")
ch_conf["blocks"][U.h32("x05-blk")] = H_CONF
vF2 = verifier()
jF2 = fresh_journal(vF2)
R.check("X-05: fresh verifier refuses after confirmation", invoke(vF2, jF2, ch_conf), ("REFUSE", "NAME_ROLE_CHANGED"))
R.check("X-05: stateful verifier agrees (same verdict)", invoke(vS, jS_x05, ch_conf), ("REFUSE", "NAME_ROLE_CHANGED"))
R.check("X-05: journal epochs differ (stateful tip+1 vs fresh h') -- content drift only", (role_closures(jS_x05), role_closures(jF2)), ([TIP + 1], [H_CONF]))
R.note("X-05: the stale epoch only short-circuits grants with recent_block < tip+1 <= h', which the live rule refuses anyway "
       "(confirmed change at h' > recent_block); grants in [tip+1, h') reach the live rule, refuse, and raise the closure to h' "
       "(_closure_is_subsumed, seallink_verifier.py:2151-2154) => no verdict divergence: Class III")
R.note("N-22: CLASS I LOW (spec-mandated durable local acceleration; actor must hold an owner key)")
R.finish("CLASS I LOW CONFIRMED (N-22); X-05 CLASS III")
