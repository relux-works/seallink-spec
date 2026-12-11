#!/usr/bin/env python3
"""D-04 — The attended-recovery cutoff trusts an operator-supplied `fenced_at` and ANY confirmed boundary block:
`fenced_at = 0` (or the backup time) + an old confirmed block clears the fence immediately and moves the iat cutoff
behind the lost tail, so a pre-crash invocation whose nonce/receipt were lost is EXECUTED A SECOND TIME.

Spec: SPEC-06:215 — `fenced_at` constrained only by "monotonic fenced_at >= prev_fenced_at"; the boundary block only
has to "authenticate (block_height, block_hash, header_time) against a confirmed active-chain ChainView block header";
SPEC-06:216 cutoff = `iat < boundary_header_time`; SPEC-06:127-129 Step 2a `iat <= now < exp` (no lifetime bound,
schemas/invocation.schema.json Invocation.exp is an unbounded Uint53).
Code: tools/seallink_verifier.py FencedJournal.append recovery branch (fenced_at monotonicity + `bh <= tip` and
`block_times[bh] == bt` only) and the cutoff check in admit_and_reserve (`iat < recovery_boundary_header_time`).

Trust assumption (stated): requires the honest-but-careless operator / recovery tooling to supply a stale `fenced_at`
(e.g. 0, or the restored snapshot's last timestamp) and a boundary block from the backup era.  Nothing in the
spec or the reference rejects such a recovery entry; an attacker who can roll the store back (D-02 model) and who
holds a long-lived signed invocation gets it re-executed.  Negative control: an honest fenced_at (detection time)
with the same old block keeps the journal fenced, and after a proper boundary the replay is refused INVOKE_REPLAY.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sv, sl, rm = U.sv, U.sl, U.rm
R = U.Result("D-04")
SCOPE = ("main", U.GENESIS_MAIN)


def witness(jid: str, token: int) -> dict:
    return {"journal_id": jid, "network": SCOPE[0], "genesis": SCOPE[1], "pos": 0,
            "commitment": sl.journal_commit_init(jid, *SCOPE), "active_write_token": token}


def chain_later(base: dict, dt: int, dh: int) -> dict:
    c = copy.deepcopy(base)
    for k in ("now", "tip_header_time", "tip_median_time_past", "tip_first_sight", "clock_watermark"):
        c[k] = int(c[k]) + dt
    newh = c["tip_height"] + dh
    newhash = U.h32(f"d04-tip-{newh}")
    c.setdefault("blocks", {})[newhash] = newh
    rm.sync_chain_tip(c, newh, newhash)
    c.setdefault("block_times", {})[str(newh)] = c["tip_median_time_past"]
    return c


fx = U.base_inv_fx()
base = U.normalize_inputs(fx)
ch1 = base["chain"]
T1 = ch1["now"]
v = U.verifier()
p = copy.deepcopy(base["invocation"]["payload"])
p.update({"nonce": U.h32("d04-X"), "iat": T1 - 5, "exp": T1 + 30 * 86400})   # long-lived signed invocation X
X = sl.sign_envelope(p, [fx["_keys"]["agent_req"]["sk"]])


def call(j, env, chain) -> tuple:
    i = copy.deepcopy(base)
    i["invocation"], i["chain"] = env, chain
    r = U.invoke(v, i, j)
    return (r.verdict, r.refusal_code)


# Epoch 1: X executes (reservation committed, witness advanced); the backup predates X.
jidA = U.h32("d04-journal-A")
W1 = witness(jidA, 1)
J1 = sv.FencedJournal(jidA, external_witness=W1, write_token=1, chain_scope=SCOPE)
R.check("X admitted before the crash", call(J1, X, ch1), ("ADMIT", None))
R.check("NEGATIVE CONTROL: X re-presented on the intact journal yields no second effect", call(J1, X, ch1), ("UNCERTAIN", None))
J1r = sv.FencedJournal.replay_persisted_entries(jidA, [], chain_scope=SCOPE, receipt_store={}, external_witness=W1, write_token=1)
R.check("store rolled back to the pre-X backup is fenced", J1r.check_continuity(), "JOURNAL_FENCED")

# Recovery 3 h later.  Old confirmed block 749000 (from the backup era) is a genuine active-chain header.
ch2 = chain_later(ch1, 3 * 3600, 18)
old_h = 749000
old_bt = next(u["block_time"] for u in ch2["names"]["id/alice"]["updates"] if u.get("confirmed_height") == old_h)
ch2["block_times"][str(old_h)] = old_bt
R.note(f"boundary block {old_h} time={old_bt}  <  X.iat={p['iat']}")


def start_anew(label: str, fenced_at: int):
    jid = U.h32(f"d04-journal-{label}")
    j = sv.FencedJournal(jid, external_witness=witness(jid, 2), write_token=2, chain_scope=SCOPE)
    j.append("recovery", {"fenced_at": fenced_at, "prev_write_token": 1, "new_write_token": 2,
                          "boundary_height": old_h, "boundary_header_time": old_bt}, chain=sv.ChainView(ch2))
    return j


Jc = start_anew("careless", 0)
R.check("[fenced_at=0] recovery with an old boundary block accepted and fence cleared immediately",
        (Jc.recovery_boundary_cleared, Jc.check_continuity()), (True, None))
R.check("[fenced_at=0] EXPLOIT: pre-crash invocation X executed a second time", call(Jc, X, ch2), ("ADMIT", None))

Jh = start_anew("honest", T1 + 60)
R.check("NEGATIVE CONTROL [fenced_at=detection time]: same old block does NOT clear the fence",
        (Jh.recovery_boundary_cleared, call(Jh, X, ch2)), (False, ("REFUSE", "JOURNAL_FENCED")))
tip_h = ch2["tip_height"]
tip_hash = next(hh for hh, ht in ch2["blocks"].items() if ht == tip_h)
Jh.append("boundary", {"block_height": tip_h, "block_hash": tip_hash, "header_time": ch2["block_times"][str(tip_h)]}, chain=sv.ChainView(ch2))
R.check("NEGATIVE CONTROL: after a boundary > fenced_at + 7200 the replay of X is refused", call(Jh, X, ch2), ("REFUSE", "INVOKE_REPLAY"))

R.finish("CLASS I LOW CONFIRMED")
