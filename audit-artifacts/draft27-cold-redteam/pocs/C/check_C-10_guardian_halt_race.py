#!/usr/bin/env python3
"""C-10 (CLASS III check) — guardian halt vs 0x07 anchor race.

Hypothesis: a stateful verifier that saw the halt in the mempool (durable guardian_slot closure
with observed_height <= h_anchor) refuses a ward contract anchored before the halt CONFIRMS, while
a cold verifier admits — a permanent split.

Reference (published fixture d27-sbug013-hist-guardian-slot-closure-le-hanchor-refuse, h_anchor =
750050): the spend-first slot walk (SPEC-04:129) consults the confirmed on-chain spend BEFORE the
journal closure, so once the halt confirms at h2 > h_anchor every verifier (warm-with-early-closure,
cold, warm-with-late-closure) evaluates the slot as active at h_anchor and ADMITs: no split.
The only divergence left is the designed one: an evicted halt that NEVER confirms keeps the slot
`halted` for verifiers that saw it (SPEC-04:129/:146 "evicted or reorged halt NEVER resurrects the
revoked guardian") while cold verifiers admit; the disposer re-broadcasting the halt re-converges.
Exit 0 = defence verified (hypothesis NOT reproduced).
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import GEN, H, finalize, h32, kp, rm, spk_hex, sv  # noqa: E402

R = H.Result("C-10")
c0 = H.case("d27-sbug013-hist-guardian-slot-closure-le-hanchor-refuse")
inp0 = c0["inputs"]
body0 = inp0["journal"]["initial_entries"][0]["body"]
op = body0["subject"]["outpoint"]
slot_spk = inp0["chain"]["txs"][op["txid"]]["outputs"]["0"]["script_pubkey_hex"]


def _find_pol(o):
    if isinstance(o, dict):
        if o.get("kind") in ("key", "multisig", "branch"):
            try:
                if spk_hex(o) == slot_spk:
                    return o
            except Exception:
                pass
        for v in o.values():
            r = _find_pol(v)
            if r:
                return r
    elif isinstance(o, list):
        for v in o:
            r = _find_pol(v)
            if r:
                return r
    return None


slot_pol = _find_pol(inp0["origin_bundle"])
H_A = inp0["anchor_height"]


def scenario(obs_h, halt_at, with_journal, tag):
    c = copy.deepcopy(c0)
    ch = c["inputs"]["chain"]
    htx = None
    if halt_at is not None:
        htx = h32(f"c10-halt-{tag}")
        ch["txs"][op["txid"]]["outputs"]["0"]["spent_by_txid"] = htx
        ch["txs"][htx] = {"block_hash": h32(f"c10-hblk-{tag}"), "confirmed_height": halt_at, "inputs": [rm.make_policy_input(op["txid"], 0, slot_pol)],
                          "outputs": {"0": {"script_pubkey_hex": spk_hex({"kind": "key", "pk": kp("c10-disposer")["comp"]})}}}
    if with_journal:
        j = sv.FencedJournal(h32(f"c10-j-{tag}"), chain_scope=("main", GEN))
        j.append("closure", {**body0, "observed_height": obs_h, "spend_txid": htx or body0.get("spend_txid")}, check_external_witness=False)
        c["inputs"]["journal"] = {"chain_scope": ["main", GEN], "journal_id": j.journal_id, "initial_entries": copy.deepcopy(j.entries)}
    else:
        c["inputs"].pop("journal", None)
    finalize(c["inputs"], positive=False)
    return H.run(c)


R.check("V1 warm: mempool halt seen at h_anchor-1, halt confirms at h_anchor+10 -> converges", scenario(H_A - 1, H_A + 10, True, "v1"), ("ADMIT", None))
R.check("V2 cold: same chain -> ADMIT", scenario(None, H_A + 10, False, "v2"), ("ADMIT", None))
R.check("V3 warm: halt first seen when confirmed -> ADMIT", scenario(H_A + 10, H_A + 10, True, "v3"), ("ADMIT", None))
R.check("design residual: evicted halt never confirms, V1 (saw it) -> GUARDIAN_INACTIVE", scenario(H_A - 1, None, True, "v4"), ("REFUSE", "GUARDIAN_INACTIVE"))
R.check("design residual: evicted halt never confirms, cold V2 -> ADMIT", scenario(None, None, False, "v5"), ("ADMIT", None))
R.note("spec: SPEC-04:104 (closure scoped to observed_height <= limit_h), SPEC-04:129 (spend-first slot walk), :146; SPEC-05:45 (D27-FIX-04.5)")
R.note("code: tools/seallink_verifier.py:10092-10110 (confirmed spend at h > limit_h -> slot active, journal not consulted), 10172-10185 (closure only when no spend visible)")
R.finish("CLASS III (hypothesised permanent split NOT reproduced; only the designed evicted-halt deny-wins divergence remains)")
