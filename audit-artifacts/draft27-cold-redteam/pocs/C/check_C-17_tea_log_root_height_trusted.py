#!/usr/bin/env python3
"""C-17 (CLASS III check) — the TEA's `log_root_height` is trusted, not chain-checked, on the TEA
path (it is only cross-checked when the walk reaches the root seq-1 transaction directly).

Probe: 4-checkpoint log (build_draft22_suite._mk_4cp_log) with a TEA at seq 2.  A TEA whose
log_root_height is off by +5 is still accepted (head seq 4 ADMITs with valid TEA proofs), whereas a
TEA at seq 1 with a wrong log_root_height IS refused (direct cross-check).  This is the documented
trust model: SPEC-05:162 makes TrustedEpochAnchor a strictly verifier-local, operator-independent
policy input (never presenter-supplied), so an attacker cannot inject it; a wrong pin is a verifier
misconfiguration.  Exit 0 = behaviour matches the documented trust boundary (Class III).
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import H, run, sl  # noqa: E402
import build_draft22_suite as bd22  # noqa: E402
import build_draft24_suite as bd24  # noqa: E402

R = H.Result("C-17")
log4 = bd22._mk_4cp_log("c17chk", "notary", None)
L = log4["leaves"]


def head4(tea: dict, hip=None, hcp=None):
    inp = {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][3], "checkpoint_txid": log4["cp_txs"][3], "trusted_epoch_anchor": tea}
    if hip is not None:
        inp["head_inclusion_proof"] = hip
    if hcp is not None:
        inp["head_consistency_proof"] = hcp
    return run("log_checkpoint", inp)


tea2 = bd24._mk_tea_from_log4(log4, 1)
hip2, hcp2 = sl.rfc9162_inclusion_proof(L[:3], 1), sl.rfc9162_consistency_proof(L[:3], 1, 3)
R.check("TEA seq2 correct log_root_height -> ADMIT", head4(tea2, hip2, hcp2), ("ADMIT", None))
R.check("TEA seq2 log_root_height +5 (not chain-checked on TEA path) -> ADMIT", head4({**tea2, "log_root_height": tea2["log_root_height"] + 5}, hip2, hcp2), ("ADMIT", None))
tea1 = bd24._mk_tea_from_log4(log4, 0)
R.check("TEA seq1 (root seq-1 tx encountered directly) wrong log_root_height -> refused",
        head4({**tea1, "log_root_height": tea1["log_root_height"] + 5}, sl.rfc9162_inclusion_proof(L[:3], 0))[0], "REFUSE")
R.note("spec: SPEC-05:162 (TEA is verifier-local trusted policy, zero pre-anchor lookups), :163 item 1 (cross-check only when encountered)")
R.note("code: tools/seallink_verifier.py:11567-11712 (_validate_trusted_epoch_anchor), 13196-13208 (direct seq-1 height cross-check in _verify_0x14_utxo_chain)")
R.finish("CLASS III (trusted verifier-local policy input; documented boundary, not attacker-reachable)")
