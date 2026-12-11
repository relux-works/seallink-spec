#!/usr/bin/env python3
"""N-12 — a short reorg that re-mines a sibling seal tx T_j into the 0x02 anchor block A permanently
invalidates the batch grant (Class I).

Spec: SPEC-02:212 — in any grant anchor A, "the ONLY inputs of A permitted to have prevout_confirmed_height
== h_A are the explicitly presented grant's own linkage output ... Every other input of A (including sibling
grant inputs in multi-leaf 0x02 batches) MUST ... satisfy strictly prevout_confirmed_height < h_A"
(-> CHAIN_TX_CONSTRUCTION, registry retryable=false).  The only reorg guidance is a SHOULD that FUNDING coins
be >= 6 deep; nothing tells the issuer to bury T_j before broadcasting A, and nothing re-admits once the
reorged order is final.  Reference: tools/seallink_verifier.py:22131-22146 (_verify_issuance_anchor_live).

Fixture: the published ADMIT vector d19-dec5-0x02-sibling-linkage-prev-height-admit (honest issuer: own
linkage T_i at 749995, sibling linkage T_j at 749997 = h_A - 1, anchor A at 749998).
Exploit: the verifier's own node after a 2-block reorg in which a pool re-mines T_j inside A's block
(both consensus-valid: T_j precedes A in the block).  Positive: the honest leaf's invocation -> REFUSE
CHAIN_TX_CONSTRUCTION (permanently; non-retryable).  Negative control: the un-reorged chain -> ADMIT.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H = U.H
R = H.Result("N-12")
BASE = H.case("d19-dec5-0x02-sibling-linkage-prev-height-admit")
ch = BASE["inputs"]["chain"]
anchor_txid = next(t for t, x in ch["txs"].items()
                   if any(o.get("script_pubkey_hex", "").startswith("6a05534c4e4b02") for o in x.get("outputs", {}).values()))
A = ch["txs"][anchor_txid]
h_A = A["confirmed_height"]
sib = next(i for i in A["inputs"] if ch["txs"][i["prev_txid"]]["confirmed_height"] == h_A - 1)
T_j = sib["prev_txid"]

R.check("negative control: honest chain (T_j at h_A-1) -> ADMIT", H.run(BASE), ("ADMIT", None))

reorg = copy.deepcopy(BASE)
rch = reorg["inputs"]["chain"]
rch["txs"][T_j].update(confirmed_height=h_A, block_hash=A["block_hash"])
if "block_time" in A:
    rch["txs"][T_j]["block_time"] = A["block_time"]
R.check("EXPLOIT: after a 2-block reorg re-mining T_j in A's block -> CHAIN_TX_CONSTRUCTION", H.run(reorg), ("REFUSE", "CHAIN_TX_CONSTRUCTION"))
with open(os.path.join(U.H.REPO, "registry", "refusal-codes.json"), encoding="utf-8") as f:
    reg = json.load(f)
codes = reg.get("codes") or reg.get("refusal_codes") or reg
ent = next((c for c in codes if isinstance(c, dict) and c.get("code") == "CHAIN_TX_CONSTRUCTION"), None)
R.check("registry: CHAIN_TX_CONSTRUCTION retryable", ent and ent.get("retryable"), False)
R.note(f"anchor {anchor_txid[:12]} h_A={h_A}; sibling seal tx {T_j[:12]} moved {h_A - 1} -> {h_A}")
R.finish("CLASS I LOW CONFIRMED")
