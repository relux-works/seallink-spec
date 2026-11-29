#!/usr/bin/env python3
"""PoC (MEDIUM): Tier-2 pages ADMIT an expired name lineage and report its owner at a tip past NAME_EXPIRED.

SPEC-02 §2.1: "A name is live at tip height H iff its latest name operation confirmed at height h satisfies
               H < h + D (NAME_EXPIRED otherwise)."  Tier-1 enforces it (seallink_verifier.py:2154).
PROFILE-artifact-v1 §3: "Every seallink-tier2-name-history/1 page MUST enforce unbroken registration-to-tip chain
               continuity".

`verify_tier2_name_history_page` compares the verified header tip with the last name operation in exactly one page
shape — `updates == []` together with `next_cursor` (seallink_verifier.py:8213-8222, `prev_h >= prev_h_u +
name_expiry`). Every other shape returns ADMIT with `final_owner_policy` and a `verified_tip_height` that lies D or
more blocks past the last update:
  * a terminal page that carries >= 1 update            (branch 8227-8239: no tip/expiry comparison)
  * a has_more page that carries >= 1 update + next_cursor (branch 8207-8212: no tip/expiry comparison)
  * a terminal EMPTY continuation page                   (no branch taken at all)
So the lineage of a name that has expired (and may already be re-registered by somebody else under a different
`registration`) is still served as "owner = P at tip T". Regtest D = 30 keeps the PoC small; the logic is
network-independent (main: D = 36000). Exit 0 == reproduced.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from spv_kit import (  # noqa: E402
    extend, firstupdate_tx, key, name_new_tx, p2wpkh_spk, page, regtest_chain_start, sl, tier2_verifier,
    update_tx, verdict,
)

NAME = "id/poc-expiry"
sk, pk = key("spec4-expiry-owner")
spk = p2wpkh_spk(pk)
POL = {"kind": "key", "pk": pk}
rand = b"\x09" * 20
nn = name_new_tx(spk, NAME, rand)
fu = firstupdate_tx(nn, sk, pk, spk, NAME, rand, b"")
u1 = update_tx(fu, 0, sk, pk, spk, NAME, b"")

chain = regtest_chain_start(100)
extend(chain, 45, txs_at={101: [fu], 103: [u1]})
B = {b.height: b for b in chain}
txid = lambda raw: sl.parse_raw_tx(raw)["txid"]  # noqa: E731
REG = {"txid": txid(fu), "vout": 0}
hdrs = lambda lo, hi: [B[h].header_entry() for h in range(lo, hi + 1)]  # noqa: E731
P_FU, P_U1 = B[101].proof(0, nn), B[103].proof(0, fu)
NC = {"height": 103, "owner_policy": POL, "txid": txid(u1), "vout": 0}
CUR = {"cursor_txid": txid(u1), "cursor_vout": 0, "cursor_height": 103}

v = tier2_verifier()
D = v.binding_profile.name_expiry_blocks
LAST = 103
LIVE_TIP, DEAD_TIP = LAST + D - 1, LAST + D + 10
print(f"name_expiry_blocks D = {D}; last name operation at height {LAST}; the name is expired at every tip >= {LAST + D}")
print()
ok = True


def show(label: str, pg: dict, want: tuple[str, str | None]) -> None:
    global ok
    r = v.verify_tier2_name_history_page(pg, POL)
    owner = "P" if r.details.get("final_owner_policy") == POL else r.details.get("final_owner_policy")
    got = (r.verdict, r.refusal_code)
    print(f"  {label:78s} -> {verdict(r):28s} tip={r.details.get('verified_tip_height')} final_owner={owner}")
    ok &= got == want


print("Controls (the one shape that does check expiry; and live tips):")
show(f"bridging page (updates=[], next_cursor), headers ..{LIVE_TIP} (live)", page(NAME, REG, hdrs(104, LIVE_TIP), [], has_more=True, next_cursor=NC, **CUR), ("ADMIT", None))
show(f"bridging page (updates=[], next_cursor), headers ..{LAST + D} (expired)", page(NAME, REG, hdrs(104, LAST + D), [], has_more=True, next_cursor=NC, **CUR), ("REFUSE", "TICKET_PROOF_INVALID"))
show(f"terminal page [FU, U1], headers ..{LIVE_TIP} (live)", page(NAME, REG, hdrs(100, LIVE_TIP), [P_FU, P_U1]), ("ADMIT", None))
print()
print(f"Expired at the verified tip ({DEAD_TIP} >= {LAST + D}) but ADMITted:")
show(f"terminal page [FU, U1], headers ..{DEAD_TIP}", page(NAME, REG, hdrs(100, DEAD_TIP), [P_FU, P_U1]), ("ADMIT", None))
show(f"has_more page [FU, U1] + next_cursor, headers ..{DEAD_TIP}", page(NAME, REG, hdrs(100, DEAD_TIP), [P_FU, P_U1], has_more=True, next_cursor=NC), ("ADMIT", None))
show(f"terminal EMPTY continuation page (cursor=U1@{LAST}), headers ..{DEAD_TIP}", page(NAME, REG, hdrs(104, DEAD_TIP), [], **CUR), ("ADMIT", None))

print()
if ok:
    print("[CONFIRMED] three of four page shapes ADMIT a lineage whose last update is >= D blocks below verified_tip_height "
          "(Tier-1 would answer NAME_EXPIRED)")
    sys.exit(0)
print("[NOT-REPRODUCED]")
sys.exit(1)
