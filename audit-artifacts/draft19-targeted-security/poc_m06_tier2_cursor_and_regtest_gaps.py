#!/usr/bin/env python3
"""PoC M-06 (MEDIUM): Tier-2 SPV `expected_cursor` Missing Schema/Name/Registration Validation
+ Regtest Unseeded `has_more` `< 11` Header Page-1 -> Page-2 Deadlock.

Proves:
  (a) `verify_tier2_name_history_page` does NOT validate `expected_cursor` against `NameHistoryCursor`
      schema and treats `name` & `registration` as optional (`seallink_verifier.py:11038-11051`):
      when a caller supplies a 5-field `expected_cursor` (without `name`/`registration`), a malicious
      terminal `updates == []` page can forge arbitrary `name` (`"id/forged-other-name"`) and
      `registration` (`"ff"*32:99`) and receive `ADMIT`!
  (b) Regtest unseeded Page 1 starting at height 11 with 2 headers, non-empty `updates`, `has_more=True`,
      and omitted `next_header_checkpoint` ADMITs and returns `next_header_checkpoint` with
      `len(recent_11_times) == 2`, which Page 2 immediately refuses with `TICKET_PROOF_INVALID`!

Refs:
  - tools/seallink_verifier.py:10908, 10962, 11038-11051
  - schemas/profile-artifact.schema.json:101

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_draft11_suite as bd11
import build_draft13_suite as bd13
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def main() -> int:
    k1 = rm._kp("poc-m06-k1")
    p1 = {"kind": "key", "pk": k1["comp"]}
    t0 = 1795220000

    pr1, hdr1 = bd11._build_synthetic_spv_proof(
        "m06-u1", p1, [k1["sk"]], "id/real-name", "{}",
        op_kind="NAME_FIRSTUPDATE", block_height=11, block_time=t0,
    )
    pr2, hdr2 = bd11._build_synthetic_spv_proof(
        "m06-u2", p1, [k1["sk"]], "id/real-name", "{}",
        op_kind="NAME_UPDATE", block_height=12, block_time=t0 + 60,
        prev_raw_override=bytes.fromhex(pr1["tx_hex"]), prev_block_hash_le=sl.dsha256(hdr1),
    )
    tx1_id = sl.parse_raw_tx(bytes.fromhex(pr1["tx_hex"]))["txid"]
    tx2_id = sl.parse_raw_tx(bytes.fromhex(pr2["tx_hex"]))["txid"]

    pg1 = bd13._mk_t2_page(
        "id/real-name", [pr1, pr2],
        registration={"txid": tx1_id, "vout": 0},
        headers=[{"header_hex": hdr1.hex(), "height": 11}, {"header_hex": hdr2.hex(), "height": 12}],
        has_more=True,
        next_cursor={
            "height": 12, "name": "id/real-name", "owner_policy": p1,
            "registration": {"txid": tx1_id, "vout": 0}, "registration_height": 11,
            "txid": tx2_id, "vout": 0,
        },
    )
    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=pg1["genesis"],
        enabled_modules={"core", "artifact-notarization"},
        require_jsonschema=True,
    )

    # ------------------------------------------------------------------
    # (a) 5-field expected_cursor allows terminal updates=[] page to forge name & registration!
    # ------------------------------------------------------------------
    full_cursor = {
        "height": 12, "name": "id/real-name", "owner_policy": p1,
        "registration": {"txid": tx1_id, "vout": 0}, "registration_height": 11,
        "txid": tx2_id, "vout": 0,
    }
    five_field_cursor = {k: full_cursor[k] for k in ("height", "owner_policy", "registration_height", "txid", "vout")}

    forged_pg2 = bd13._mk_t2_page(
        "id/forged-other-name", [],
        registration={"txid": "ff" * 32, "vout": 99},
        headers=[{"header_hex": hdr2.hex(), "height": 12}],
        cursor_height=12, cursor_txid=tx2_id, cursor_vout=0, cursor_owner_policy=p1,
        has_more=False,
    )

    # Negative control A: Full 7-field cursor (with name & registration) properly rejects forged page!
    r_neg_a = v.verify_tier2_name_history_page(
        forged_pg2, expected_owner_policy=p1, expected_cursor=full_cursor, current_time=t0 + 120
    )
    assert r_neg_a.verdict == "REFUSE" and r_neg_a.refusal_code == "TICKET_PROOF_INVALID", r_neg_a
    print(f"[NEG-A] 7-field expected_cursor (with name+reg) rejects forged terminal page: {r_neg_a.refusal_code}")

    # Positive control A: 5-field expected_cursor (omitting name+reg) ADMITS forged name & registration!
    r_pos_a = v.verify_tier2_name_history_page(
        forged_pg2, expected_owner_policy=p1, expected_cursor=five_field_cursor, current_time=t0 + 120
    )
    assert r_pos_a.verdict == "ADMIT", f"[POS-A] Expected ADMIT with forged name/reg, got {r_pos_a}"
    assert r_pos_a.details["name"] == "id/forged-other-name"
    print(f"[POS-A] 5-field expected_cursor ADMITTED forged terminal page: details['name']={r_pos_a.details['name']!r} (forged reg ff..ff:99 accepted!)")

    # ------------------------------------------------------------------
    # (b) Regtest unseeded Page 1 (height=11, 2 headers, has_more=True) emits unusable next_header_checkpoint!
    # ------------------------------------------------------------------
    r_pg1 = v.verify_tier2_name_history_page(pg1, expected_owner_policy=p1, current_time=t0 + 120)
    assert r_pg1.verdict == "ADMIT", r_pg1
    nhc = r_pg1.details["next_header_checkpoint"]
    assert len(nhc["recent_11_times"]) == 2, nhc

    # Feed Page 1's own returned `next_header_checkpoint` + `next_cursor` into Page 2 -> REFUSE TICKET_PROOF_INVALID!
    pr3, hdr3 = bd11._build_synthetic_spv_proof(
        "m06-u3", p1, [k1["sk"]], "id/real-name", "{}",
        op_kind="NAME_UPDATE", block_height=13, block_time=t0 + 120,
        prev_raw_override=bytes.fromhex(pr2["tx_hex"]), prev_block_hash_le=sl.dsha256(hdr2),
    )
    pg2_honest = bd13._mk_t2_page(
        "id/real-name", [pr3],
        registration={"txid": tx1_id, "vout": 0},
        headers=[{"header_hex": hdr3.hex(), "height": 13}],
        has_more=False,
    )
    r_pg2 = v.verify_tier2_name_history_page(
        pg2_honest,
        expected_owner_policy=p1,
        trusted_checkpoint=nhc,
        expected_cursor=r_pg1.details["next_cursor"],
        current_time=t0 + 180,
    )
    assert r_pg2.verdict == "REFUSE" and r_pg2.refusal_code == "TICKET_PROOF_INVALID", r_pg2
    print(f"[POS-B] Unseeded regtest Page 1 ADMITTED with len(recent_11_times)={len(nhc['recent_11_times'])} -> Page 2 DEADLOCKED: {r_pg2.refusal_code}!")

    print("PASS: M-06 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
