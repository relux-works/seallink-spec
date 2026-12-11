#!/usr/bin/env python3
"""PoC for H-60 [Class I — HIGH]:
Attended recovery `recovery` / `boundary` 7200-second fence bypass & spec/schema/impl contradiction
(`seallink_verifier.py` L1623-1659):
  (1) 7200s wait bypass at `now = fenced_at + 1`: a non-tip block `H-1` carrying a consensus-valid
      +7201s timestamp clears `recovery_boundary_cleared = True` (`check_continuity() == None`) 1s
      after fencing!
  (2) `fenced_at = 0` immediate clearance: on an active journal with `recorded_at = 1795220000`,
      appending `recovery` with `fenced_at = 0` bypasses the 7200s wait immediately!
  (3) Spec-vs-Impl contradiction: `L1639`/`L1657` validates `boundary_header_time` / `header_time`
      against `chain.raw["block_times"][str(h)]` (BIP-113 `MTP(11)` per SPEC-02 §2.2), rejecting
      true `tip_header_time` (`CHAIN_FRAME_INVALID`), and `recovery` schema omits `block_hash`.
  (4) Negative control: `boundary` with `header_time == fenced_at + 7200` leaves
      `recovery_boundary_cleared == False` and `check_continuity() == "JOURNAL_FENCED"`.
"""
from __future__ import annotations

import sys
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(lbl: str) -> str:
    return sl.sha256(f"poc-h60:{lbl}".encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def mk_j(lbl: str) -> sv.FencedJournal:
    jid = h32(lbl)
    ew = {"journal_id": jid, "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "active_write_token": 1}
    j = sv.FencedJournal(journal_id=jid, chain_scope=("main", GENESIS), write_token=1, external_witness=ew, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ew["commitment"] = j.commitment
    return j


def main() -> int:
    fenced_at = 1795220000
    now_1s = fenced_at + 1
    tip_h = 750000
    # Non-tip block H-1 has timestamp fenced_at + 7201 (still within consensus +2h from now_1s!)
    # while tip_header_time at H is now_1s - 10 (different from block_times[str(tip_h)] MTP!).
    cv = sv.ChainView({
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": bh(tip_h),
        "tip_header_time": now_1s - 10,
        "tip_median_time_past": fenced_at + 7201,
        "now": now_1s,
        "blocks": {bh(tip_h - 1): tip_h - 1, bh(tip_h): tip_h},
        "block_times": {str(tip_h - 1): fenced_at + 7201, str(tip_h): fenced_at + 7200},
    })

    # POSITIVE 1: 7200s wait bypassed 1 second after fencing via non-tip block H-1 (+7201s)!
    j1 = mk_j("j60-1")
    j1.append("recovery", {"boundary_header_time": fenced_at, "boundary_height": tip_h - 2, "fenced_at": fenced_at, "new_write_token": 2, "prev_write_token": 1}, chain=cv)
    assert j1.recovery_boundary_cleared is False and j1.check_continuity() == "JOURNAL_FENCED"
    j1.append("boundary", {"block_hash": bh(tip_h - 1), "block_height": tip_h - 1, "header_time": fenced_at + 7201}, chain=cv)
    assert j1.recovery_boundary_cleared is True and j1.check_continuity() is None
    print(f"PASS [positive 1 — 7200s bypass @ now=fenced_at+1]: non-tip H-1 cleared recovery fence immediately (check_continuity={j1.check_continuity()})")

    # POSITIVE 2: `fenced_at = 0` on active journal clears 7200s fence immediately!
    j2 = mk_j("j60-2")
    j2.append("nonce", {"expires_at": fenced_at + 600, "invocation_id": h32("inv"), "nonce": h32("n"), "scope": "owner-command"})
    j2.append("recovery", {"boundary_header_time": fenced_at + 7200, "boundary_height": tip_h, "fenced_at": 0, "new_write_token": 2, "prev_write_token": 1}, chain=cv)
    assert j2.recovery_boundary_cleared is True and j2.check_continuity() is None
    print(f"PASS [positive 2 — fenced_at=0 bypass]: recovery with fenced_at=0 cleared fence immediately (check_continuity={j2.check_continuity()})")

    # POSITIVE 3: Spec-vs-Impl contradiction — true tip_header_time rejected (CHAIN_FRAME_INVALID) because L1657 compares against block_times (MTP)!
    cv3 = sv.ChainView({
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": bh(tip_h),
        "tip_header_time": fenced_at + 7500,   # true header_time > fenced_at + 7200
        "tip_median_time_past": fenced_at + 7100,
        "now": fenced_at + 7600,
        "blocks": {bh(tip_h): tip_h},
        "block_times": {str(tip_h): fenced_at + 7100},  # BIP-113 MTP(11) != tip_header_time
    })
    j3 = mk_j("j60-3")
    j3.append("recovery", {"boundary_header_time": fenced_at, "boundary_height": tip_h - 1, "fenced_at": fenced_at, "new_write_token": 2, "prev_write_token": 1}, chain=cv3)
    rejected_hdr = False
    try:
        j3.append("boundary", {"block_hash": bh(tip_h), "block_height": tip_h, "header_time": fenced_at + 7500}, chain=cv3)
    except ValueError as exc:
        assert "CHAIN_FRAME_INVALID" in str(exc)
        rejected_hdr = True
    assert rejected_hdr, "Expected CHAIN_FRAME_INVALID when passing true tip_header_time != block_times[tip_h]"
    print("PASS [positive 3 — header_time vs MTP contradiction]: true tip_header_time rejected with CHAIN_FRAME_INVALID (L1657 checks block_times MTP)")

    # NEGATIVE CONTROL: Boundary with header_time == fenced_at + 7200 (not strictly >) keeps journal JOURNAL_FENCED!
    j_neg = mk_j("j60-neg")
    j_neg.append("recovery", {"boundary_header_time": fenced_at, "boundary_height": tip_h - 1, "fenced_at": fenced_at, "new_write_token": 2, "prev_write_token": 1}, chain=cv)
    j_neg.append("boundary", {"block_hash": bh(tip_h), "block_height": tip_h, "header_time": fenced_at + 7200}, chain=cv)
    assert j_neg.recovery_boundary_cleared is False and j_neg.check_continuity() == "JOURNAL_FENCED"
    print(f"PASS [negative control]: boundary header_time == fenced_at + 7200 remains fenced -> check_continuity()={j_neg.check_continuity()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
