#!/usr/bin/env python3
"""
PoC for H-S5-08 (Class I — Confirmed Spec + Implementation Exploit, HIGH):
`FencedJournal` continuity & recovery defects (`tools/seallink_verifier.py:1324-1360, 1461-1463,
1532-1555, 1808-1842`):
  Exploit A — Unverified `Pending` 1-entry catch-up permanently poisons external CAS witness:
    `check_continuity()` (L1347-1352) and `append()` (L1538-1541) advance the authoritative
    `external_witness["pos"]` and `external_witness["commitment"]` whenever
    `self.pos == witness_pos + 1 and entries[-1]["prev_commitment"] == witness_commitment`
    WITHOUT verifying `journal_commit_step(witness_commitment, entries[-1]) == self.commitment`!
    A corrupted/tampered local commitment `"de"*32` silently overwrites the external CAS witness
    and returns `None` (healthy)!
  Exploit B — External witness ahead (`witness_pos > store.pos`) misclassification & internal split:
    `check_continuity()` (L1355) & `append()` with `external_witness` (L1536) return `JOURNAL_FENCED`,
    WHEREAS `append()` without `external_witness` (L1552) raises `JOURNAL_LOST`, AND
    `registry/refusal-codes.json` L57 defines `JOURNAL_LOST` for witness ahead of local store!
  Exploit C — Unchecked `recovery` / `boundary` clearance:
    `append("recovery")` accepts `new_write_token <= prev_write_token` (`5 -> 1`!) AND accepts
    a forged `boundary_header_time = fenced_at + 7201` with ZERO `ChainView` validation,
    immediately setting `recovery_boundary_cleared = True` (even bypassing a pending fence via a
    second `recovery` entry at L1533!).
  Spec-Only D (Class II): `SPEC-06 §4` Step 10c omits the post-recovery `single_use` cutoff
    `spend_h <= recovery_boundary_height`, while `evaluate_single_use_seal` L3159 enforces `SEAL_SPENT`.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import FencedJournal, jsonschema_available

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(lbl: str) -> str:
    return sl.sha256(f"poc-s5-08:{lbl}".encode("utf-8")).hex()


def main() -> int:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"
    scope = ("main", GENESIS)

    # --- EXPLOIT A: Corrupted Pending 1-entry catch-up permanently poisons external CAS witness ---
    cas_a: dict[str, Any] = {}
    j_a = FencedJournal(_h32("j-a"), external_witness=cas_a, write_token=1, chain_scope=scope)
    # Commit 1 honest entry
    j_a.append("nonce", {"expires_at": 1770000500, "invocation_id": _h32("inv1"), "nonce": "1" * 64, "scope": "auth"})
    c1 = j_a.commitment
    assert cas_a["pos"] == 1 and cas_a["commitment"] == c1

    # Simulate a crash/corruption after local append #2 (before CAS advance) where local commitment is corrupted
    # AND entries[-1] body was tampered (does NOT match journal_commit_step(c1, entries[-1]))!
    j_a.append("nonce", {"expires_at": 1770000600, "invocation_id": _h32("inv2"), "nonce": "2" * 64, "scope": "auth"}, check_external_witness=False)
    forged_commit = "de" * 32
    j_a.entries[-1]["body"]["nonce"] = "f" * 64  # tampered entry!
    j_a.commitment = forged_commit
    # External CAS witness is still at honest (pos=1, commitment=c1)
    assert cas_a["pos"] == 1 and cas_a["commitment"] == c1
    assert sl.journal_commit_step(c1, j_a.entries[-1]) != forged_commit

    # Calling check_continuity() BLINDLY overwrites authoritative external CAS witness with forged_commit and returns None!
    cont = j_a.check_continuity()
    assert cont is None, f"Expected poisoned catch-up to return None, got {cont}"
    assert cas_a["pos"] == 2 and cas_a["commitment"] == forged_commit, (
        f"Expected external CAS witness to be poisoned with {forged_commit}, got {cas_a}"
    )

    # --- EXPLOIT B: witness_pos > store.pos refusal contradiction (JOURNAL_FENCED vs JOURNAL_LOST) ---
    # 1. With external_witness: check_continuity -> JOURNAL_FENCED, append -> PermissionError(JOURNAL_FENCED)
    cas_b: dict[str, Any] = {}
    j_b1 = FencedJournal(_h32("j-b1"), external_witness=cas_b, write_token=1, chain_scope=scope)
    cas_b["pos"] = 5
    assert j_b1.check_continuity() == "JOURNAL_FENCED"
    try:
        j_b1.append("nonce", {"expires_at": 1770000500, "invocation_id": _h32("invb1"), "nonce": "3" * 64, "scope": "auth"})
        raise AssertionError("expected PermissionError")
    except PermissionError as exc:
        assert "JOURNAL_FENCED" in str(exc)

    # 2. Without external_witness dict (witness_pos > pos): check_continuity -> JOURNAL_FENCED, BUT append -> RuntimeError(JOURNAL_LOST)!
    j_b2 = FencedJournal(_h32("j-b2"), write_token=1, chain_scope=scope)
    j_b2.witness_pos = 5
    assert j_b2.check_continuity() == "JOURNAL_FENCED"
    try:
        j_b2.append("nonce", {"expires_at": 1770000500, "invocation_id": _h32("invb2"), "nonce": "4" * 64, "scope": "auth"})
        raise AssertionError("expected RuntimeError")
    except RuntimeError as exc:
        assert "JOURNAL_LOST" in str(exc), f"Expected internal JOURNAL_FENCED vs JOURNAL_LOST split, got {exc}"

    # 3. Verify registry/refusal-codes.json L57 itself says JOURNAL_LOST for witness ahead of store!
    rc_reg = json.loads((ROOT / "registry/refusal-codes.json").read_text(encoding="utf-8"))
    jl_desc = next(e["description"] for e in rc_reg["codes"] if e["code"] == "JOURNAL_LOST")
    assert "ahead" in jl_desc.lower() or "rollback" in jl_desc.lower()

    # --- EXPLOIT C: Unchecked recovery token regression & forged ChainView-free clearance ---
    j_c = FencedJournal(_h32("j-c"), write_token=1, chain_scope=scope)
    # 1. Recovery with DECREASING write_token (prev=10 -> new=1!) and boundary_header_time <= fenced_at + 7200 (fenced!)
    j_c.append(
        "recovery",
        {
            "boundary_header_time": 1770000100,
            "boundary_height": 750000,
            "fenced_at": 1770000000,
            "new_write_token": 1,   # <= prev_write_token (10)!!
            "prev_write_token": 10,
        },
    )
    assert j_c.recovery_boundary_cleared is False
    assert j_c.check_continuity() == "JOURNAL_FENCED"
    # 2. Bypass pending boundary wait immediately using a SECOND recovery entry (or forged boundary entry) with fabricated header_time = fenced_at + 7201 (zero ChainView check!)
    j_c.append(
        "recovery",
        {
            "boundary_header_time": 1770007201,  # forged, never checked against ChainView!
            "boundary_height": 1,
            "fenced_at": 1770000000,
            "new_write_token": 1,
            "prev_write_token": 10,
        },
    )
    assert j_c.recovery_boundary_cleared is True
    assert j_c.check_continuity() is None, "Forged recovery cleared fence with zero ChainView & regressed write_token!"

    # --- NEGATIVE CONTROL: Honest 1-entry Pending catch-up with genuine step commitment & normal write_token fencing ---
    cas_nc: dict[str, Any] = {}
    j_nc = FencedJournal(_h32("j-nc"), external_witness=cas_nc, write_token=1, chain_scope=scope)
    j_nc.append("nonce", {"expires_at": 1770000500, "invocation_id": _h32("inc1"), "nonce": "5" * 64, "scope": "auth"})
    j_nc.append("nonce", {"expires_at": 1770000600, "invocation_id": _h32("inc2"), "nonce": "6" * 64, "scope": "auth"}, check_external_witness=False)
    assert j_nc.check_continuity() is None and cas_nc["pos"] == 2 and cas_nc["commitment"] == j_nc.commitment
    # Stale write_token DOES properly fail with JOURNAL_FENCED:
    cas_nc["active_write_token"] = 2
    assert j_nc.check_continuity() == "JOURNAL_FENCED"

    print("PASS H-S5-08 (Class I, HIGH): Unverified Pending catch-up poisons external CAS witness; witness_pos>pos splits JOURNAL_FENCED/JOURNAL_LOST; recovery/boundary accept regressed write_token & forged ChainView-free clearance.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
