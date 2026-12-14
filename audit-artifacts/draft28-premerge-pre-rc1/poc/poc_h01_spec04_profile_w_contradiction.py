#!/usr/bin/env python3
"""
PoC for H-01: Direct normative contradiction inside SPEC-04 on status_seal
Witness Profile W refusal code (SPEC-04:49 vs SPEC-04:96) + underivable
historical binding_seal/status_seal funding refusal code (SPEC-05:107).

Runs on unmodified commit 59b1cd426a31261d7477f2fe73a1afec7c4ec3bb and proves:
  1. SPEC-04:49 and SPEC-04:96 make directly contradicting normative statements
     on live status_seal Witness Profile W failures.
  2. Executing the 5 pinned draft.28 vectors against tools/seallink_verifier.py
     returns CHAIN_TX_CONSTRUCTION (matching SPEC-04:49), contradicting
     SPEC-04:96 (ORIGIN_STATUS_INCOMPLETE) and omitted in SPEC-05:107.
  3. Executing live roster/recovery Profile W vectors returns
     ORIGIN_STATUS_INCOMPLETE (matching SPEC-04:96).
"""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402


def main() -> int:
    spec04 = (ROOT / "spec/SPEC-04-origin-and-guardianship.md").read_text("utf-8").splitlines()
    spec05 = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text("utf-8").splitlines()

    line49 = spec04[48]
    line96 = spec04[95]
    line107 = spec05[106]

    assert "A status spend outside Witness Profile W returns `CHAIN_TX_CONSTRUCTION`." in line49
    assert (
        "Invalid Witness Profile W on a `status_seal` or `roster_seal` spine yields "
        "`ORIGIN_STATUS_INCOMPLETE` during live evaluation." in line96
    )
    assert "confirmed `binding_seal` and `status_seal` UTXOs at `<= h_anchor` [failing closed `ORIGIN_STATUS_INCOMPLETE` if missing/unconfirmed]" in line107

    print("Confirmed normative text contradiction:")
    print("  SPEC-04:49  -> status spend outside Witness Profile W returns CHAIN_TX_CONSTRUCTION")
    print("  SPEC-04:96  -> Invalid Witness Profile W on a status_seal or roster_seal spine yields ORIGIN_STATUS_INCOMPLETE during live evaluation")
    print("  SPEC-05:107 -> historical binding_seal/status_seal lists only ORIGIN_STATUS_INCOMPLETE (omits CHAIN_TX_CONSTRUCTION for Profile W)")

    shard1 = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text("utf-8"))
    by_id = {c["id"]: c for c in shard1["cases"]}

    # 3 live status_seal spend vectors (contradicting SPEC-04:96) + 2 historical funding vectors (underivable from SPEC-05:107)
    chain_tx_cases = [
        "d28-capacity-spend-sighash",
        "d28-terminal-status-partial-sighash",
        "d28-end-after-capacity-profile-w",
        "d28-historical-binding-funding",
        "d28-historical-status-funding",
    ]
    incomplete_cases = [
        "d28-roster-funding-sighash",
        "d28-revision-spend-sighash",
        "d28-recovery-funding-sighash",
    ]

    print("\nPinned draft.28 vectors returning CHAIN_TX_CONSTRUCTION:")
    for cid in chain_tx_cases:
        c = by_id[cid]
        ok, detail = bss.execute_security_case(c)
        assert ok, f"{cid} failed: {detail}"
        assert c["expected_refusal"] == "CHAIN_TX_CONSTRUCTION"
        print(
            f"  [PASS] {cid:38s} at_height={c['inputs'].get('at_height')} "
            f"hist_only={c['inputs'].get('historical_existence_only')} -> REFUSE/CHAIN_TX_CONSTRUCTION"
        )

    print("\nPinned draft.28 vectors returning ORIGIN_STATUS_INCOMPLETE:")
    for cid in incomplete_cases:
        c = by_id[cid]
        ok, detail = bss.execute_security_case(c)
        assert ok, f"{cid} failed: {detail}"
        assert c["expected_refusal"] == "ORIGIN_STATUS_INCOMPLETE"
        print(f"  [PASS] {cid:38s} -> REFUSE/ORIGIN_STATUS_INCOMPLETE")

    print("\nPROVEN H-01: A clean-room impl following SPEC-04:96 and SPEC-05:107 diverges on 5 pinned draft.28 vectors.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
