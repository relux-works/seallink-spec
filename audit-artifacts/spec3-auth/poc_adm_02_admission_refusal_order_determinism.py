#!/usr/bin/env python3
"""
PoC ADM-02 — `admit_and_reserve` deviates from the normative first-refusal order of SPEC-06 §4
(`SL-GRNT-012`: "MUST evaluate ... in this exact 12-step order, returning the first failure";
CONFORMANCE.md §2.1 "Deterministic Refusal Ordering").

(a) Step 3a "Wire pipeline on presented grant(s), optional contract(s), and optional manifest(s)
    -> WIRE_* / ACTION_UNSUPPORTED" is PRE-CHAIN (before Step 4 chain observation, Step 5 journal,
    Step 6 closures, Step 7 issuer resolution). The verifier wire-checks only `bundle.grants[]`
    there; `bundle.contract` and `bundle.manifests` are wire-checked lazily at Step 8 / 10d / 11.
    A doubly-defective presentation therefore yields a different first refusal code than the spec
    (and chain RPCs / closure writes run for a wire-invalid bundle).

(b) SPEC-05 §3.1: contract/framework seal -> "`CONTRACT_SEAL_MISSING` on conclusive absence/
    mismatch; `SEAL_UNAVAILABLE` on inconclusive read" (registry: `CONTRACT_SEAL_MISSING` =
    "absent, unconfirmed, or has mismatched ScriptPolicy", retryable=false). The verifier returns
    the retryable `SEAL_UNAVAILABLE` for every conclusive mismatch and reserves
    `CONTRACT_SEAL_MISSING` for a contract object that has no `seal` member at all.

Exit status: 0 iff at least one order/code deviation of each kind reproduces.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as rm  # noqa: E402


def run(fx: dict[str, Any]) -> str:
    return rm.execute_matrix_case({"runner": "invocation", "inputs": copy.deepcopy(fx)}) or "ADMIT"


DEVIATIONS: dict[str, int] = {"a": 0, "b": 0}


def row(kind: str, label: str, got: str, spec: str) -> None:
    dev = got != spec
    if dev:
        DEVIATIONS[kind] += 1
    print(f"  [{'!!' if dev else 'ok'}] {label:<74} -> {got:<24} (spec first refusal: {spec})")


def main() -> int:
    base = rm._contract_fx()
    assert run(base) == "ADMIT"

    print("== (a) Step 3a bundle wire check must precede Steps 4-7 ==")
    bad_contract = copy.deepcopy(base)
    bad_contract["bundle"]["contract"]["bogus_member"] = 1  # closed schema violation -> WIRE_MEMBER
    row("a", "control: wire-invalid presented contract alone", run(bad_contract), "WIRE_MEMBER")

    stale = copy.deepcopy(bad_contract)
    stale["chain"]["tip_header_time"] = stale["chain"]["now"] - 100000
    stale["chain"]["tip_first_sight"] = stale["chain"]["now"] - 100000
    row("a", "wire-invalid contract + stale tip (Step 4f)", run(stale), "WIRE_MEMBER")

    void = copy.deepcopy(bad_contract)
    void["chain"]["observation_bracket"]["end"]["hash"] = "00" * 32
    void["chain"]["observation_bracket"]["consistent"] = False
    row("a", "wire-invalid contract + torn observation bracket (Step 4a)", run(void), "WIRE_MEMBER")

    noiss = copy.deepcopy(bad_contract)
    del noiss["chain"]["names"]["id/alice"]
    row("a", "wire-invalid contract + unknown issuer name (Step 7a)", run(noiss), "WIRE_MEMBER")

    mfx = rm._base_invocation_fixture()
    mkey = next(k for k, v in mfx["bundle"]["manifests"].items() if v.get("owner") == "id/alice")
    bad_man = copy.deepcopy(mfx)
    bad_man["bundle"]["manifests"][mkey]["bogus"] = 1
    row("a", "control: wire-invalid presented holder manifest alone", run(bad_man), "WIRE_MEMBER")
    bad_man2 = copy.deepcopy(bad_man)
    del bad_man2["chain"]["names"]["id/alice"]
    row("a", "wire-invalid manifest + unknown issuer name (Step 7a)", run(bad_man2), "WIRE_MEMBER")

    print("== (b) contract seal: conclusive absence/mismatch must be CONTRACT_SEAL_MISSING ==")
    cs = base["bundle"]["contract"]["seal"]
    g = copy.deepcopy(base)
    g["chain"]["txs"][cs["txid"]]["outputs"]["0"]["script_pubkey_hex"] = "0014" + "11" * 20
    row("b", "confirmed seal output with a DIFFERENT script (conclusive mismatch)", run(g), "CONTRACT_SEAL_MISSING")
    g = copy.deepcopy(base)
    g["chain"]["txs"][cs["txid"]]["outputs"] = {}
    row("b", "confirmed seal tx has no such vout (conclusive absence)", run(g), "CONTRACT_SEAL_MISSING")
    g = copy.deepcopy(base)
    del g["chain"]["txs"][cs["txid"]]
    row("b", "seal tx unknown to a healthy txindex=1 node (conclusive absence)", run(g), "CONTRACT_SEAL_MISSING")

    print()
    print(f"deviations: step-3a order={DEVIATIONS['a']}  contract-seal code={DEVIATIONS['b']}")
    return 0 if DEVIATIONS["a"] and DEVIATIONS["b"] else 1


if __name__ == "__main__":
    sys.exit(main())
