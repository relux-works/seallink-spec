#!/usr/bin/env python3
"""CUSTODY-04c — in State 3 every plain update of the ward's name by the (veto-less) former guardian is a
scheduled automaton height: plain renewals alone exhaust the hidden iteration cap and make verification cost
grow super-linearly.

Claim
-----
For a not-yet-autonomous origin the reference schedules every B_1 update that changes the owner script, is
confirmed after `capacity/1`, or has `block_time >= T` (opened majority) - with or without any SLNK frame - and
re-runs `_check_emancipation_handover` (itself O(n^2) over the name history) at each of them. Prose says the
automaton schedules "NEVER ordinary ward renewals, routine updates" and that former guardians lose their veto in
State 3 "so a hostile former guardian cannot block handover recovery".

Part 1 (mechanism, `max_automaton_steps = 4` -> iteration cap 32, a documented `origin_status` runner input):
published State-3 vector `d10-h6-...-still-locked-out-0x10` (ADMIT_AUTONOMOUS). The former guardian adds N
ordinary renewals of `id/child-leo` (no frame, same script, SIGHASH_ALL) inside the recovery window.
N = 0 -> ADMIT_AUTONOMOUS, N = 28 -> ORIGIN_STATUS_INCOMPLETE. At the default budget the same happens at ~8190
post-majority renewals before `h_rec + delay` (57 days of one renewal per block; always reachable when
`name_recovery.delay_blocks >= 8192`, which the schema allows up to 525600).

Part 2 (cost at the DEFAULT budget): wall-clock time of ONE `origin_status` evaluation as renewals are added.

Citations (tag v1.0.0-draft.19)
--------------------------------
* spec/SPEC-04-origin-and-guardianship.md:192  State 3: former guardian "cannot block handover recovery"
* spec/SPEC-04-origin-and-guardianship.md:253  "NEVER ordinary ward renewals, routine updates"; 1024 heights
* tools/seallink_verifier.py:6157-6175         ward scheduling: is_policy_chg / is_post_cap / is_post_maj -> _add_cand
* tools/seallink_verifier.py:6233-6261         Phase 1 handover check at every such height
* tools/seallink_verifier.py:6141-6142, 6509-6510  8x iteration cap -> ORIGIN_STATUS_INCOMPLETE
* schemas/origin.schema.json                   name_recovery.delay_blocks: minimum 144, maximum 525600
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any


def _find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root (tools/seallink_verifier.py) not found; pass --repo")


_ap = argparse.ArgumentParser()
_ap.add_argument("--repo")
_args = _ap.parse_args()
REPO = Path(_args.repo).resolve() if _args.repo else _find_repo(Path(__file__).resolve().parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO / "tools"))

import build_security_suite as bss  # noqa: E402

BASE_ID = "d10-h6-rotated-former-guardian-w1-to-w2-still-locked-out-0x10"


def with_renewals(base: dict[str, Any], n: int, *, steps: int | None) -> dict[str, Any]:
    c = copy.deepcopy(base)
    ch = c["inputs"]["chain"]
    ups = ch["names"]["id/child-leo"]["updates"]
    prev = ups[-1]                      # former guardian key W2, last update @749610 (block_time >= T)
    for i in range(n):
        h = 749611 + i                  # inside the recovery window [749600, 749744)
        bh = next((k for k, v in ch["blocks"].items() if v == h), None) or hashlib.sha256(f"custody-04c-blk-{h}".encode()).hexdigest()
        ch["blocks"][bh] = h
        u = {
            "block_hash": bh, "block_time": 2000000051 + i, "confirmed_height": h, "op": "NAME_UPDATE",
            "output_script_hex": prev["output_script_hex"], "owner_policy": prev["owner_policy"],
            "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": prev["owner_policy"]},
            "txid": hashlib.sha256(f"custody-04c-renew-{i}".encode()).hexdigest(), "vout": 0,
        }
        ups.append(u)
        prev = u
    if steps is not None:
        c["inputs"]["max_automaton_steps"] = steps
    return c


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(REPO / "vectors" / "security-conformance.json"))["cases"]}
    base = cases[BASE_ID]
    print("== Part 1: plain renewals by the State-3 former guardian vs the iteration cap (max_automaton_steps=4 -> cap 32) ==")
    r: dict[int, tuple[str, str | None]] = {}
    for n in (0, 28, 40):
        r[n] = bss.execute_security_case(with_renewals(base, n, steps=4))
        print(f"   {n:3d} frame-less renewals of id/child-leo in [749611, 749744) -> {r[n]}")
    print("== Part 2: cost of one evaluation at the DEFAULT budget (max_automaton_steps=1024) ==")
    timing: dict[int, float] = {}
    verdicts: dict[int, tuple[str, str | None]] = {}
    for n in (30, 60, 120):
        t0 = time.time()
        verdicts[n] = bss.execute_security_case(with_renewals(base, n, steps=None))
        timing[n] = time.time() - t0
        print(f"   {n:3d} renewals -> {verdicts[n]}  {timing[n]:.2f}s", flush=True)
    growth = timing[120] / max(timing[30], 1e-6)
    print(f"   4x more renewals -> x{growth:.1f} verification time (linear would be x4)")
    ok = (
        r[0] == ("ADMIT_AUTONOMOUS", None) and r[28] == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE") and r[40] == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
        and all(v == ("ADMIT_AUTONOMOUS", None) for v in verdicts.values()) and growth > 6.0
    )
    print()
    if ok:
        print("CONFIRMED: frame-less State-3 renewals of B_1 are scheduled automaton heights - 28 of them exhaust a 32-iteration cap (ORIGIN_STATUS_INCOMPLETE, recovery blocked) and verification time grows super-linearly at the default budget")
        return 0
    print("NOT REPRODUCED:", r, verdicts, timing)
    return 1


if __name__ == "__main__":
    sys.exit(main())
