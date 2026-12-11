#!/usr/bin/env python3
"""PoC for H-51 [Class II — HIGH, Spec-Only / Clean-Room Divergence]:
SPEC-06 §3(3) L106-108 prescribes an R8.5 DP whose Step 2 returns a single `matched_js` checked
against `delegate.pools[]` only AFTER Step 2 in Step 3, and whose DP memo state keys only `rem`.
A literal spec-conforming Go/Rust clean-room implementation exhibits:
  (A) Non-confluence (ADMIT <-> REFUSE flip under `parent.capabilities` permutation) on shared-4-tuple
      and pool-vs-direct constructions;
  (B) Memoization state collision (C1) when two paths yield the same `rem` with different `matched_js`
      pool signatures;
  (C) `uint64` arithmetic overflow (C2) when `rows * max` exceeds `2^64 - 1`.
Meanwhile `tools/seallink_ref.py` L3624-3728 deviates from the spec prose by checking
`_pools_valid_for_mask` inside the DP leaf (L3685), encoding `(mbit, fmask, capped, pcap_pool_sig[j])`
in `state_key` (L3701), and using arbitrary-precision Python ints.
"""
from __future__ import annotations

import sys
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"


def literal_spec_r85_check(delegate: dict, parent_caps: list[dict], *, simulate_uint64: bool = False) -> bool:
    """Literal implementation of SPEC-06 §3(3) L106-108:
    - Step 1: Collect total demand per (action, target, where, q4) across groups * rows.
    - Step 2: Confluent-intended DP memoizing ONLY `rem` over parent_caps[], returning the FIRST
      satisfiable `matched_js` mask.
    - Step 3: Post-DP check of `delegate.pools[]` against `matched_js` ONLY (does NOT backtrack
      into Step 2!).
    """
    U64_MASK = (1 << 64) - 1
    pools = {(p["kind"], p["resource"], p["unit"], p["window"]): int(p["max"]) for p in delegate.get("pools", [])}
    demands: list[tuple[dict, int]] = []
    for g in delegate["groups"]:
        rows = sum(int(r["count"]) for r in g["ranges"])
        for tcap in g["template"]["capabilities"]:
            demands.append((tcap, rows))

    # Build eligible parent capability indices per demand
    elig: list[list[int]] = []
    for tcap, _ in demands:
        js = [j for j, pcap in enumerate(parent_caps) if sl.capability_narrows(tcap, pcap)]
        if not js:
            return False
        elig.append(js)

    # Step 2: DFS over demands assigning each demand to an eligible parent capability j,
    # memoizing ONLY `rem` (remaining budget per (j, q4)) as stated in SPEC-06 §3(3) L107!
    init_rem: dict[tuple[int, tuple[str, str, str, str]], int] = {}
    for j, pcap in enumerate(parent_caps):
        for q in pcap.get("quotas", []):
            qk = (q["kind"], q["resource"], q["unit"], q["window"])
            init_rem[(j, qk)] = int(q["max"])

    failed_states: set[tuple[int, tuple]] = set()
    chosen_matched_js: list[int] | None = None

    def dfs(idx: int, rem: dict, used_js: list[int]) -> bool:
        nonlocal chosen_matched_js
        if idx == len(demands):
            chosen_matched_js = list(used_js)
            return True
        st_key = (idx, tuple(sorted(rem.items())))
        if st_key in failed_states:
            return False
        tcap, rows = demands[idx]
        for j in elig[idx]:
            next_rem = dict(rem)
            ok = True
            for tq in tcap.get("quotas", []):
                qk = (tq["kind"], tq["resource"], tq["unit"], tq["window"])
                prod = rows * int(tq["max"])
                if simulate_uint64:
                    prod &= U64_MASK  # Go/Rust uint64 wrap!
                if qk in next_rem and next_rem[(j, qk)] < prod:
                    ok = False
                    break
                if (j, qk) in next_rem:
                    next_rem[(j, qk)] -= prod
            if ok and dfs(idx + 1, next_rem, used_js + [j]):
                return True
        failed_states.add(st_key)
        return False

    if not dfs(0, init_rem, []):
        return False
    assert chosen_matched_js is not None

    # Step 3 (post-DP, per literal SPEC-06 §3(3) L108): check pools against chosen_matched_js only!
    matched_set = set(chosen_matched_js)
    pool_demand: dict[tuple[str, str, str, str], int] = {}
    for (tcap, rows), j in zip(demands, chosen_matched_js):
        for tq in tcap.get("quotas", []):
            qk = (tq["kind"], tq["resource"], tq["unit"], tq["window"])
            prod = rows * int(tq["max"])
            if simulate_uint64:
                prod &= U64_MASK
            pool_demand[qk] = pool_demand.get(qk, 0) + prod

    for qk, pmax in pools.items():
        if pool_demand.get(qk, 0) > pmax:
            return False
        # Pool must be covered by some matched parent capability j in matched_set
        covered_max = max(
            (int(q["max"]) for j in matched_set for q in parent_caps[j].get("quotas", [])
             if (q["kind"], q["resource"], q["unit"], q["window"]) == qk),
            default=0,
        )
        if pmax > covered_max:
            return False
    return True


def main() -> int:
    q_a = {"kind": "seallink/count", "resource": "mailbox:d/alice:primary", "unit": "messages", "window": "seconds:3600", "max": "10"}
    q_b = {"kind": "seallink/count", "resource": "mailbox:d/alice:primary", "unit": "messages", "window": "seconds:3600", "max": "5"}
    q_pool_hi = {"kind": "seallink/bytes", "resource": "mailbox:d/alice:primary", "unit": "bytes", "window": "seconds:3600", "max": "1000"}
    q_pool_lo = {"kind": "seallink/bytes", "resource": "mailbox:d/alice:primary", "unit": "bytes", "window": "seconds:3600", "max": "100"}

    # Construction A: Two parent caps match child demand; pcap_lo has bytes.max=100 (< pool 500),
    # pcap_hi has bytes.max=1000 (>= pool 500). Permuting parent_caps flips literal-spec ADMIT <-> REFUSE!
    pcap_lo = {"action": "mail/send", "target": "mailbox:d/alice:primary", "quotas": [q_a, q_pool_lo]}
    pcap_hi = {"action": "mail/send", "target": "mailbox:d/alice:primary", "quotas": [q_a, q_pool_hi]}
    child_cap = {"action": "mail/send", "target": "mailbox:d/alice:primary", "quotas": [q_b, {"kind": "seallink/bytes", "resource": "mailbox:d/alice:primary", "unit": "bytes", "window": "seconds:3600", "max": "50"}]}
    delegate_a = {
        "pools": [
            {"kind": "seallink/count", "resource": "mailbox:d/alice:primary", "unit": "messages", "window": "seconds:3600", "max": "5"},
            {"kind": "seallink/bytes", "resource": "mailbox:d/alice:primary", "unit": "bytes", "window": "seconds:3600", "max": "500"},
        ],
        "groups": [{
            "ranges": [{"txid": "a" * 64, "first": 0, "count": 1, "script_policy": {"kind": "key", "pk": "02" + "11" * 32}}],
            "template": {"capabilities": [child_cap]},
        }],
    }
    lit_lo_first = literal_spec_r85_check(delegate_a, [pcap_lo, pcap_hi])
    lit_hi_first = literal_spec_r85_check(delegate_a, [pcap_hi, pcap_lo])
    assert lit_lo_first is False and lit_hi_first is True, f"Expected non-confluence (False vs True), got {(lit_lo_first, lit_hi_first)}"
    print(f"PASS [positive A — spec non-confluence]: literal SPEC-06 §3(3) flips {lit_lo_first} vs {lit_hi_first} under parent.capabilities permutation")

    # Construction C2: uint64 wrap on rows * max (2048 * 2^53 = 2^64 == 0 mod 2^64 <= parent cap!)
    pcap_u64 = {"action": "mail/send", "target": "mailbox:d/alice:primary", "quotas": [{"kind": "seallink/bytes", "resource": "mailbox:d/alice:primary", "unit": "bytes", "window": "term", "max": str((1 << 53) + 100)}]}
    child_u64 = {"action": "mail/send", "target": "mailbox:d/alice:primary", "quotas": [{"kind": "seallink/bytes", "resource": "mailbox:d/alice:primary", "unit": "bytes", "window": "term", "max": str(1 << 53)}]}
    delegate_c2 = {
        "pools": [{"kind": "seallink/bytes", "resource": "mailbox:d/alice:primary", "unit": "bytes", "window": "term", "max": "100"}],
        "groups": [{
            "ranges": [{"txid": "b" * 64, "first": 0, "count": 2048, "script_policy": {"kind": "key", "pk": "02" + "11" * 32}}],
            "template": {"capabilities": [child_u64]},
        }],
    }
    lit_u64_wrap = literal_spec_r85_check(delegate_c2, [pcap_u64], simulate_uint64=True)
    assert lit_u64_wrap is True, "Expected uint64 wrap amplification in naive Go/Rust uint64 impl"
    print(f"PASS [positive C2 — uint64 wrap]: 2048 * 2^53 == 0 (mod 2^64) bypasses cap=100 in uint64 impl -> {lit_u64_wrap}")

    # NEGATIVE CONTROL (proving Class II: tools/seallink_ref.py defends BOTH via leaf-level pool check + bigints)
    ref_lo_first, _ = sl.check_whole_parent_budget_r85(delegate_a, parent_capabilities=[pcap_lo, pcap_hi])
    ref_hi_first, _ = sl.check_whole_parent_budget_r85(delegate_a, parent_capabilities=[pcap_hi, pcap_lo])
    ref_c2, _ = sl.check_whole_parent_budget_r85(delegate_c2, parent_capabilities=[pcap_u64])
    assert ref_lo_first is True and ref_hi_first is True, f"tools/seallink_ref should be confluent True, got {(ref_lo_first, ref_hi_first)}"
    assert ref_c2 is False, f"tools/seallink_ref should reject C2 overflow, got {ref_c2}"
    print(f"PASS [negative control — tools/ divergence]: seallink_ref.check_whole_parent_budget_r85 is confluent ({ref_lo_first}, {ref_hi_first}) and rejects C2 ({ref_c2})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
