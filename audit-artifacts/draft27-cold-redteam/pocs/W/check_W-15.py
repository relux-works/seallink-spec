#!/usr/bin/env python3
"""W-15 — verifier CPU cost of constraint narrowing and Step 9b.3 key validation (expected Class III, residual LOW).

Measures the two cost centres the hypothesis names on the pure-Python reference (CONFORMANCE.md:50) and extrapolates
to the spec's hard caps (registry/object-types.json: grant 131072 B, tier2 page 4194304 B):
  * Step 9b.3: is_valid_compressed_pubkey (tools/seallink_ref.py:777-780 -> _lift_x modexp, LRU-cached only for repeats)
    on distinct keys; a 4 MiB page holds <= ~60k 66-hex keys.
  * Step 9 narrowing: 64 child x 64 template capabilities on one (action, target), each `in` of 256 strings, all pairs
    failing (worst case for any()) — the largest shape that still fits the 128 KiB grant cap with a single key.
Both costs are linear in attacker-supplied bytes (no super-linear blow-up); narrowing additionally requires an
authenticated recipient holding chain-anchored grants. Thresholds below are generous sanity bounds, not SLAs.
"""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl = U.H, U.sl
R = H.Result("W-15")

keys = ["02" + f"{(i * 0x9E3779B97F4A7C15 + 7) % sl._P:064x}" for i in range(1, 1001)]
t = time.perf_counter()
sum(sl.is_valid_compressed_pubkey(k) for k in keys)
per_key = (time.perf_counter() - t) / len(keys)
page_keys = (4 * 1024 * 1024) // 70
R.note(f"Step 9b.3: {per_key * 1e6:.1f} us/key -> ~{page_keys} keys per 4 MiB page -> {page_keys * per_key:.2f} s (pure Python)")
R.check("4 MiB key-validation pass stays within the same order as parsing (< 30 s even on a loaded host)", page_keys * per_key < 30, True)

vals = sorted({f"{i:x}" for i in range(256)}, key=sl._utf16_sort_key)
bad = sorted(set(vals[:-1]) | {"zz"}, key=sl._utf16_sort_key)
tcaps = [{"action": "a/b", "target": "t", "where": {"k": {"in": vals}}} for _ in range(64)]
ccaps = [{"action": "a/b", "target": "t", "where": {"k": {"in": bad}}} for _ in range(64)]
size_t = len(sl.jcs_encode({"capabilities": tcaps}))
R.check("worst-case template fits the 128 KiB grant cap", size_t <= 131072, True)
t = time.perf_counter()
ok = [any(sl.capability_narrows(c, p, arg_types={"k": "string"}) for p in tcaps) for c in ccaps]
dt = time.perf_counter() - t
R.note(f"Step 9 narrowing 64x64 all-failing pairs over {size_t} B template: {dt:.3f} s")
R.check("every child refused (worst-case path exercised)", any(ok), False)
R.check("narrowing worst case bounded (< 10 s on a loaded host)", dt < 10, True)

R.finish("CLASS III VERIFIED NO EXPLOIT")
