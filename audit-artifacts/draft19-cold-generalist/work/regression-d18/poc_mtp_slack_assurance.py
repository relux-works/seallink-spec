#!/usr/bin/env python3
"""PoC L-08: `block_time_lag_slack_seconds = 7200` does not make anchored assents "never falsely fail".

SPEC-05 §2 (assent freshness): anchored assents use `issued_at <= anchor_block_time + profile.block_time_lag_slack_seconds`
with anchor_block_time = BIP-113 MTP(11) ("mediantime") of the anchor block, "so contracts signed and anchored within
the MTP(11) lag window never falsely fail".  For block h, RPC mediantime = median(nTime[h-10..h]) = nTime[h-5] for
monotone times, so the lag of an honest signer who signs at a random instant and is anchored in the very next block is
(tip age at signing) + 4 inter-block gaps ~ Gamma(5, 600 s) under Poisson mining.  P[Gamma(5,600) > 7200] =
P[Poisson(12) <= 4] ~ 0.76 %.  A failed anchored assent is permanent for that anchor (CONTRACT_ASSENT_INVALID).

Deterministic Monte-Carlo (seeded) using the reference verifier's own predicate
(seallink_verifier.py: `ap["issued_at"] > ref_t + slack_s` -> CONTRACT_ASSENT_INVALID) plus the exact closed form.
"""
from __future__ import annotations

import math
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # never write __pycache__ into the repo
sys.path.insert(0, str(ROOT / "tools"))
import seallink_verifier as sv  # noqa: E402

slack = sv.DEFAULT_BINDING_PROFILES["main"].block_time_lag_slack_seconds
spec05 = (ROOT / "spec" / "SPEC-05-contracts-and-credentials.md").read_text(encoding="utf-8")
claim = "never falsely fail" in spec05
src = (ROOT / "tools" / "seallink_verifier.py").read_text(encoding="utf-8")
pred = 'ap["issued_at"] > ref_t + slack_s' in src
print(f"profile main block_time_lag_slack_seconds = {slack}; SPEC-05 claims 'never falsely fail': {claim}; "
      f"reference predicate present: {pred}")

lam = 7200 / 600
closed = math.exp(-lam) * sum(lam ** k / math.factorial(k) for k in range(5))
print(f"closed form P[Poisson(12) <= 4] = {closed:.5f}")

import bisect
rng = random.Random(20261202)
times, t = [], 0.0
for _ in range(600_000):                                   # one long stationary Poisson block chain (10-min mean)
    t += rng.expovariate(1 / 600)
    times.append(t)
trials, fails = 200_000, 0
for _ in range(trials):
    sign = rng.uniform(times[50], times[-50])              # honest signer at a uniformly random instant, issued_at = now
    h = bisect.bisect_right(times, sign)                   # anchored in the very next block
    mediantime = sorted(times[h - 10:h + 1])[5]            # Namecoin Core getblockheader.mediantime of the anchor block
    if sign > mediantime + slack:                          # reference: issued_at > anchor_time + slack -> refuse
        fails += 1
print(f"Monte-Carlo: {fails}/{trials} = {fails / trials:.5f} of honestly signed, next-block-anchored assents refused")
if claim and pred and fails > 0 and closed > 0.005:
    print("CONFIRMED: ~0.7-0.8% of honestly signed contracts anchored in the next block permanently fail anchored-assent "
          "freshness despite the 'never falsely fail' assurance")
    raise SystemExit(0)
print("NOT REPRODUCED")
raise SystemExit(1)
