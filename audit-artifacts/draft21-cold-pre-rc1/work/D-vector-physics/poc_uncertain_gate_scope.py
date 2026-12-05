#!/usr/bin/env python3
"""PoC (slice D, claims 2 & 3): the only non-REFUSE, non-ADMIT security vector (UNCERTAIN) carries an MTP(11)
floor((b-a)/6) stall and three self-funded FIRSTUPDATEs with no OP_NAME_NEW evidence; the gate's positive predicate
excludes UNCERTAIN.

Part A -- what "floor((b-a)/6) spacing" means (derived, then checked by simulation):
  Consensus: header_time(h) > MTP(h-1), MTP(h) = median of the last 11 header times.  MTP is non-decreasing, and 6 new
  headers each > MTP(a) put 6 of the 11 window values above MTP(a), so MTP(a+6) >= MTP(a)+1, hence
  MTP(b) - MTP(a) >= floor((b-a)/6) for all a < b (tight: minimal timestamps achieve equality).
  Published as "MTP(11) floor((b-a)/6) spacing" (CHANGELOG.md:14, README.md:88); the normative corpus only states
  non-decreasing MTP (spec/SPEC-02-ledger-and-names.md:68).
Part B -- vector `d7-r1a-retry-while-unsettled-returns-uncertain` (two_phase_commit, expected UNCERTAIN): every MTP
  observation from h=748000 to tip h=750010 equals 1795219995 (needs >= 335 s); id/alice, id/alice-acct-agent,
  id/mail-host-a updates[0] have firstupdate_self_funded=true but their FIRSTUPDATE txs are absent from txs{}.
Part C -- gate scope: tools/speclint.py classifies positive fixtures with `startswith("ADMIT")` (read only to locate the
  predicate; RUNNERS.md:174 lists UNCERTAIN as a non-REFUSE verdict).
Part D -- load-bearing test with the reference oracle (tip-anchored minimal re-timing; flags -> false).
Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error."""
from __future__ import annotations

import copy
import json
import pathlib
import random
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
CID = "d7-r1a-retry-while-unsettled-returns-uncertain"


def mtp_series(times: list[int]) -> list[int]:
    return [sorted(times[max(0, i - 10):i + 1])[len(times[max(0, i - 10):i + 1]) // 2] for i in range(len(times))]


def simulate(seed: int, n: int = 400) -> tuple[bool, bool]:
    rng = random.Random(seed)
    times = [1_000_000 + i for i in range(11)]          # any valid 11-block prefix
    for _ in range(n):
        m = sorted(times[-11:])[5]
        times.append(m + 1 + (0 if rng.random() < 0.6 else rng.randint(0, 900)))   # consensus: > MTP(prev 11)
    mtp = mtp_series(times)[11:]
    ok = all(mtp[b] - mtp[a] >= (b - a) // 6 for a in range(len(mtp)) for b in range(a + 1, len(mtp)))
    # tightness: always-minimal timestamps
    t2 = [1_000_000] * 11
    for _ in range(n):
        t2.append(sorted(t2[-11:])[5] + 1)
    m2 = mtp_series(t2)[11:]
    tight = any(m2[b] - m2[a] == (b - a) // 6 for a in range(0, 60) for b in range(a + 6, 120))
    return ok, tight


def main() -> int:
    root = pathlib.Path.cwd()
    sims = [simulate(s) for s in range(25)]
    bound_ok = all(o for o, _ in sims)
    tight = all(t for _, t in sims)
    print(f"Part A: bound MTP(b)-MTP(a) >= floor((b-a)/6) held in 25/25 random consensus-valid chains: {bound_ok}; tight: {tight}")
    import physical_checker as pc
    sec = json.loads((root / "vectors/security-conformance.json").read_text(encoding="utf-8"))
    verdicts = {}
    for c in sec["cases"]:
        verdicts[c["expected_verdict"]] = verdicts.get(c["expected_verdict"], 0) + 1
    case = next(c for c in sec["cases"] if c["id"] == CID)
    ch = case["inputs"]["chain"]
    obs, _ = pc.mtp_observations(ch)
    hs = sorted(obs)
    a, b = hs[0], hs[-1]
    dm = max(obs[b]) - min(obs[a])
    stall = dm < (b - a) // 6
    sf = [v for v in pc.check_selffunded(ch) if v["check"] == "c"]
    print(f"Part B: expected verdict distribution {verdicts}; {CID} expected={case['expected_verdict']}")
    print(f"        MTP h={a}..{b}: dMTP={dm} vs floor(({b}-{a})/6)={(b - a) // 6} -> stall={stall}; distinct MTP values={sorted({t for s in obs.values() for t in s})}")
    print(f"        self_funded=true FIRSTUPDATEs lacking NAME_NEW evidence: {[(v['name'], v['sub']) for v in sf]}")
    src = (root / "tools/speclint.py").read_text(encoding="utf-8").splitlines()
    pred = [(i + 1, ln.strip()) for i, ln in enumerate(src) if re.search(r"is_pos_i\s*=\s*ev_i\.startswith\(\"ADMIT\"\)", ln)]
    print(f"Part C: gate positive predicate in tools/speclint.py: {pred}")
    import load_bearing as lb
    import oracle
    c1 = copy.deepcopy(case)
    lb.repair_mtp_backward(c1["inputs"]["chain"])
    after = [v for v in pc.check_mtp(c1["inputs"]["chain"]) if v["sub"] == "stall_or_nonmonotonic"]
    r_mtp = oracle.run_sec(c1)
    c2 = copy.deepcopy(case)
    for v in sf:
        c2["inputs"]["chain"]["names"][v["name"]]["updates"][v["upd_idx"]]["firstupdate_self_funded"] = False
    r_sf = oracle.run_sec(c2)
    print(f"Part D: baseline={oracle.run_sec(case)}; minimal tip-anchored re-timing (stalls left: {len(after)}) -> {r_mtp}; flags->false -> {r_sf}")
    if bound_ok and tight and stall and len(sf) == 3 and pred and case["expected_verdict"] == "UNCERTAIN":
        print(f"RESULT: CONFIRMED positive-scope (UNCERTAIN) vector {CID} has an MTP stall (dMTP={dm} over {b - a} blocks) and 3 unevidenced "
              f"self-funded FIRSTUPDATEs, outside the gate's startswith('ADMIT') scope (non-load-bearing: {r_mtp[0]}/{r_sf[0]})")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
