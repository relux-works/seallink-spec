#!/usr/bin/env python3
"""Hypothesis test (slice D, claim 4 "0 chain_obs positive waivers"): does any positive (non-REFUSE) chain_obs vector
reach its verdict through a waiver?  Waivers considered:
  * input flags: require_observation_bracket=false, any extra input key besides chain/rebracket/risk_class, risk_class>1
    (relaxed 5400 s cutoff -- reported, not a waiver: RUNNERS.md:41 makes risk_class an explicit parameter)
  * the `rebracket: true` path (RUNNERS.md:192 "check_rebracket(chain, risk_class) if rebracket else
    check_chain_observation(chain, risk_class)"; check_rebracket is not defined in the corpus)
  * physical-consistency defects in the positive chain itself (independent checker)
For every positive rebracket vector the oracle re-runs the case with rebracket=false (full observation check); the
waiver is load-bearing only if that changes the verdict.  It also probes whether the reference rebracket path
re-verifies node health / peers (SPEC-02:193) -- reported as a NOTE.
Exit 0 = CONFIRMED (a load-bearing positive waiver exists), 1 = NOT-CONFIRMED, 2 = error."""
from __future__ import annotations

import copy
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))


def main() -> int:
    import oracle
    import physical_checker as pc
    sec = json.loads((pathlib.Path.cwd() / "vectors/security-conformance.json").read_text(encoding="utf-8"))
    pos = [c for c in sec["cases"] if c["runner"] == "chain_obs" and c["expected_verdict"] != "REFUSE"]
    allc = [c for c in sec["cases"] if c["runner"] == "chain_obs"]
    print(f"chain_obs vectors: {len(allc)} (positive {len(pos)}, REFUSE {len(allc) - len(pos)})")
    load_bearing = []
    for c in pos:
        inp = c["inputs"]
        flags = {k: v for k, v in inp.items() if k != "chain"}
        phys = [v["sub"] for v in pc.check_opreturn(inp["chain"]) + pc.check_mtp(inp["chain"]) + pc.check_selffunded(inp["chain"]) + pc.check_physics(inp["chain"], "positive")
                if v["check"] in ("a", "b", "c", "e", "inv")]
        waiver_flags = [k for k in flags if k not in ("rebracket", "risk_class", "require_observation_bracket")] + \
                       (["require_observation_bracket=false"] if inp.get("require_observation_bracket") is False else [])
        full = None
        if inp.get("rebracket"):
            f = copy.deepcopy(c)
            f["inputs"]["rebracket"] = False
            full = oracle.run_sec(f)
            if full != (c["expected_verdict"], c["expected_refusal"]):
                load_bearing.append(c["id"])
        if waiver_flags or phys:
            load_bearing.append(c["id"])
        print(f"  {c['id']:55s} flags={json.dumps(flags, sort_keys=True):45s} waiver_flags={waiver_flags} physical_defects={phys} full_check={full}")
    # NOTE probe: does the rebracket path re-verify node health / peers?
    probe = copy.deepcopy(next(c for c in pos if c["inputs"].get("rebracket")))
    ch = probe["inputs"]["chain"]
    ch["in_ibd"] = True
    ch["comparison_peers"] = [{"id": "p", "healthy": True, "height": ch["tip_height"] + 5, "hash_at_tip": "ab" * 32}]
    print(f"NOTE probe: rebracket path with in_ibd=true + disagreeing healthy peer -> {oracle.run_sec(probe)} "
          f"(SPEC-02:193 requires the pre-effect recheck to re-verify node sync/lag and comparison peers)")
    if load_bearing:
        print(f"RESULT: CONFIRMED load-bearing positive chain_obs waiver(s): {sorted(set(load_bearing))}")
        return 0
    print(f"RESULT: NOT-CONFIRMED 0/{len(pos)} positive chain_obs vectors use a waiver flag or carry a physical defect; "
          f"all {sum(1 for c in pos if c['inputs'].get('rebracket'))} rebracket-path positives also ADMIT under the full observation check")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
