#!/usr/bin/env python3
"""poc_positive_origin_status_unobservable_chain.py - three ADMIT_AUTONOMOUS `origin_status` vectors carry ChainViews that
the reference's own SPEC-02 §4 observation check refuses, and that no node can produce.

SPEC-02:169 "Every chain-dependent decision executes inside one consistent observation (SL-LDGR-008)"; RUNNERS.md §3.3
lists `check_chain_observation` for some entrypoints only, and RUNNERS.md:175 (`origin_status`) does not mention it, so
`verify_origin_and_status` never runs it in the reference. An implementation that evaluates origin status inside the
SL-LDGR-008 observation (or validates the snapshot once at ingest) refuses these three positive vectors.

Physically: best_header_height < tip_height (a node's best header is never behind its own active tip), and/or
block_times carries an MTP for a height above the tip, and/or a "healthy" peer's hash at tip height differs.

Offline, read-only. Last line CONFIRMED (exit 0) / NOT REPRODUCED (exit 1).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gate_harness as gh  # noqa: E402

CASES = ["d17-mut-0x13-delay-min-144-promotes", "d17-mut-0x13-delay-max-35000-promotes",
         "d17-mut-0x10-same-block-as-emancipation-locked-out"]


def main():
    repo = gh.find_repo()
    vec = gh.load_vectors(repo, only={"security-conformance.json"})["security-conformance.json"]
    by_id = {c["id"]: c for c in vec["cases"]}
    hits = 0
    for cid in CASES:
        c = by_id[cid]
        ch = c["inputs"]["chain"]
        th, bh = ch["tip_height"], ch["best_header_height"]
        bt_above = sorted(int(k) for k in (ch.get("block_times") or {}) if k.isdigit() and int(k) > th)
        peers = [(p["id"], p.get("height"), p.get("hash_at_tip") == ch["tip_hash"]) for p in ch["comparison_peers"] if p.get("healthy")]
        ref = gh.run_reference(repo, c)
        obs = gh.chain_observation(repo, c["inputs"], ch, risk_class=1)
        print("%s  runner=%s expected=%s" % (cid, c["runner"], c["expected_verdict"]))
        print("   tip_height=%d best_header_height=%d (%s)  block_times above tip: %s  healthy peers (id, height, hash==tip): %s" % (
            th, bh, "BELOW TIP" if bh < th else "lag %d" % (bh - th), bt_above or "-", peers))
        print("   reference runner verdict: %s   reference check_chain_observation on the same snapshot: %s" % (ref, obs))
        refused = (isinstance(obs, tuple) and obs and obs[0] is False) or (isinstance(obs, str)) or (isinstance(obs, tuple) and len(obs) == 2 and isinstance(obs[1], str) and obs[1])
        if ref[0] == c["expected_verdict"] and refused:
            hits += 1
    if hits:
        print("CONFIRMED: %d/%d positive origin_status vectors carry snapshots that the reference's own SPEC-02 §4 observation check refuses" % (hits, len(CASES)))
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
