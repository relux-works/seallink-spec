#!/usr/bin/env python3
"""poc_refuse_fixtures_violate_stated_invariants.py - REFUSE vectors whose ChainView breaks a SPEC-02 §2.2 (line 68) MUST that
has nothing to do with the refusal code the vector expects ("dirty" negatives).

SPEC-02:68 states as MUSTs: blocks 1-to-1 and <= tip; blocks[tx.block_hash] == tx.confirmed_height on every confirmed tx;
block_time / block_times "MUST ALL record strictly non-decreasing ... MTP(h_1) <= MTP(h_2) for all h_1 < h_2,
MTP(h) <= tip_median_time_past"; h_spender >= h_output; never spend an in_mempool parent.  An implementation that enforces
these at ChainView ingest (fail-closed on a snapshot that violates the ABI's own MUSTs) returns a chain-level code where
these vectors expect e.g. CRED_ISSUER_CLOSED or ORIGIN_BINDING_INVALID.  The repository gate never audits MTP on REFUSE
fixtures (tools/speclint.py collects MTP facts only `if is_positive`).

Offline, read-only. Last line CONFIRMED (exit 0) / NOT REPRODUCED (exit 1).
"""
import collections
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gate_harness as gh  # noqa: E402
import physical_audit as pa  # noqa: E402

STATED = {"BLK-HEIGHT-DUP", "BLK-ABOVE-TIP", "BLK-HASH-CONFLICT", "TX-ABOVE-TIP", "TX-BLOCK-UNBOUND", "MTP-CONFLICT",
          "MTP-DECREASING", "MTP-ABOVE-TIP", "SPEND-BEFORE-OUTPUT", "SPEND-CONF-OF-UNCONF", "NAME-ABOVE-TIP",
          "NAME-BLOCK-UNBOUND", "NAME-ORDER"}
CHAIN_CODES = {"CHAIN_OBSERVATION_VOID", "CHAIN_UNHEALTHY", "CHAIN_CLOCK_ERROR", "CHAIN_MISMATCH", "CHAIN_NODE_DISAGREEMENT",
               "CHAIN_TIP_STALE", "CHAIN_DEPTH_INSUFFICIENT", "CHAIN_TX_CONSTRUCTION", "CHAIN_FRAME_INVALID", "CRED_ANCHOR_MISSING",
               "NAME_HISTORY_UNAVAILABLE", "WIRE_MEMBER", "SEAL_UNAVAILABLE", "ORIGIN_STATUS_INCOMPLETE", "GUARDIAN_TIME_BOUNDARY",
               "CHAIN_RECENCY_INVALID"}


def main():
    repo = gh.find_repo()
    lint = open(os.path.join(repo, "tools", "speclint.py"), encoding="utf-8").read().splitlines()
    mtp_gate = [i + 1 for i, s in enumerate(lint) if "if is_positive and isinstance(raw_btimes, dict)" in s]
    print("tools/speclint.py:%s collects block_times MTP facts only for positive fixtures" % mtp_gate)
    allcv, results, _, _, _, _ = pa.run_audit(repo, do_schema=False, jobs=1, quiet=True, log=io.StringIO())
    dirty = collections.defaultdict(list)
    codes = collections.Counter()
    for c, v in zip(allcv, results):
        if c.klass not in ("REFUSE", "UNCERTAIN"):
            continue
        code = c.refusal if c.klass == "REFUSE" else "UNCERTAIN"
        rules = sorted(set(r for r, _ in v) & STATED)
        if rules and code not in CHAIN_CODES:
            dirty[c.ref] = (code, rules, next(d for r, d in v if r == rules[0]))
            codes[code] += 1
    print("REFUSE/UNCERTAIN ChainViews violating a SPEC-02:68 MUST while expecting a non-chain code: %d" % len(dirty))
    print("expected codes:", dict(codes.most_common()))
    for ref, (code, rules, det) in sorted(dirty.items())[:8]:
        print("   %s  expects %s  violates %s: %s" % (ref, code, rules, det[:110]))
    if dirty:
        print("CONFIRMED: %d negative vectors break a SPEC-02 §2.2 MUST unrelated to the refusal code they pin" % len(dirty))
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
