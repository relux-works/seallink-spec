#!/usr/bin/env python3
"""poc_positive_fixtures_unmineable.py - published POSITIVE ChainViews that cannot exist on Namecoin, all passed by the
D20-FIX-19 Physical-Consistency Gate.

Claims under test
  CHANGELOG.md:33 (draft.19 entry, still the basis of the draft.20 "upgraded" gate): "upgrading every positive
  conformance fixture and sequential trace (trace-01-trace-04) to a 100% physically mineable single active Namecoin
  UTXO chain (enforced mechanically by tools/speclint.py)";  ADR-037:29 "Every positive conformance snapshot MUST pass
  the upgraded mechanical Physical-Consistency Gate"; release.yml:298 "upgraded single-active-UTXO
  Physical-Consistency Gate [D20-FIX-19] ... across all positive fixtures".

Method
  1. run the repository's own gate (`_audit_chainview_integrity` + its real dispatch loop, AST-extracted from
     tools/speclint.py by gate_harness.py) over ALL published suites -> errors (expected 0 on the tag);
  2. run the independent checker (physical_audit.py, same directory) over every embedded ChainView, classify each by
     its case/step expected verdict, and report POSITIVE ChainViews violating FIRST-ORDER consensus identities:
       MTP-TIP-GT-HEADER  tip_median_time_past > tip_header_time   (time(h) > MTP(h-1) => MTP(h) <= time(h))
       MTP-GT-TIP-HEADER  MTP(h) > tip_header_time for some h < tip (MTP(h) <= MTP(tip) <= time(tip))
       BT-ABOVE-TIP       block_times carries an MTP for a height above tip_height (no such active block)
       BLK-HEADER-BELOW-TIP best_header_height < tip_height        (a node's best header is never behind its tip)
       NAME-EXPIRED-GAP   NAME_UPDATE >= D blocks after the previous op (SPEC-02:51; expired coin leaves the UTXO set)
       NAME-TX-VERSION    non-0x7100 tx with name inputs/outputs   (Namecoin CheckNameTransaction)
       NAME-FIRSTUPDATE-NO-NAMENEW  materialised FIRSTUPDATE tx spends no OP_NAME_NEW (known prevout script)
       NAME-GREEDY        name output locks < 0.01 NMC
       WIT-PROGRAM-MISMATCH / WIT-SCRIPTSIG  native SegWit v0 spend not committing to its prevout / non-empty scriptSig
       VALUE-INFLATION    outputs exceed fully-known inputs
       NAME-COIN-UNSPENT / NAME-COIN-SPENT   name output spent per names[] but unspent per txs (or spent by another tx)
       TX-EMPTY-INPUTS, COINBASE-MATURITY
  The second-order identities (MTP equal to tip header time at h < tip; MTP flat over >= 6 heights) are counted
  separately.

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

FIRST_ORDER = ["MTP-TIP-GT-HEADER", "MTP-GT-TIP-HEADER", "BT-ABOVE-TIP", "BLK-HEADER-BELOW-TIP", "NAME-EXPIRED-GAP",
               "NAME-TX-VERSION", "NAME-FIRSTUPDATE-NO-NAMENEW", "NAME-GREEDY", "WIT-PROGRAM-MISMATCH", "WIT-SCRIPTSIG",
               "VALUE-INFLATION", "NAME-COIN-UNSPENT", "NAME-COIN-SPENT", "TX-EMPTY-INPUTS", "COINBASE-MATURITY"]
SECOND_ORDER = ["MTP-EQ-TIP-HEADER", "MTP-STALL"]
OBS = ["OBS-HEALTH", "OBS-PEER"]


def bt_above_tip(cv):
    th = cv.get("tip_height")
    bt = cv.get("block_times")
    out = []
    if isinstance(th, int) and isinstance(bt, dict):
        for k, v in bt.items():
            if k.isdigit() and int(k) > th:
                out.append(("BT-ABOVE-TIP", "block_times[%s]=%s but tip_height=%d" % (k, v, th)))
    return out


def main():
    repo = gh.find_repo()
    gate, dispatch, lines = gh.load_gate(repo)
    vectors = gh.load_vectors(repo)
    errs = dispatch(vectors)
    print("repository gate tools/speclint.py:%d-%d (dispatch %d-%d) over all %d published suites: %d error(s)" % (
        lines[0], lines[1], lines[2], lines[3], len(vectors), len(errs)))
    for e in errs[:5]:
        print("   gate:", e[:200])
    del vectors

    allcv, results, per_suite, _, _, _ = pa.run_audit(repo, do_schema=False, jobs=1, quiet=True, log=io.StringIO())
    n_pos = sum(1 for c in allcv if c.klass == "POSITIVE")
    by_suite = collections.Counter(c.suite for c in allcv)
    print("ChainViews found: %d (%s); POSITIVE (case/step expected ADMIT*): %d" % (
        len(allcv), ", ".join("%s=%d" % (s.replace(".json", ""), n) for s, n in sorted(by_suite.items())), n_pos))
    hits = collections.defaultdict(list)
    for c, v in zip(allcv, results):
        if c.klass != "POSITIVE":
            continue
        v = list(v) + bt_above_tip(c.obj)
        for r in sorted(set(r for r, _ in v)):
            hits[r].append(c)
    print("\nFIRST-ORDER consensus identities violated by POSITIVE ChainViews (ChainViews / distinct cases):")
    bad_cases = set()
    for r in FIRST_ORDER:
        cs = hits.get(r, [])
        ids = sorted(set(c.ref for c in cs))
        bad_cases.update(ids)
        print("  %-28s %4d / %-4d e.g. %s" % (r, len(cs), len(ids), "; ".join(ids[:3])[:150]))
    print("  => %d distinct positive cases/steps violate at least one first-order identity" % len(bad_cases))
    print("\nobservation-level refusal conditions present in POSITIVE ChainViews:")
    for r in OBS:
        cs = hits.get(r, [])
        print("  %-28s %4d   %s" % (r, len(cs), "; ".join(sorted(set(c.ref for c in cs)))[:200]))
    print("\nsecond-order identities (POSITIVE ChainViews):")
    for r in SECOND_ORDER:
        print("  %-28s %4d of %d" % (r, len(hits.get(r, [])), n_pos))
    load_bearing = [c.ref for r in ("NAME-EXPIRED-GAP", "NAME-TX-VERSION", "WIT-SCRIPTSIG") for c in hits.get(r, [])]
    print("\nload-bearing (expected outcome decided by the impossible tx, see poc_verdict_pinned_on_unmineable_chain.py): %s" % sorted(set(load_bearing)))
    if not errs and bad_cases:
        print("CONFIRMED: the D20-FIX-19 gate reports 0 errors while %d published positive cases/steps describe chains Namecoin "
              "cannot produce (e.g. %d with tip MTP above the tip's own header time)" % (len(bad_cases), len(hits.get("MTP-TIP-GT-HEADER", []))))
        return 0
    print("NOT REPRODUCED: gate errors=%d, impossible positive cases=%d" % (len(errs), len(bad_cases)))
    return 1


if __name__ == "__main__":
    sys.exit(main())
