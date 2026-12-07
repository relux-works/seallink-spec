#!/usr/bin/env python3
"""Tip/best-header/IBD/peer/clock field consistency across ALL in-scope snapshots (positives must be admissible; negatives
reported with their expected refusal so a health defect is visible next to a non-CHAIN_* refusal)."""
import sys, os, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_load as L
snaps, meta = L.load_all(os.getcwd())
c = collections.Counter(); ex = collections.defaultdict(list)
for s in snaps:
    if s.scope == "schema-negative": continue
    ch = s.chain; tip = ch.get("tip_height"); bh = ch.get("best_header_height")
    sc = "exempt" if s.exempt else s.scope
    def add(k):
        c[(k, sc)] += 1; ex[(k, sc)].append((s.case_id, s.refusal))
    if isinstance(bh, int) and isinstance(tip, int):
        if bh < tip: add("best_header<tip (physically impossible)")
        elif bh - tip > 1: add("best_header-tip>LAG")
    if ch.get("in_ibd") is True: add("in_ibd")
    if ch.get("txindex") is False: add("txindex=false")
    if ch.get("node_reachable") is False: add("node_unreachable")
    now, wm, ht, fs = ch.get("now"), ch.get("clock_watermark"), ch.get("tip_header_time"), ch.get("tip_first_sight")
    if all(isinstance(x, int) for x in (now, wm, ht, fs)):
        if now < wm: add("now<watermark")
        if ht - now > 600 or fs - now > 600: add("future tip >S")
        if max(0, now - ht, now - fs) > 5400: add("tip_age>5400")
    for p in ch.get("comparison_peers") or []:
        if p.get("healthy") is True and ((isinstance(p.get("height"), int) and p["height"] > tip) or p.get("hash_at_tip") != ch.get("tip_hash")):
            add("healthy peer disagrees"); break
CHAIN = ("CHAIN_UNHEALTHY", "CHAIN_CLOCK_ERROR", "CHAIN_TIP_STALE", "CHAIN_NODE_DISAGREEMENT", "CHAIN_OBSERVATION_VOID")
for k, v in sorted(c.items()):
    refs = collections.Counter(r for _, r in ex[k])
    nonchain = {r: n for r, n in refs.items() if r not in CHAIN}
    print("%5d %-42s %-9s non-CHAIN_* refusals: %s" % (v, k[0], k[1], nonchain))
