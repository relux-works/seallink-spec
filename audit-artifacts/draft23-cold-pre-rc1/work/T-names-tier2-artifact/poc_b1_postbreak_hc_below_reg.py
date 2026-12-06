#!/usr/bin/env python3
"""PoC T-01 (peer triangulation of Go clean-room finding B1): owner-authored 0x0b emitted AFTER a
custody break with h_c < registration_height (<= h_seg).

Text (verbatim fragments are checked below):
  SPEC-02:153  "... whose `h_c < h_seg` is **strictly inert** (NEVER clamping ... and NEVER refusing `CHAIN_FRAME_INVALID`)"
  SPEC-02:268  "**`reg_h <= h_c <= confirmed_height`** for `0x0b`, forbidding backdating ... any violation refuses **`CHAIN_FRAME_INVALID`**"
  SPEC-02:145  "Tier-1 verifiers, and Tier-2 SPV verifiers ... MUST enforce ONE unified authorship and custody continuity rule"
  PROFILE:71   "`0x0b` requires **`registration_height <= h_c <= block_height`** on **EVERY** page (`TICKET_PROOF_INVALID`)"
  SPEC-05:105  "any subsequent `0x0b` frame carrying `h_c < h_seg` is strictly inert [never clamped and never raising `CHAIN_FRAME_INVALID`]"
Since h_seg >= reg_h by definition (SPEC-02:153), every post-break frame with h_c < reg_h is ALSO h_c < h_seg.

Method: (1) check the anchors; (2) show no published vector (Tier-1 lineage or Tier-2 page) exercises
the intersection; (3) build a consensus-valid synthetic regtest Tier-2 page (own keys, real BIP-143
signatures, real blocks): FIRSTUPDATE(A) -> self(A) -> A->B transfer signed SIGHASH_NONE (custody break)
-> self(B, SIGHASH_ALL) carrying 0x0b(h_c=0 < reg_h=1); run the clean-room verifier under the literal
PROFILE:71 reading and under the SPEC-02:153 reading.
CONFIRMED iff the anchors are present, no vector covers the intersection, and the two readings give
different verdicts.  Exit 0 confirmed / 1 not / 2 error.
"""
import os, sys, json, gzip
W = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, W)
try:
    import t2verify as T, t2lib as L, t2synth as S
    def line(path, n): return open(path).read().split("\n")[n - 1]
    anchors = [
        ("spec/SPEC-02-ledger-and-names.md", 153, ["`h_c < h_seg` is **strictly inert**", "NEVER refusing `CHAIN_FRAME_INVALID`", "or `reg_h` when no custody break occurred"]),
        ("spec/SPEC-02-ledger-and-names.md", 268, ["**`reg_h <= h_c <= confirmed_height`** for `0x0b`", "any violation refuses **`CHAIN_FRAME_INVALID`**"]),
        ("spec/SPEC-02-ledger-and-names.md", 145, ["Tier-2 SPV verifiers (`PROFILE-artifact-v1.md §3`) — MUST enforce ONE unified authorship and custody continuity rule"]),
        ("profiles/PROFILE-artifact-v1.md", 71, ["`0x0b` requires **`registration_height <= h_c <= block_height`** on **EVERY** page (`TICKET_PROOF_INVALID`)"]),
        ("spec/SPEC-05-contracts-and-credentials.md", 105, ["`h_c < h_seg` is strictly inert [never clamped and never raising `CHAIN_FRAME_INVALID`]"]),
    ]
    anchors_ok = True
    for p, n, frags in anchors:
        txt = line(p, n)
        for f in frags:
            ok = f in txt; anchors_ok &= ok
            print("anchor %s:%d %-6s %s" % (p, n, "OK" if ok else "MISSING", f[:90]))
    # (2) vector coverage: Tier-1 lineages (scan_custody.json) + Tier-2 pages
    sc = json.load(open(os.path.join(W, "scan_custody.json")))
    t1_hits = sc["stats"].get("post_break_hc_lt_regh", 0)
    t2_hits = 0
    for c in json.load(gzip.open(os.path.join(W, "tier2_cases.json.gz"), "rt")):
        v, code, res = T.verify(c["inputs"], c["module"])
        cb = c["inputs"].get("expected_cursor", {}).get("custody_broken", False) if c["inputs"].get("expected_cursor") else False
        for t in res.get("trace", []):
            if t.get("rotated") and t.get("sighash_all") is False: cb = True
            for f in t.get("frames", []) or []:
                if f[0].startswith("0x0b") and cb and f[1] is not None and f[1] < res.get("state", {}).get("registration_height", 0): t2_hits += 1
    print("vector coverage of the intersection: Tier-1 lineage frames=%d, Tier-2 page frames=%d (of %d lineages scanned, %d with a custody break)"
          % (t1_hits, t2_hits, sc["stats"]["lineages"], sc["stats"]["lineages_with_break"]))
    # (3) synthetic page
    steps = [{"kind": "self", "key_from": "A"},
             {"kind": "transfer", "key_from": "A", "key_to": "B", "hashtype": 0x02},
             {"kind": "self", "key_from": "B", "frame_hc": 0}]
    ch, ups, meta = S.build_history(steps=steps)
    pg = S.page(ch, "id/slice-t", meta, ups)
    inputs = {"page": pg, "pinned_network": "regtest", "pinned_genesis": ch.genesis,
              "expected_owner_policy": {"kind": "key", "pk": S.pub(S.priv("B")).hex()}}
    lit = T.verify(inputs, "artifact-notarization")
    alt = T.verify(inputs, "artifact-notarization", {"spec02_153_precedence": True})
    print("synthetic page: reg_h=%d heights=%s break at %d (SIGHASH_NONE transfer), frame 0x0b(h_c=0) at %d"
          % (meta["reg_h"], meta["heights"], meta["heights"][2], meta["heights"][3]))
    print("  PROFILE:71 literal (decode/range first)  ->", lit[0], lit[1], "|", lit[2].get("why"))
    print("  SPEC-02:153 post-break inert precedence  ->", alt[0], alt[1], "| custody_broken =", alt[2].get("state", {}).get("custody_broken"))
    # controls: no frame -> ADMIT under both; pre-break frame h_c < reg_h -> TICKET_PROOF_INVALID under both
    ch2, ups2, meta2 = S.build_history(steps=[{"kind": "self", "key_from": "A"}, {"kind": "transfer", "key_from": "A", "key_to": "B", "hashtype": 0x02}, {"kind": "self", "key_from": "B"}])
    in2 = dict(inputs, page=S.page(ch2, "id/slice-t", meta2, ups2), pinned_genesis=ch2.genesis)
    c_noframe = (T.verify(in2, "artifact-notarization")[:2], T.verify(in2, "artifact-notarization", {"spec02_153_precedence": True})[:2])
    ch3, ups3, meta3 = S.build_history(steps=[{"kind": "self", "key_from": "A", "frame_hc": 0}])
    in3 = {"page": S.page(ch3, "id/slice-t", meta3, ups3), "pinned_network": "regtest", "pinned_genesis": ch3.genesis,
           "expected_owner_policy": {"kind": "key", "pk": S.pub(S.priv("A")).hex()}}
    c_prebreak = (T.verify(in3, "artifact-notarization")[:2], T.verify(in3, "artifact-notarization", {"spec02_153_precedence": True})[:2])
    print("  control (no frame):            literal", c_noframe[0], "| 153-precedence", c_noframe[1])
    print("  control (pre-break h_c<reg_h): literal", c_prebreak[0], "| 153-precedence", c_prebreak[1], "(pins d18-dec5-tier2-0x0b-below-registration-height-refuse)")
    controls_ok = c_noframe == (("ADMIT", None), ("ADMIT", None)) and c_prebreak == (("REFUSE", "TICKET_PROOF_INVALID"), ("REFUSE", "TICKET_PROOF_INVALID"))
    diverge = lit[:2] == ("REFUSE", "TICKET_PROOF_INVALID") and alt[:2] == ("ADMIT", None)
    conf = anchors_ok and t1_hits == 0 and t2_hits == 0 and diverge and controls_ok
    print("RESULT: %s %s" % ("CONFIRMED" if conf else "NOT-CONFIRMED",
          "post-break 0x0b with h_c < reg_h: PROFILE:71/SPEC-02:268 give REFUSE (TICKET_PROOF_INVALID/CHAIN_FRAME_INVALID) while SPEC-02:153/SPEC-05:105 give inert (ADMIT); 0 vectors pin the intersection"
          if conf else "readings agree or a vector covers the intersection"))
    sys.exit(0 if conf else 1)
except SystemExit:
    raise
except Exception as e:
    import traceback; traceback.print_exc()
    print("RESULT: NOT-CONFIRMED error %r" % (e,)); sys.exit(2)
