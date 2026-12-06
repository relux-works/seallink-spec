#!/usr/bin/env python3
"""PoC T-02: `h_seg` is under-defined when a registration has >= 2 custody breaks, and each literal
reading violates one of the security properties the same text states.

Anchors (checked verbatim below):
  SPEC-02:153 "Define **`h_seg`** for a registration as the confirmed height of the latest update at which
              `custody_broken` became `true` (or `reg_h` when no custody break occurred). Any confirmed `0x0b` ...
              emitted at or after a custody break (`had_custody_break == true`) whose `h_c < h_seg` is **strictly inert**"
              "... a post-theft hijacker ... can NEVER retroactively kill pre-theft historical credentials"
  PROFILE:68  "latches **`custody_broken = true` monotonically**"  (so it 'becomes true' only once)
  SPEC-05:105 "if a non-owner-authored transfer broke custody at height `h_seg`" (singular) and
              "`0x0b(role ∈ {"cred", "notary", "release"}, h_c)` applies **strictly to issued objects ... anchored at `h_anchor >= h_c`**"
  SPEC-05:111 "Multiple breaks matching the same policy ... narrow by `min(h_c)`"
Readings of h_seg:
  A  first break (monotonic latch: custody_broken 'became true' exactly once)
  B  latest break in the registration's whole history ('the latest update ... for a registration')
  C  latest break at or before the frame being evaluated (walk-order; matches CHANGELOG 'latest custody-break segment')
Scenario (all owner-authored frames are role=cred against the SAME compromised cred policy P_c of owner B1):
  reg_h=100 owner O; h=200 O->B1 transfer signed SIGHASH_SINGLE|ANYONECANPAY (public sale offer => custody break #1);
  B1 issues credential X anchored h=220 (legit); B1's cred key is stolen at ~h=250, attacker forges credential Y anchored h=260;
  h=290 B1 (owner-authored) emits 0x0b(cred, P_c, h_c=250);  h=300 thief T2 takes the name via a non-SIGHASH_ALL
  signature (custody break #2);  h=310 T2 (owner-authored) emits 0x0b(cred, P_c, h_c=210) to kill B1-era X.
Required by the text's stated goals: X ADMIT (T2 must never retroactively kill pre-theft credentials),
Y REFUSE CRED_ISSUER_CLOSED (B1's own break kills objects anchored >= 250).
Also scans all vectors: lineages with >= 2 custody breaks (scan_custody.json).
CONFIRMED iff anchors present, 0 vectors with >= 2 breaks, readings A and B each violate one goal and disagree.
"""
import os, sys, json
W = os.path.dirname(os.path.abspath(__file__))
try:
    def line(p, n): return open(p).read().split("\n")[n - 1]
    anchors = [
        ("spec/SPEC-02-ledger-and-names.md", 153, ["the confirmed height of the latest update at which `custody_broken` became `true`",
                                                   "(`had_custody_break == true`) whose `h_c < h_seg` is **strictly inert**",
                                                   "can NEVER retroactively kill pre-theft historical credentials"]),
        ("profiles/PROFILE-artifact-v1.md", 68, ["latches **`custody_broken = true` monotonically**"]),
        ("spec/SPEC-05-contracts-and-credentials.md", 105, ["if a non-owner-authored transfer broke custody at height `h_seg`"]),
        ("spec/SPEC-05-contracts-and-credentials.md", 111, ["Multiple breaks matching the same policy (or `log_seal`) narrow by `min(h_c)`"]),
    ]
    aok = True
    for p, n, fr in anchors:
        t = line(p, n)
        for f in fr:
            ok = f in t; aok &= ok; print("anchor %s:%d %s %s" % (p, n, "OK" if ok else "MISSING", f[:80]))
    sc = json.load(open(os.path.join(W, "scan_custody.json")))
    multi = sc["stats"].get("lineages_with_2plus_breaks", 0)
    print("vectors: %d lineages scanned, %d with a custody break, %d with >= 2 breaks"
          % (sc["stats"]["lineages"], sc["stats"]["lineages_with_break"], multi))
    breaks = [200, 300]
    frames = [{"by": "B1", "emitted": 290, "h_c": 250}, {"by": "T2", "emitted": 310, "h_c": 210}]
    creds = {"X(B1 legit, anchored 220)": 220, "Y(forged w/ stolen key, anchored 260)": 260}
    def hseg(reading, frame):
        prior = [b for b in breaks if b <= frame["emitted"]]
        if not prior: return None
        return {"A": breaks[0], "B": breaks[-1], "C": prior[-1]}[reading]
    out = {}
    for rd in "ABC":
        active = [f for f in frames if not (hseg(rd, f) is not None and f["h_c"] < hseg(rd, f))]
        cutoff = min([f["h_c"] for f in active], default=None)   # SPEC-05:111 narrow by min(h_c)
        verd = {k: ("REFUSE CRED_ISSUER_CLOSED" if (cutoff is not None and h >= cutoff) else "ADMIT") for k, h in creds.items()}
        out[rd] = verd
        print("reading %s: h_seg(B1 frame)=%s h_seg(T2 frame)=%s active=%s cutoff=%s -> %s"
              % (rd, hseg(rd, frames[0]), hseg(rd, frames[1]), [f["by"] for f in active], cutoff, verd))
    want = {"X(B1 legit, anchored 220)": "ADMIT", "Y(forged w/ stolen key, anchored 260)": "REFUSE CRED_ISSUER_CLOSED"}
    viol = {rd: [k for k in want if out[rd][k] != want[k]] for rd in "ABC"}
    print("goal violations:", viol)
    conf = aok and multi == 0 and viol["A"] and viol["B"] and not viol["C"] and out["A"] != out["B"]
    print("RESULT: %s %s" % ("CONFIRMED" if conf else "NOT-CONFIRMED",
          "h_seg with >=2 custody breaks is unpinned (0 vectors); reading A lets a 2nd thief kill pre-theft credential X, reading B admits forged credential Y; only the non-literal walk-order reading C meets both stated goals"
          if conf else "readings agree or a vector pins multi-break h_seg"))
    sys.exit(0 if conf else 1)
except Exception as e:
    import traceback; traceback.print_exc(); print("RESULT: NOT-CONFIRMED error %r" % (e,)); sys.exit(2)
