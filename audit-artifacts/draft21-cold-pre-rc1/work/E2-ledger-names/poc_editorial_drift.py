#!/usr/bin/env python3
"""PoC E2-F11 (editorial): traceability drift in the E2 slice.
 a) PROFILE-artifact-v1 change-ID labels disagree with CHANGELOG/vector IDs for D21-FIX-08/09/10;
 b) RUNNERS §4.1 script_parse cites SPEC-02 §2.1 (grammar lives in §3.2);
 c) vector notes still describe 0x13 frames as "80B" although every 0x13 frame they carry is 82 bytes;
 d) RUNNERS §3.3 and vector notes reference reference-implementation internals (function names / line numbers)."""
import json, os, re, sys
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cleanroom_ledger as C


def main():
    prof = open("profiles/PROFILE-artifact-v1.md", encoding="utf-8").read().splitlines()
    chg = open("CHANGELOG.md", encoding="utf-8").read()
    run = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
    a1 = "Profile transport bounds & mandatory Tier-1 full-node fallback (`D21-FIX-08`, `D21-FIX-09`)" in prof[49]
    a2 = "mandatory `tip_value_validated` (`D21-FIX-10`)" in prof[67]
    a3 = "defeating empty-tail cursor spoofing (`D21-FIX-09`); enforced full `4 MiB` wire ingress on `seallink-tier2-name-history/1` (`D21-FIX-10`)" in chg
    print("a) PROFILE:50 labels transport bounds D21-FIX-08/09:", a1, "| PROFILE:68 labels tip_value_validated D21-FIX-10:", a2,
          "| CHANGELOG says D21-FIX-09 = tip_value_validated, D21-FIX-10 = 4 MiB:", a3)
    b = any("`script_parse`" in l and "(`SPEC-02 §2.1`)" in l for l in run)
    print("b) RUNNERS §4.1 script_parse cites SPEC-02 §2.1:", b)
    with open("vectors/security-conformance.json", "rb") as f:
        doc = json.loads(f.read())
    stale = []
    impl = []
    for c in doc["cases"]:
        note = (c.get("note") or c.get("description") or "")
        if re.search(r"\b80B\b|80-byte", note) and "0x13" in note:
            sizes = set()
            def walk(o):
                if isinstance(o, dict):
                    for v in o.values(): walk(v)
                elif isinstance(o, list):
                    for v in o: walk(v)
                elif isinstance(o, str) and o.startswith("6a05534c4e4b13"):
                    sizes.add(len(o) // 2)
            walk(c)
            stale.append((c["id"], sorted(sizes)))
        if re.search(r"\(L\d{3,5}\b|\bL\d{3,5}\)|\bkills L\d{3,5}\b|(?<![A-Za-z0-9])_[a-z][a-z0-9_]{3,}\b", note):
            impl.append(c["id"])
    mislabeled = [s for s in stale if s[1] and 80 not in s[1]]
    print("c) notes saying 80B 0x13: %d; of which carry only 82B frames: %d e.g. %s" % (len(stale), len(mislabeled), mislabeled[:4]))
    r33 = [l for l in run if "_binding_history_ok_until" in l or "_abort_rec_invalid" in l]
    print("d) RUNNERS lines naming implementation functions:", len(r33), "| vector notes citing implementation lines/functions:", len(impl), "e.g.", impl[:3])
    if a1 and a2 and a3 and b and mislabeled and r33:
        print("RESULT: CONFIRMED editorial/traceability drift (labels, anchor, %d stale '80B 0x13' notes, implementation-internal references)" % len(mislabeled))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:  # deterministic error path required by the evidence standard
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
