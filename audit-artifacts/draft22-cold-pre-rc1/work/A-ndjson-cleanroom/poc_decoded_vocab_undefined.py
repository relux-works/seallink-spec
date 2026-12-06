#!/usr/bin/env python3
"""PoC A-06 (re-check of draft.21 E2-10 on draft.22, independent code): the PASS rows of opreturn_frames[] /
opreturn_criticality[] assert a vector-local `decoded` object, but (a) RUNNERS §5.2 never says what a PASS row asserts or how
`decoded` is compared, and (b) some `decoded` member names occur nowhere in the 41-file normative corpus (the SPEC/registry
names differ).  RUNNERS §7.1 'ok' requires matching 'all asserted digests, commitments, and post-conditions'.

Runs from the repo root, offline, deterministic.  Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import glob
import json
import re
import sys


def corpus41():
    files = (sorted(glob.glob("spec/SPEC-0[0-7]-*.md")) + sorted(glob.glob("schemas/*.schema.json")) + sorted(glob.glob("registry/*.json"))
             + ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md",
                "conformance/schemas/chainview.schema.json", "conformance/schemas/independent-verification.schema.json",
                "CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"])
    return {p: open(p, encoding="utf-8").read() for p in files}


def main():
    C = corpus41()
    assert len(C) == 41, len(C)
    L = C["vectors/RUNNERS.md"].splitlines()
    s52 = C["vectors/RUNNERS.md"].split("### 5.2")[1].split("### 5.3")[0]
    b_frames = next((i + 1, l.strip()) for i, l in enumerate(L) if l.startswith("- `opreturn_frames[]`"))
    b_crit = next((i + 1, l.strip()) for i, l in enumerate(L) if l.startswith("- `opreturn_criticality[]`"))
    print("RUNNERS.md:%d %s" % b_crit)
    print("RUNNERS.md:%d %s" % b_frames)
    print("RUNNERS §5.2 mentions 'decoded': %s" % ("decoded" in s52))
    v = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))
    rows = [("opreturn_frames", it) for it in v["opreturn_frames"]] + [("opreturn_criticality", it) for it in v["opreturn_criticality"]]
    keys = sorted({k for _, it in rows for k in it["decoded"]})

    def defined(k):
        pat = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(k) + r"(?![A-Za-z0-9_])")
        return [p for p, t in C.items() if pat.search(t)]
    undefined = [k for k in keys if not defined(k)]
    for k in keys:
        d = defined(k)
        print("decoded key %-15s defined in %d normative file(s)%s" % (k, len(d), "" if d else "  <-- UNDEFINED"))
    hits = [("%s#%s" % (s, it["id"]), sorted(set(it["decoded"]) & set(undefined))) for s, it in rows if set(it["decoded"]) & set(undefined)]
    print("rows asserting an undefined decoded key: %d/%d" % (len(hits), len(rows)))
    for h in hits:
        print("   %s %s" % h)
    l0c = next(i + 1 for i, l in enumerate(C["spec/SPEC-02-ledger-and-names.md"].splitlines()) if "<target_reg_txid:32B>" in l)
    print("SPEC-02-ledger-and-names.md:%d names the 0x0c fields binding_id / target_reg_txid / target_reg_vout_le32; "
          "registry/opreturn-actions.json names the ranges critical_forward_only_reserved_range / advisory_ignorable_range" % l0c)
    if undefined and hits and "decoded" not in s52:
        print("RESULT: CONFIRMED %d direct-suite PASS rows assert decoded keys %s that no normative file defines, and RUNNERS §5.2 "
              "does not define the PASS assertion" % (len(hits), undefined))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
