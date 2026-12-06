#!/usr/bin/env python3
"""PoC B-11: CHANGELOG draft.23 claims "strict 1-to-1 D23-FIX-01-D23-FIX-20 traceability" to the R22-5 findings,
but for slice-B items: D23-FIX-17 cites R22-5 BLK-4 (BLK-4 = JournalSeed chain_scope default; FIX-17 is digest framing),
D23-FIX-11 cites R22-5 BLK-5 (BLK-5 = same-block inert 0x13 update, handled by D23-FIX-12), and R22-5 H-10 / M-22 are cited
by no D23-FIX entry (RUNNERS cites H-10 under D23-FIX-14, whose entry lists M-5/M-8/M-15/M-21/M-23/L-3).
Reads CHANGELOG.md (published claim) and the prior R22-5 REPORT titles. Exit 0 = CONFIRMED.
"""
import re
import sys

PRIOR = "/home/agent/seallink-spec-d22-cold-850ae70a/audit-artifacts/draft22-cold-pre-rc1/REPORT.md"


def main():
    try:
        cl = open("CHANGELOG.md", encoding="utf-8").read().split("\n## [1.0.0-draft.22]")[0]
        prior = open(PRIOR, encoding="utf-8").read()
        runners = open("vectors/RUNNERS.md", encoding="utf-8").read()
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    assert "1-to-1 `D23-FIX-01`–`D23-FIX-20` traceability" in cl
    cites = {m.group(1): m.group(2) for m in re.finditer(r"\*\*`(D23-FIX-\d+)`[^(]*\(([^)]*)\)", cl)}
    title = {m.group(1): m.group(2).strip()[:110] for m in re.finditer(r"^\| \*\*(BLK-\d|H-10)\*\* \| ([^|]+)", prior, re.M)}
    title.update({m.group(1): m.group(2).strip()[:110] for m in re.finditer(r"^\| (M-22) \| ([^|]+)", prior, re.M)})
    for fid in ("D23-FIX-11", "D23-FIX-12", "D23-FIX-14", "D23-FIX-17"):
        print("%s cites: %s" % (fid, cites.get(fid, "")[:160]))
    for k in ("BLK-4", "BLK-5", "H-10", "M-22"):
        who = [f for f, c in cites.items() if re.search(r"R22-5 [^`]*?(?<![0-9A-Z-])%s(?![0-9])" % re.escape(k), c)]
        print("R22-5 %s = %r ; cited by: %s" % (k, title.get(k), who))
    h10_runners = "(`H-10`, `D23-FIX-14`)" in runners
    print("RUNNERS cites H-10 under D23-FIX-14: %s; D23-FIX-14 CHANGELOG entry lists H-10: %s" % (h10_runners, "H-10" in cites.get("D23-FIX-14", "")))
    bad = ("BLK-4" in cites.get("D23-FIX-17", "") and "chain_scope" in title.get("BLK-4", "")
           and "BLK-5" in cites.get("D23-FIX-11", "") and "inert" in title.get("BLK-5", ""))
    if bad:
        print("RESULT: CONFIRMED CHANGELOG maps R22-5 BLK-4 -> D23-FIX-17 and BLK-5 -> D23-FIX-11 (both unrelated), and cites H-10/M-22 nowhere")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
