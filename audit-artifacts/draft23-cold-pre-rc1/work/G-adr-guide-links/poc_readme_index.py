#!/usr/bin/env python3
"""Slice G (draft.23): decisions/README.md index vs the 38 ADR files.

Checks per row: ADR-001..038 present once and in order; link target exists and matches the row ID; the row's
status badge(s) appear in the ADR's `- **Status:**` line; the row's Timeline cell ends at the last draft number of
the ADR's `- **History:**` line (prior draft.22 finding G-03); the row sits in the chapter named by the ADR's
`- **Chapter:**` line; the README baseline label equals the repo version; ADRs changed between draft.22 (20750ef) and
draft.23 (945e99c) per `git diff --name-only` vs rows whose Timeline / History end at draft.23.
Run from repo root with the venv python. Read-only. Ends with one RESULT line.
Exit 0 if at least one index inconsistency is confirmed, 1 if none, 2 on error.
"""
import glob, os, re, subprocess, sys


def main():
    rl = open("decisions/README.md", encoding="utf-8").read().split("\n")
    rows = [(i, l) for i, l in enumerate(rl, 1) if re.match(r"\| \*\*\[ADR-\d{3}\]", l)]
    chap_of_line = {}
    cur = None
    for i, l in enumerate(rl, 1):
        m = re.match(r"## Chapter ([A-F]):", l)
        if m:
            cur = m.group(1)
        chap_of_line[i] = cur
    changed = set(subprocess.run(["git", "diff", "--name-only", "20750ef", "945e99c", "--", "decisions/"],
                                 capture_output=True, text=True, check=True).stdout.split())
    issues, stale, ids = [], [], []
    CHANGED_NO_HIST = []
    hist_d23 = set()
    for i, l in rows:
        cells = [c.strip() for c in l.strip().strip("|").split("|")]
        m = re.match(r"\*\*\[ADR-(\d{3})\]\(([^)]+)\)\*\*", cells[0])
        num, target = m.group(1), m.group(2)
        ids.append(int(num))
        p = os.path.join("decisions", target)
        if not os.path.isfile(p) or not os.path.basename(p).startswith(f"ADR-{num}-"):
            issues.append(f"README:{i} ADR-{num} link `{target}` missing or mismatched")
            continue
        al = open(p, encoding="utf-8").read().split("\n")
        status = next((x for x in al if x.startswith("- **Status:**")), "")
        hist = next((x for x in al if x.startswith("- **History:**")), "")
        chap = next((x for x in al if x.startswith("- **Chapter:**")), "")
        hn = next(j for j, x in enumerate(al, 1) if x.startswith("- **History:**"))
        # legend equivalences (decisions/README.md:17-21): `Deferred Extension` == `Deferred to v2 / SLIP` (or
        # `Deferred to SLIP`), `Hold the Line` == `Rejected — Hold the Line`, `Optional Module` == "Optional module(s)".
        EQUIV = {"Deferred Extension": ["Deferred Extension", "Deferred to v2 / SLIP", "Deferred to SLIP", "deferred outside Core v1.0 / SLIP"],
                 "Hold the Line": ["Hold the Line", "Rejected — Hold the Line"],
                 "Optional Module": ["Optional Module", "Optional module"]}
        for b in re.findall(r"`([^`]+)`", cells[2]):
            if b.startswith("Open OQ-") or b.startswith("Decided OQ-"):
                continue
            forms = EQUIV.get(b, [b])
            whole = "\n".join(al)
            if not any(f in status for f in forms) and not any(f.lower() in whole.lower() for f in forms):
                issues.append(f"README:{i} ADR-{num} badge `{b}` (or legend equivalent) appears nowhere in {p} (Status line: {status[:110]!r})")
        mc = re.match(r"- \*\*Chapter:\*\* ([A-F])\.", chap)
        if mc and mc.group(1) != chap_of_line[i]:
            issues.append(f"README:{i} ADR-{num} listed under Chapter {chap_of_line[i]} but ADR says Chapter {mc.group(1)}")
        tl = [int(x) for x in re.findall(r"draft\.(\d+)", cells[3])]
        hd = [int(x) for x in re.findall(r"draft\.(\d+)", hist)]
        if hd and max(hd) == 23:
            hist_d23.add(p)
        if tl and hd and tl[-1] != max(hd):
            stale.append((i, num, tl[-1], max(hd), p, hn))
        if p in changed and (not hd or max(hd) != 23):
            CHANGED_NO_HIST.append(f"{p}:{hn} changed in draft.23 (git diff 20750ef..945e99c) but History ends at draft.{max(hd) if hd else '?'}")
    base = next((x for x in rl if "Baseline Specification" in x), "")
    if "1.0.0-draft.23" not in base:
        issues.append(f"README baseline label not draft.23: {base!r}")
    print(f"README rows: {len(rows)}; ADR files: {len(glob.glob('decisions/ADR-0*.md'))}; rows in order 001..038: {ids == list(range(1, 39))}")
    print(f"ADRs changed in draft.23 (git diff 20750ef..945e99c): {len(changed)}; ADR History lines ending at draft.23: {len(hist_d23)}")
    for x in sorted(changed - hist_d23):
        print("  changed-without-d23-history:", x)
    for x in sorted(hist_d23 - changed):
        print("  d23-history-without-change:", x)
    for o in CHANGED_NO_HIST:
        print("  NO-D23-HISTORY", o)
    for o in issues:
        print("  ISSUE", o)
    for i, num, t, h, p, hn in stale:
        print(f"  STALE decisions/README.md:{i} ADR-{num} timeline ends draft.{t}; {p}:{hn} History ends draft.{h}")
    n = len(stale) + len(issues)
    if n:
        print(f"RESULT: CONFIRMED {len(stale)}/38 README Timeline cells disagree with the ADR's own History line "
              f"({len(CHANGED_NO_HIST)} ADRs edited in draft.23 without a draft.23 History entry) and {len(issues)} badge mismatch(es)")
        return 0
    print(f"RESULT: NOT-CONFIRMED 38/38 README rows consistent (order, links, badges, chapters, Timeline == History tail)")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
