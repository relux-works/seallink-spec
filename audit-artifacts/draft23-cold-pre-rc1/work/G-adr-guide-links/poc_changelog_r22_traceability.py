#!/usr/bin/env python3
"""Slice G (draft.23): CHANGELOG.md draft.23 entry (lines 5-33) traceability claims vs the R22-5 report.

The entry claims "100% closure of ... R22-5 cold pre-RC1 BLK-1..7/H-1..11/M-1..28/L-1..17/OPS-1..7", "strict 1-to-1
D23-FIX-01..20 traceability" and "6 Unanimously Ratified Governance Forks (#1-#6 Option A)". R22-5 is the lead's
draft.22 report (ID scheme BLK/H/M/L/OPS), read read-only via
`git show origin/audit/draft22-cold-pre-rc1-850ae70a:audit-artifacts/draft22-cold-pre-rc1/REPORT.md`.
Checks: (1) which R22-5 IDs no D23-FIX bullet cites; (2) four citations whose bullet text shares no subject with the
cited finding (keyword test, keywords taken from the R22-5 finding title); (3) fork numbers traced in the bullets.
Run from repo root. Read-only, offline, deterministic. One RESULT line; exit 0 confirmed, 1 not, 2 error.
"""
import re, subprocess, sys


def expand(tok):
    """'H-1..H-3' -> [H-1,H-2,H-3]; 'M-16..M-20'; 'L-1..L-17'; 'L-05' -> L-5."""
    m = re.fullmatch(r"([A-Z]+)-0*(\d+)\.\.(?:[A-Z]+-)?0*(\d+)", tok)
    if m:
        return [f"{m.group(1)}-{i}" for i in range(int(m.group(2)), int(m.group(3)) + 1)]
    m = re.fullmatch(r"([A-Z]+)-0*(\d+)", tok)
    return [f"{m.group(1)}-{int(m.group(2))}"] if m else []


def main():
    ch = open("CHANGELOG.md", encoding="utf-8").read().split("\n")
    entry = "\n".join(ch[4:33])
    head = ch[6]
    rep = subprocess.run(["git", "show", "origin/audit/draft22-cold-pre-rc1-850ae70a:audit-artifacts/draft22-cold-pre-rc1/REPORT.md"],
                         capture_output=True, text=True, check=True).stdout
    titles = {}
    for l in rep.split("\n"):
        m = re.match(r"\| \*{0,2}((?:BLK|H|M|L|OPS)-\d+)\*{0,2} \| (.*?) \|", l)
        if m and m.group(1) not in titles:
            titles[m.group(1)] = m.group(2)
    universe = [f"BLK-{i}" for i in range(1, 8)] + [f"H-{i}" for i in range(1, 12)] + [f"M-{i}" for i in range(1, 29)] + \
               [f"L-{i}" for i in range(1, 18)] + [f"OPS-{i}" for i in range(1, 8)]
    missing_titles = [u for u in universe if u not in titles]
    bullets = {}
    for l in ch[7:33]:
        m = re.match(r"\s+- \*\*`(D23-FIX-\d+)`", l)
        if m:
            bullets[m.group(1)] = l
            cur = m.group(1)
        elif l.strip().startswith("- `07") and "D23-FIX-07" in bullets:
            bullets["D23-FIX-07"] += "\n" + l
    cited = {}
    for fid, text in bullets.items():
        for grp in re.findall(r"`R22-5 ([^`]+)`|R22-5 ([A-Z][A-Z0-9/.\-]+)", text.split(":**")[0] if ":**" in text else text):
            g = grp[0] or grp[1]
            for tok in g.split("/"):
                for x in expand(tok.strip().rstrip(",)")):
                    cited.setdefault(x, []).append(fid)
    uncited = [u for u in universe if u not in cited]
    print(f"R22-5 report IDs parsed: {len(titles)}/{len(universe)} (missing titles: {missing_titles})")
    print(f"D23-FIX bullets: {len(bullets)}; distinct R22-5 IDs cited: {len(cited)}/{len(universe)}")
    print(f"R22-5 IDs cited by NO D23-FIX bullet ({len(uncited)}): {uncited}")
    for u in uncited:
        print(f"   {u}: {titles.get(u, '?')[:150]}")
    # (2) mis-citations: keyword(s) that characterise the R22-5 finding vs the citing bullet's own description
    checks = [("BLK-3", "D23-FIX-16", ["tip_value_validated", "Tier-2", "cursor"]),
              ("BLK-4", "D23-FIX-17", ["JournalSeed", "chain_scope"]),
              ("BLK-5", "D23-FIX-11", ["Step-3", "same-block", "0x13"]),
              ("H-4", "D23-FIX-16", ["fido2", "webauthn", "challenge"])]
    mis = []
    for rid, fid, kws in checks:
        btxt = bullets.get(fid, "")
        cited_here = fid in cited.get(rid, [])
        hit = [k for k in kws if k.lower() in btxt.lower()]
        where = [f for f, t in bullets.items() if any(k.lower() in t.lower() for k in kws) and f != fid]
        print(f"-- {rid} cited by {fid}: {cited_here}; R22-5 title: {titles.get(rid, '?')[:110]!r}")
        print(f"   {fid} text: {btxt.split(':**', 1)[-1].strip()[:200]!r}")
        print(f"   subject keywords {kws} present in {fid}: {hit}; present in other bullets: {where}")
        if cited_here and not hit:
            mis.append(f"{rid}->{fid}")
    forks = sorted(set(re.findall(r"FORK #(\d)", entry)))
    claimed = re.search(r"(\d) Unanimously Ratified Governance Forks \(`#1`–`#(\d)`", head)
    print(f"fork numbers traced in D23 bullets: {forks}; headline claims {claimed.group(1)} forks #1-#{claimed.group(2)}")
    fork_gap = claimed and str(claimed.group(2)) not in forks
    m24 = "M-24" in uncited
    if mis or uncited or fork_gap:
        print(f"RESULT: CONFIRMED CHANGELOG draft.23 traceability is not 1-to-1: {len(uncited)} R22-5 IDs uncited "
              f"(incl. M-24={m24}), {len(mis)} citations on unrelated bullets ({', '.join(mis)}), fork #{claimed.group(2)} untraced={bool(fork_gap)}")
        return 0
    print("RESULT: NOT-CONFIRMED every R22-5 ID is cited by a matching D23-FIX bullet")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback; traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
