#!/usr/bin/env python3
"""Item 8: CHANGELOG draft.24 traceability claims vs the R23-6 (draft.23 cold audit) and R23-3 (red-team) ID sets.
Claims checked (CHANGELOG.md:7): '100% ... R23-6 cold pre-RC1 audit BLK-1..4/H-1..10/M-1..27/L-1..22',
'42/42 R23-3 ... F-01..F-42', 'strict 1-to-1 D24-FIX-01–D24-FIX-22 traceability'.
Inputs (read-only): CHANGELOG.md lines 5-34; the R23-6 REPORT at the read-only draft.23 audit checkout.
Prints which R23-6 / R23-3 IDs no D24-FIX bullet (or the deferred list) cites. Deterministic, offline.
RESULT: CONFIRMED if >=1 R23-6 BLK/H/M/L ID is cited by no draft.24 bullet (claim '100%' / '1-to-1' not traceable)."""
import re, sys, os
R23_6 = "/home/agent/seallink-spec-d23-cold-cc2b6a85/audit-artifacts/draft23-cold-pre-rc1/REPORT.md"
try:
    ch = open("CHANGELOG.md", encoding="utf-8").read().split("\n")
    entry = "\n".join(ch[4:34])          # lines 5..34 = the draft.24 entry
    rep = open(R23_6, encoding="utf-8").read()
except Exception as e:
    print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
# R23-6 IDs = first-column IDs of the findings tables in the draft.23 report
ids6 = []
for m in re.finditer(r"^\| \*{0,2}(BLK-\d+|H-\d+|M-\d+|L-\d+|OPS-\d+)\*{0,2} \|", rep, re.M):
    if m.group(1) not in ids6: ids6.append(m.group(1))
# only the findings section (before the regression table): stop at first duplicate family restart
want = [i for i in ids6 if not i.startswith("OPS")]
def expand(tok):
    m = re.fullmatch(r"(BLK|H|M|L|F|OPS)-(\d+)\.\.(?:\1-)?(\d+)", tok)
    if m: return [f"{m.group(1)}-{n}" for n in range(int(m.group(2)), int(m.group(3)) + 1)]
    return [tok]
cited6, cited3 = {}, {}
bul = [l for l in entry.split("\n") if l.strip().startswith("- **`D24-FIX") or l.strip().startswith("- *Deferred") or l.strip().startswith("- *`draft.23` errata")]
for b in bul:
    tag = re.match(r"\s*- \*+`?([^`:*]+)", b).group(1)
    # parenthetical header of the bullet (traceability list) only
    head = b.split(":**", 1)[0] if ":**" in b else b
    for grp in re.finditer(r"`R23-6 ([^`]+)`", head if "D24-FIX" in tag else b):
        for tok in re.split(r",\s*|/", grp.group(1)):
            tok = tok.strip()
            for t in expand(tok.replace("BLK-1..4", "BLK-1..4")):
                if re.fullmatch(r"(BLK|H|M|L|OPS)-\d+", t): cited6.setdefault(t, []).append(tag)
    for grp in re.finditer(r"`R23-3 ([^`]+)`", head if "D24-FIX" in tag else b):
        for tok in re.split(r",\s*|/", grp.group(1)):
            for t in expand(tok.strip().split(" ")[0]):
                if re.fullmatch(r"F-\d+", t): cited3.setdefault("F-%02d" % int(t[2:]), []).append(tag)
    # ranges like `F-27..F-35`, `H-3..H-8` written with repeated prefix
    for m in re.finditer(r"`R23-6 [^`]*?(BLK|H|M|L)-(\d+)\.\.(?:\1-)?(\d+)", head if "D24-FIX" in tag else b):
        for n in range(int(m.group(2)), int(m.group(3)) + 1): cited6.setdefault(f"{m.group(1)}-{n}", []).append(tag)
    # deferred / errata bullets list further R23-6 IDs without repeating the prefix (e.g. "`L-10` (...)", "`L-12` (...)")
    if "D24-FIX" not in tag and "R23-6" in b:
        for m in re.finditer(r"`((?:BLK|H|M|L)-\d+)`", b): cited6.setdefault(m.group(1), []).append(tag)
    # D24-FIX bodies that name bare R23-6 IDs in parentheses, e.g. "(`L-12`, `L-13`)" -- counted separately (weaker citation)
    if "D24-FIX" in tag and "R23-6" in b:
        for m in re.finditer(r"\(`((?:M|L)-\d+)`(?:, `((?:M|L)-\d+)`)*\)", b.split(":**", 1)[-1]):
            for t in re.findall(r"(?:M|L)-\d+", m.group(0)): cited6.setdefault(t, []).append(tag + "(body)")
    # R23-3 F-41 is a consolidated pack (NEW-S4-01..02,04..05, H4-03(3), H4-09(1,2)); count it cited when its sub-IDs are cited
    if re.search(r"NEW-S4-0[1245]|H4-03\(3\)|H4-09\(", b): cited3.setdefault("F-41", []).append(tag + "(sub-ids)")
    for m in re.finditer(r"F-(\d+)\.\.F-(\d+)", head if "D24-FIX" in tag else b):
        for n in range(int(m.group(1)), int(m.group(2)) + 1): cited3.setdefault("F-%02d" % n, []).append(tag)
    for m in re.finditer(r"\bF-(\d{2})\b", head if "D24-FIX" in tag else b):
        if "R23-3" in head or "R23-3" in b: cited3.setdefault("F-%02d" % int(m.group(1)), []).append(tag)
unc6 = [i for i in want if i not in cited6]
unc3 = ["F-%02d" % n for n in range(1, 43) if "F-%02d" % n not in cited3]
print(f"R23-6 finding IDs in draft.23 REPORT (excl. OPS): {len(want)} -> {want}")
print(f"cited by a draft.24 bullet (D24-FIX or deferred/errata list): {len([i for i in want if i in cited6])}")
print(f"R23-6 IDs cited nowhere: {len(unc6)} -> {unc6}")
print(f"R23-3 F-01..F-42 cited nowhere: {len(unc3)} -> {unc3}")
fixes = sorted(set(re.findall(r"`D24-FIX-(\d+)`", entry)), key=int)
print(f"D24-FIX ids present: {len(fixes)} ({fixes[0]}..{fixes[-1]})")
multi = {i: v for i, v in cited6.items() if len(set(v)) > 1 and i in want}
print(f"R23-6 IDs cited by >1 bullet: {len(multi)} -> {dict(sorted(multi.items()))}")
if unc6:
    print(f"RESULT: CONFIRMED {len(unc6)} of {len(want)} R23-6 BLK/H/M/L IDs are cited by no draft.24 CHANGELOG bullet ({', '.join(unc6)}); '100% closure ... strict 1-to-1 traceability' (CHANGELOG.md:7) is not traceable for them")
    sys.exit(0)
print("RESULT: NOT-CONFIRMED every R23-6 BLK/H/M/L ID is cited by a draft.24 bullet"); sys.exit(1)
