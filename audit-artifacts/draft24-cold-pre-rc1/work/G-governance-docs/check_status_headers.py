#!/usr/bin/env python3
"""Item 1: Status/Version headers of the normative markdown + cross-doc status claims.
Run from repo root: <venv>/python -I audit-artifacts/.../check_status_headers.py"""
import re, sys, pathlib
R = pathlib.Path(".")
NORM_MD = ["CONFORMANCE.md", "OPEN-QUESTIONS.md"] + [f"spec/{p.name}" for p in sorted((R/"spec").glob("SPEC-0*.md"))] + \
          ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md", "vectors/RUNNERS.md"]
EXP_VER = "1.0.0-draft.24"
problems = []; rows = []
for f in NORM_MD:
    lines = (R/f).read_text(encoding="utf-8").split("\n")
    hdr = []
    for i, l in enumerate(lines[:40], 1):
        if i > 1 and (l.startswith("## ") or l.strip() == "---"):
            break
        hdr.append((i, l))
    ver = [(i, l) for i, l in hdr if l.startswith("- **Version:**")]
    st = [(i, l) for i, l in hdr if l.startswith("- **Status:**")]
    mat = [(i, l) for i, l in hdr if l.startswith("- **Evidence / Maturity:**")]
    # whole-file occurrences of a Version header line (count==1 rule of CONFORMANCE §4.1 item 4)
    all_ver = [i for i, l in enumerate(lines, 1) if l.startswith("- **Version:** `")]
    vval = re.match(r"- \*\*Version:\*\* `([^`]*)`$", ver[0][1]).group(1) if ver and re.match(r"- \*\*Version:\*\* `([^`]*)`$", ver[0][1]) else None
    sval = re.match(r"- \*\*Status:\*\* `([^`]*)`", st[0][1]).group(1) if st else None
    mval = re.match(r"- \*\*Evidence / Maturity:\*\* `([^`]*)`", mat[0][1]).group(1) if mat else None
    st_other = sorted(set(re.findall(r"`(draft|decided|open|exploratory-draft|prose|vectors|dual-impl|chain-tested)`", st[0][1]))) if st else []
    rows.append((f, ver[0][0] if ver else None, vval, len(all_ver), st[0][0] if st else None, sval, st_other, mval))
    if vval != EXP_VER: problems.append(f"{f}: Version header {vval!r}")
    if len(all_ver) != 1: problems.append(f"{f}: {len(all_ver)} '- **Version:** `' lines (count==1 rule)")
    if f != "OPEN-QUESTIONS.md" and sval != "decided": problems.append(f"{f}: Status {sval!r}")
runners1 = (R/"vectors/RUNNERS.md").read_text(encoding="utf-8").split("\n")[0]
m = re.search(r"\(`v([^`]+)`\)$", runners1)
print("== Header table (file, ver_line, version, #version_lines, status_line, status, backticked values on status line, maturity)")
for r in rows: print("  ", r)
print("RUNNERS.md:1 =", repr(runners1), "-> tag", m.group(1) if m else None)
if not m or m.group(1) != EXP_VER: problems.append("RUNNERS.md:1 tag mismatch")
n_status = sum(1 for r in rows if r[5] is not None); n_decided = sum(1 for r in rows if r[5] == "decided")
print(f"Status lines: {n_status}/{len(rows)} files; decided: {n_decided}; files without Status line: {[r[0] for r in rows if r[5] is None]}")
print(f"Version lines == {EXP_VER}: {sum(1 for r in rows if r[2]==EXP_VER)}/{len(rows)}")
mats = {r[0]: r[7] for r in rows if r[7]}
print("Maturity values:", mats)
# README suite table + profiles/README table vs headers
def table_rows(path, key_re):
    out = {}
    for i, l in enumerate((R/path).read_text(encoding="utf-8").split("\n"), 1):
        mm = re.match(key_re, l)
        if mm:
            cells = [c.strip() for c in l.strip().strip("|").split("|")]
            out[mm.group(1)] = (i, cells)
    return out
rd = table_rows("README.md", r"\| \[(SPEC-0\d)[^\]]*\]")
for k, (i, cells) in sorted(rd.items()):
    f = [r for r in rows if k in r[0]][0]
    st, mt = cells[2].strip("`"), cells[3].strip("`")
    ok = (st == f[5] and mt == f[7])
    print(f"README.md:{i} {k}: status={st} maturity={mt} header=({f[5]},{f[7]}) {'OK' if ok else 'MISMATCH'}")
    if not ok: problems.append(f"README.md:{i} {k} table vs header")
pr = table_rows("profiles/README.md", r"\| \[`(PROFILE-[a-z]+-v1)\.md`\]")
for k, (i, cells) in sorted(pr.items()):
    f = [r for r in rows if k in r[0]][0]
    st, mt = cells[2].strip("`"), cells[3].strip("`")
    ok = (st == f[5] and mt == f[7])
    print(f"profiles/README.md:{i} {k}: status={st} maturity={mt} header=({f[5]},{f[7]}) {'OK' if ok else 'MISMATCH'}")
    if not ok: problems.append(f"profiles/README.md:{i} {k}")
rl = (R/"README.md").read_text(encoding="utf-8").split("\n")
print("README.md:3-5 headers:", [l[:60] for l in rl[2:5]])
print("PROBLEMS:", problems if problems else "none")
sys.exit(0 if not problems else 1)
