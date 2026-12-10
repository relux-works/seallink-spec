#!/usr/bin/env python3
"""Item 1 (draft.25): Status/Version headers on the 12 decided docs + RUNNERS.md, the count==1 Version rule,
RUNNERS line-1 tag, README/profiles-README status tables, and OPEN-QUESTIONS.md (OQ-006 Blocks `chain-tested`,
0 open rows blocking v1.0.0 / rc1). Usage: python -I check_status_headers_d25.py [<checkout>]
Itemized output; exit 0 if all checks hold, 1 otherwise, 2 on error."""
import glob, os, re, subprocess, sys
ROOT = sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-g"
os.chdir(ROOT)
EXP = "1.0.0-draft.25"
DECIDED12 = ["CONFORMANCE.md"] + sorted(glob.glob("spec/SPEC-0*.md")) + ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md"]
ALL14 = DECIDED12 + ["OPEN-QUESTIONS.md", "vectors/RUNNERS.md"]
def L(p): return open(p, encoding="utf-8").read().split("\n")
checks = []
def check(name, ok, detail=""):
    checks.append((name, ok)); print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if detail else ""))
def header(lines):
    h = []
    for i, l in enumerate(lines[:40], 1):
        if i > 1 and (l.startswith("## ") or l.strip() == "---"): break
        h.append((i, l))
    return h
try:
    assert len(DECIDED12) == 12, DECIDED12
    info = {}
    for f in ALL14:
        ls = L(f); h = header(ls)
        st = [(i, l) for i, l in h if l.startswith("- **Status:**")]
        ver = [(i, l) for i, l in h if l.startswith("- **Version:**")]
        mat = [(i, l) for i, l in h if l.startswith("- **Evidence / Maturity:**")]
        allver = [i for i, l in enumerate(ls, 1) if l.startswith("- **Version:** `")]
        sval = re.match(r"- \*\*Status:\*\* `([^`]*)`", st[0][1]).group(1) if st else None
        vm = re.match(r"- \*\*Version:\*\* `([^`]*)`$", ver[0][1]) if ver else None
        mval = re.match(r"- \*\*Evidence / Maturity:\*\* `([^`]*)`", mat[0][1]).group(1) if mat else None
        info[f] = dict(status=sval, status_line=st[0][0] if st else None, version=vm.group(1) if vm else None, nver=len(allver), maturity=mval)
    print("== 1a. Status: decided on the 12 decided docs")
    for f in DECIDED12:
        check(f"{f}:{info[f]['status_line']} Status `decided`", info[f]["status"] == "decided", f"got {info[f]['status']!r}")
    print("== 1b. vectors/RUNNERS.md")
    check(f"vectors/RUNNERS.md:{info['vectors/RUNNERS.md']['status_line']} Status `decided`", info["vectors/RUNNERS.md"]["status"] == "decided")
    r1 = L("vectors/RUNNERS.md")[0]; m = re.search(r"\(`v([^`]+)`\)$", r1)
    check("vectors/RUNNERS.md:1 heading tag (`v1.0.0-draft.25`)", bool(m) and m.group(1) == EXP, repr(r1))
    print("== 1c. Version header == 1.0.0-draft.25, exactly one '- **Version:** `' line (CONFORMANCE §4.1 count==1)")
    for f in ALL14:
        check(f"{f} Version {EXP} x1", info[f]["version"] == EXP and info[f]["nver"] == 1, f"version={info[f]['version']!r} lines={info[f]['nver']}")
    print("   OPEN-QUESTIONS.md Status line present:", info["OPEN-QUESTIONS.md"]["status"])
    print("== 1d. Evidence / Maturity values (informational, see item 8)")
    for f in ALL14:
        if info[f]["maturity"]: print(f"   {f}: {info[f]['maturity']}")
    print("== 1e. No leftover 'Status: draft'/'pending' on normative headers; drafts stay exploratory")
    bad = [f for f in ALL14 if info[f]["status"] not in (None, "decided")]
    check("no normative md with Status other than decided", not bad, str(bad))
    drafts = sorted(glob.glob("profiles/drafts/PROFILE-*.md"))
    dst = {d: [l for l in L(d)[:12] if l.startswith("- **Status:**")] for d in drafts}
    check(f"{len(drafts)} profiles/drafts are exploratory-draft (non-normative)", all(v and "exploratory-draft" in v[0] for v in dst.values()), "")
    dver = {d: [l for l in L(d)[:12] if l.startswith("- **Version:**") or "Target" in l] for d in drafts}
    print("   drafts version/target lines:", sorted({tuple(v) for v in dver.values()})[:3])
    print("== 1f. README.md / profiles/README.md status tables vs headers")
    def trows(path, key_re):
        out = {}
        for i, l in enumerate(L(path), 1):
            mm = re.match(key_re, l)
            if mm: out[mm.group(1)] = (i, [c.strip() for c in l.strip().strip("|").split("|")])
        return out
    for k, (i, cells) in sorted(trows("README.md", r"\| \[(SPEC-0\d)[^\]]*\]").items()):
        f = [x for x in ALL14 if k in x][0]
        st, mt = cells[2].strip("`"), cells[3].strip("`")
        check(f"README.md:{i} {k} status/maturity = header", st == info[f]["status"] and mt == info[f]["maturity"], f"table=({st},{mt}) header=({info[f]['status']},{info[f]['maturity']})")
    for k, (i, cells) in sorted(trows("profiles/README.md", r"\| \[`(PROFILE-[a-z]+-v1)\.md`\]").items()):
        f = [x for x in ALL14 if k in x][0]
        st, mt = cells[2].strip("`"), cells[3].strip("`")
        check(f"profiles/README.md:{i} {k} status/maturity = header", st == info[f]["status"] and mt == info[f]["maturity"], f"table=({st},{mt}) header=({info[f]['status']},{info[f]['maturity']})")
    print("== 1g. OPEN-QUESTIONS.md")
    OQ = L("OPEN-QUESTIONS.md"); rows = []
    for i, l in enumerate(OQ, 1):
        m6 = re.match(r"^\| `(OQ-\d{3})` \| (.*?) \| (.*?) \| (.*?) \| (.*?) \| (.*) \|$", l)
        m5 = re.match(r"^\| `(OQ-\d{3})` \| (.*?) \| (.*?) \| (.*?) \| (.*?) \|$", l)
        if m6 and "`open`" in m6.group(3): rows.append(dict(line=i, id=m6.group(1), status=m6.group(3).strip("`"), blocks=m6.group(4).strip("`")))
        elif m5: rows.append(dict(line=i, id=m5.group(1), status="decided-constant", blocks="-"))
    for r in rows: print(f"   OPEN-QUESTIONS.md:{r['line']} {r['id']} status={r['status']} blocks={r['blocks']}")
    op = [r for r in rows if r["status"] == "open"]
    oq6 = [r for r in rows if r["id"] == "OQ-006"]
    check("OQ-006 row: status `open`, Blocks `chain-tested`", bool(oq6) and oq6[0]["status"] == "open" and oq6[0]["blocks"] == "chain-tested", str(oq6))
    blk = [r["id"] for r in op if re.search(r"v1\.0\.0|rc1|^1\.0$", r["blocks"])]
    check("0 open OQ rows block v1.0.0 / rc1", not blk, f"open={len(op)} blocks-values={sorted({r['blocks'] for r in op})} offending={blk}")
    gate = [i for i, l in enumerate(OQ, 1) if "Blocks: rc1" in l]
    print(f"   note: the rc1 dual-impl gate blockquote (not an OQ row) carries 'Blocks: rc1' at OPEN-QUESTIONS.md:{gate} (pre-rc1 gate, expected)")
    iv = subprocess.run(["git", "ls-files", "conformance/independent-verification.json"], capture_output=True, text=True).stdout.strip()
    print(f"   conformance/independent-verification.json tracked: {bool(iv)} (expected absent before rc1)")
    mats = {f: info[f]["maturity"] for f in ALL14 if info[f]["maturity"]}
    check("no Evidence/Maturity header claims chain-tested", "chain-tested" not in mats.values(), str(sorted(set(mats.values()))))
    hl = subprocess.run(["git", "grep", "-n", "-E", "OQ-006 -> chain-tested|OQ-006: chain-tested", "--", ":!*.py"], capture_output=True, text=True).stdout.strip().split("\n")
    print(f"   'OQ-006 -> chain-tested' headline phrasings in tracked files: {[':'.join(x.split(':')[:2]) for x in hl if x]} (draft.24 G-08(a))")
    nfail = sum(1 for _, ok in checks if not ok)
    print(f"SUMMARY: {len(checks) - nfail}/{len(checks)} checks pass")
    sys.exit(0 if nfail == 0 else 1)
except Exception as e:
    import traceback; traceback.print_exc(); print(f"ERROR {e}"); sys.exit(2)
