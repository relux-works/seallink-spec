#!/usr/bin/env python3
"""Item 3: stray-backslash scan of markdown using cm_inline (CommonMark code-span + escape rules).
Categories:
 S1  code span whose raw content ends in '\\' (author wrote \\` inside a code span: CommonMark closes the span there)
 S2  '\\|' inside a code span on a NON-table line (escape only honoured in GFM table cells -> renders '\\|')
 S3  '\\' + non-punctuation outside code (renders a literal backslash)
 S4  unescaped '|' inside a code span on a GFM table row (GFM splits the cell)
Usage: check_backslashes.py [files...]   (default: the 14 normative markdown files)"""
import sys, re, pathlib, json
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from cm_inline import scan, selftest
assert selftest()
NORM_MD = ["CONFORMANCE.md", "OPEN-QUESTIONS.md"] + [f"spec/SPEC-0{i}-{s}.md" for i, s in enumerate(
    ["architecture", "wire-and-crypto", "ledger-and-names", "identity-and-custody", "origin-and-guardianship",
     "contracts-and-credentials", "grants-and-delegation", "services-and-portability"])] + \
    ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md", "vectors/RUNNERS.md"]
files = sys.argv[1:] or NORM_MD
res = {"S1": [], "S2": [], "S3": [], "S4": []}
for f in files:
    lines = pathlib.Path(f).read_text(encoding="utf-8").split("\n")
    in_fence = None
    for ln, line in enumerate(lines, 1):
        s = line.lstrip()
        m = re.match(r"(`{3,}|~{3,})", s)
        if in_fence:
            if m and m.group(1)[0] == in_fence[0] and len(m.group(1)) >= len(in_fence) and s.strip() == m.group(1):
                in_fence = None
            continue
        if m:
            in_fence = m.group(1); continue
        is_table = s.startswith("|")
        toks = scan(line)
        for t in toks:
            if t[0] == "code":
                content = t[1]
                if content.endswith("\\"):
                    res["S1"].append((f, ln, line[t[2]:t[3]+40][:120]))
                if not is_table and "\\|" in content:
                    res["S2"].append((f, ln, content[:100]))
                if is_table and re.search(r"(?<!\\)\|", content):
                    res["S4"].append((f, ln, content[:100]))
            elif t[0] == "bs_literal":
                res["S3"].append((f, ln, line[max(0, t[1]-30):t[1]+30]))
for k in res:
    print(f"{k}: {len(res[k])}")
    for r in res[k]:
        print(f"   {r[0]}:{r[1]}: {r[2]!r}")
json.dump(res, open(pathlib.Path(__file__).with_suffix(".json"), "w"), indent=1)
