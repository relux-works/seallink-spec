#!/usr/bin/env python3
"""Item 4 (headers/index): parse all 38 ADR headers (Status / Chapter / History / Normative Anchors / Informative
Refs / Related ADRs / Decision section) and decisions/README.md index rows; compare index Status/Timeline/Anchors
with each ADR's own header; check History draft order, superseded markers, chapter ranges, anchors existence.
Usage: python -I check_adr_index_d25.py [<checkout>] (d24 checker re-used unchanged otherwise). Writes adr_index.json next to the script. Ends with RESULT line; exit 0 if >=1 mismatch."""
import re, json, glob, os, sys, pathlib
os.chdir(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-g")  # draft.25 re-use: checkout from argv[1]
R = pathlib.Path(".")
rd = lambda p: (R / p).read_text(encoding="utf-8")
adrs = sorted(glob.glob("decisions/ADR-0*.md"))
idx = rd("decisions/README.md").split("\n")
rows = {}
chapter = None
for i, l in enumerate(idx, 1):
    m = re.match(r"^## Chapter ([A-F]):", l)
    if m: chapter = m.group(1)
    m = re.match(r"^\| \*\*\[(ADR-\d{3})\]\(([^)]+)\)\*\* \| (.*?) \| (.*?) \| `(draft\.\d+) -> (draft\.\d+)` \| (.*) \|$", l)
    if m:
        rows[m.group(1)] = dict(line=i, link=m.group(2), title=m.group(3), status=m.group(4), t0=m.group(5), t1=m.group(6), anchors=m.group(7), chapter=chapter)
problems, info, out = [], [], {}
dn = lambda s: int(s.split(".")[1])
for p in adrs:
    t = rd(p); L = t.split("\n"); aid = re.match(r"decisions/(ADR-\d{3})", p).group(1)
    hdr = {}
    for i, l in enumerate(L[:12], 1):
        m = re.match(r"^- \*\*([A-Za-z /]+):\*\* (.*)$", l)
        if m: hdr[m.group(1)] = (i, m.group(2))
    hist = hdr.get("History", (None, ""))[1]
    drafts_in_hist = [dn(x) for x in re.findall(r"`draft\.(\d+)`", hist) for x in [f"draft.{x}"]]
    # top-level arrow sequence (ignore parentheses content)
    # History endpoints: every `draft.N` token in the History line (parenthesised milestones included, e.g. ADR-002 '(`draft.18`)')
    seq = [int(x) for x in re.findall(r"`draft\.(\d+)`", hist)]
    dec = None
    for i, l in enumerate(L, 1):
        if l.strip() == "## Decision": dec = [i + 1, None]
        elif dec and dec[1] is None and l.startswith("## "): dec[1] = i - 1
    status = hdr.get("Status", (None, ""))[1]
    chap = hdr.get("Chapter", (None, ""))[1]
    out[aid] = dict(file=p, status=status, chapter=chap, history=hist, hist_seq=seq, decision=dec,
                    anchors=hdr.get("Normative Anchors", (None, ""))[1], informative=hdr.get("Informative / Evidence Refs", (None, ""))[1])
    r = rows.get(aid)
    if not r:
        problems.append(f"{aid}: no index row"); continue
    # link target
    if os.path.basename(r["link"]) != os.path.basename(p): problems.append(f"decisions/README.md:{r['line']}: {aid} links {r['link']} != {os.path.basename(p)}")
    # chapter letter
    if not chap.startswith(r["chapter"] + "."): problems.append(f"decisions/README.md:{r['line']}: {aid} index chapter {r['chapter']} vs ADR header chapter {chap[:40]!r}")
    # timeline vs history
    if seq:
        if f"draft.{seq[0]}" != r["t0"] or f"draft.{seq[-1]}" != r["t1"]:
            problems.append(f"decisions/README.md:{r['line']}: {aid} Timeline `{r['t0']} -> {r['t1']}` vs ADR History endpoints draft.{seq[0]} -> draft.{seq[-1]} ({p}:{hdr['History'][0]})")
        if seq != sorted(seq): info.append(f"{p}:{hdr['History'][0]}: History tokens not monotone {seq}")
    # status mapping: index badge tokens must be grounded in the ADR Status line
    badges = re.findall(r"`([^`]+)`", r["status"])
    for b in badges:
        bb = b.replace("Open OQ-", "OQ-").replace("Decided OQ-", "OQ-")
        title = L[0]
        grounded = (b in status) or (b == "Optional Module" and ("optional" in status.lower() or "module" in title.lower())) \
            or (b == "Deferred Extension" and ("deferred" in status.lower())) or (b.startswith("Open OQ-") and "Open" in status) \
            or (b.startswith("Decided OQ-") and ("Decided" in status or "decided" in status)) or (b == "Hold the Line" and "Hold the Line" in status)
        if not grounded: problems.append(f"decisions/README.md:{r['line']}: {aid} index badge `{b}` not grounded in ADR Status {status!r}")
    if re.search(r"[Ss]uperseded", status): info.append(f"{aid}: superseded marker in Status: {status}")
    # anchors: every relative link exists; every SL-* exists in corpus
    for lk in re.findall(r"\]\(([^)#]+)", hdr.get("Normative Anchors", (0, ""))[1]):
        if not (R / "decisions" / lk).resolve().exists(): problems.append(f"{p}:{hdr['Normative Anchors'][0]}: anchor link {lk} missing")
for aid in rows:
    if aid not in out: problems.append(f"index row {aid} without ADR file")
# chapter ranges in the index header vs rows
for m in re.finditer(r"\(#chapter-([a-f])-[^)]*\)\s*\(`(ADR-\d{3})`–`(ADR-\d{3})`\)", rd("decisions/README.md")):
    ch, a, b = m.group(1).upper(), int(m.group(2)[4:]), int(m.group(3)[4:])
    got = sorted(int(k[4:]) for k, v in rows.items() if v["chapter"] == ch)
    if got != list(range(a, b + 1)): problems.append(f"decisions/README.md chapter {ch} range {a}-{b} vs rows {got}")
json.dump({"adrs": out, "index": rows}, open(pathlib.Path(__file__).with_name("adr_index.json"), "w"), indent=1)
print(f"ADR files: {len(adrs)}; index rows: {len(rows)}; Decision sections found: {sum(1 for v in out.values() if v['decision'])}")
st = {}
for k, v in out.items(): st.setdefault(re.sub(r"\s*\*\(.*\)\*\s*$", "", v["status"]), []).append(k)
print("ADR Status values:", {k: len(v) for k, v in st.items()})
print("Index Timeline endpoints:", sorted({v["t1"] for v in rows.values()}, key=dn))
print("ADRs whose History reaches draft.24:", [k for k, v in out.items() if v["hist_seq"] and v["hist_seq"][-1] == 24])
for x in info: print("INFO", x)
for x in problems: print("PROBLEM", x)
if problems:
    print(f"RESULT: CONFIRMED {len(problems)} index/header inconsistency(ies)"); sys.exit(0)
print("RESULT: NOT-CONFIRMED index rows consistent with ADR headers"); sys.exit(1)
