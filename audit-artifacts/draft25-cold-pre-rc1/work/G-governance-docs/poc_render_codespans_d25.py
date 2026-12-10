#!/usr/bin/env python3
"""Item 2 (draft.25): CONFORMANCE.md §4.1 inline-code rendering under (A) GitHub GFM (`gh api POST /markdown`,
mode=gfm, context=relux-works/seallink-spec) and (B) seallink.org HTML (per-document page + draft.25 single-page
bundle), plus the whole-document code-span parity of all 14 normative .md files and the SPEC-01 `\\|` table cells.
Inputs: <outdir>/render/*.html written by fetch_renderings.py (run it first; it is the only networked step).
Checks (itemized):
  A. §4.1 (CONFORMANCE.md:72-97): every intended literal (hard-coded from the d24 G-04 analysis) is present as an exact
     <code> text in GFM / site page / bundle; 0 swallowed `<...>` placeholders; 0 stray backslashes outside code;
     code spans in §4.1 ending in `\\` = 0.
  B. Whole-document: <code> sequence of each rendering vs the CommonMark/GFM-correct span sequence computed from the raw
     bytes (cm_inline scanner + GFM table-cell split); `<...>` placeholder counts raw vs rendered; `\\|` / stray `\\`
     leaks in rendered text.
Usage: python -I poc_render_codespans_d25.py [<checkout>] [<outdir>]
Final line RESULT: CONFIRMED <...> if any rendering defect is found (exit 0), NOT-CONFIRMED (exit 1), error exit 2."""
import collections, difflib, html, json, os, re, sys
from html.parser import HTMLParser
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from cm_inline import scan, selftest, code_display
ROOT = sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-g"
OUTD = sys.argv[2] if len(sys.argv) > 2 else HERE
R = os.path.join(OUTD, "render")
DOCS = ["CONFORMANCE.md", "OPEN-QUESTIONS.md"] + [f"spec/SPEC-0{k}-{n}.md" for k, n in enumerate(["architecture", "wire-and-crypto", "ledger-and-names", "identity-and-custody", "origin-and-guardianship", "contracts-and-credentials", "grants-and-delegation", "services-and-portability"])] + ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md", "vectors/RUNNERS.md"]
PLACE = re.compile(r"<(?!br>)[A-Za-z][A-Za-z0-9_-]*>")  # intentional <br> table breaks excluded
LATEX = re.compile(r"\\(le|ge|cdot|in|lfloor|rfloor|lceil|rceil|times|leq|geq|neq|sum|log|text|mathrm|ldots|dots|to|mid|lvert|rvert)\b")

class Ex(HTMLParser):
    """Collect (kind, text) for inline <code> (outside <pre>) and visible prose text (outside code/pre/math)."""
    def __init__(self):
        super().__init__(convert_charrefs=True); self.pre = 0; self.code = 0; self.math = 0; self.cur = []; self.codes = []; self.text = []; self.raw_tags = collections.Counter()
    def handle_starttag(self, t, a):
        if t == "pre": self.pre += 1
        elif t == "code" and not self.pre: self.code += 1; self.cur = []
        elif t == "math-renderer": self.math += 1
        elif t not in KNOWN: self.raw_tags[t] += 1
    def handle_endtag(self, t):
        if t == "pre": self.pre -= 1
        elif t == "code" and not self.pre and self.code: self.code -= 1; self.codes.append("".join(self.cur))
        elif t == "math-renderer": self.math -= 1
    def handle_data(self, d):
        if self.pre: return
        if self.code: self.cur.append(d)
        elif not self.math: self.text.append(d)
KNOWN = set("html head body meta link title script style div span p a ul ol li strong em b i code pre table thead tbody tr th td h1 h2 h3 h4 h5 h6 hr br blockquote img sup sub del input nav header footer main section article button svg path details summary math-renderer g-emoji aside label select option form".split())

def extract(h):
    p = Ex(); p.feed(h); return p

def expected_spans(md):
    """CommonMark/GFM-correct inline code span texts in document order (line-based; GFM table cell split first)."""
    out, lines, i, fence = [], md.split("\n"), 0, None
    in_table = False
    while i < len(lines):
        l = lines[i]; s = l.strip()
        fm = re.match(r"^(`{3,}|~{3,})", s)
        if fence:
            if fm and s.startswith(fence): fence = None
            i += 1; continue
        if fm: fence = fm.group(1); i += 1; continue
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if not in_table and "|" in l and re.match(r"^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)+\|?\s*$", nxt):
            in_table = True; rows = [l]; i += 2
            while i < len(lines) and lines[i].strip() and "|" in lines[i]: rows.append(lines[i]); i += 1
            for r in rows:
                r = r.strip(); r = r[1:] if r.startswith("|") else r; r = r[:-1] if r.endswith("|") and not r.endswith("\\|") else r
                for cell in re.split(r"(?<!\\)\|", r):
                    cell = cell.strip().replace("\\|", "|")
                    out += [(i, code_display(t[1])) for t in scan(cell) if t[0] == "code"]
            in_table = False; continue
        body = re.sub(r"^\s*(?:[-*+]|\d+\.|>)\s+", "", l)
        out += [(i + 1, code_display(t[1])) for t in scan(body) if t[0] == "code"]
        i += 1
    return out

def section(h, start_pat, end_pat):
    m = re.search(start_pat, h); 
    if not m: return None
    e = re.search(end_pat, h[m.end():])
    return h[m.start(): m.end() + (e.start() if e else len(h) - m.end())]

def bundle_doc(bh, title):
    slug = None
    for m in re.finditer(r'<h2 id="([^"]+)">(.*?)</h2>', bh):
        if html.unescape(re.sub(r"<[^>]+>", "", m.group(2))).strip() == title: slug = m; break
    if not slug: return None
    nxt = re.search(r'<h2 id="', bh[slug.end():])
    return bh[slug.start(): slug.end() + (nxt.start() if nxt else len(bh) - slug.end())]

INTENDED_41 = [
    "- **Version:** `<bare>`", "- **Version:** `<RELEASE_VERSION>`", "(`v<bare>`)", "(`<RELEASE_TAG>`)",
    '"version": "<bare>"', '"version": "<RELEASE_VERSION>"',
    "https://seallink.org/releases/v<bare>/<path>", "https://seallink.org/releases/<RELEASE_TAG>/<path>",
    '"https://seallink.org/releases/v<bare>/schemas/', '"https://seallink.org/releases/<RELEASE_TAG>/schemas/',
    '{"$id":"https://seallink.org/releases/v0.0.0-example.1/schemas/common.schema.json"}\\n',
    '{"$id":"https://seallink.org/releases/<RELEASE_TAG>/schemas/common.schema.json"}\\n',
    "sha256 = 667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0",
    "- **Version:** `0.0.0-example.1`\\n", "- **Version:** `<RELEASE_VERSION>`\\n",
    "sha256 = 0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f",
    "a.md:0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f\\nb.json:667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0\\n",
    "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a",
    "# SealLink Conformance Vector Runner Contract (`v0.0.0-example.1`)\\n- **Version:** `0.0.0-example.1`\\n",
    "# SealLink Conformance Vector Runner Contract (`<RELEASE_TAG>`)\\n- **Version:** `<RELEASE_VERSION>`\\n",
    "sha256 = d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2",
    'tag = "v0.0.0-example.1"', "v<bare>", 'bare = "0.0.0-example.1"', "count == 1"]

def main():
    assert selftest()
    if not os.path.exists(os.path.join(R, "gfm__CONFORMANCE.md.html")):
        print("render/ cache missing: run fetch_renderings.py first"); return 2
    man = json.load(open(os.path.join(R, "manifest.json")))
    print(f"renderings: {len(man['files'])} files fetched for checkout {man['checkout_head'][:12]} (see render/manifest.json)")
    defects = []
    raw = {d: open(os.path.join(ROOT, d), encoding="utf-8").read() for d in DOCS}
    bh = open(os.path.join(R, "site__bundle-draft.25.html"), encoding="utf-8").read()
    # ---------------- A. §4.1
    print("\n== A. CONFORMANCE.md §4.1 (lines 72-97)")
    L = raw["CONFORMANCE.md"].split("\n")
    s41 = "\n".join(L[71:97])
    exp41 = [code_display(t[1]) for ln in L[71:97] for t in scan(re.sub(r"^\s*(?:[-*+]|\d+\.)\s+", "", ln)) if t[0] == "code"]
    miss_int = [x for x in INTENDED_41 if x not in exp41]
    print(f"   raw §4.1: {len(exp41)} CommonMark code spans; intended literals not produced by the raw bytes: {miss_int or 'none'}")
    if miss_int: defects.append(f"§4.1 raw bytes do not yield intended literal(s) {miss_int}")
    ends_bs = [x for x in exp41 if x.endswith("\\") ]
    print(f"   raw §4.1 code spans ending in a backslash (d24 G-04 symptom): {len(ends_bs)}")
    gfm = open(os.path.join(R, "gfm__CONFORMANCE.md.html"), encoding="utf-8").read()
    site = open(os.path.join(R, "site__CONFORMANCE.md.html"), encoding="utf-8").read()
    bund = bundle_doc(bh, "SealLink Conformance Requirements")
    rend = {"GFM": section(gfm, r"<h3[^>]*>4\.1 Clean-Room", r"<h4[^>]*>Attestation Payload"),
            "site /docs/CONFORMANCE": section(site, r"<h3[^>]*>4\.1 Clean-Room", r"<h4[^>]*>Attestation Payload"),
            "site bundle draft.25": section(bund or "", r"<h4[^>]*>4\.1 Clean-Room", r"<h5[^>]*>Attestation Payload")}
    raw_ph = collections.Counter(PLACE.findall(s41))
    for k, h in rend.items():
        if not h: print(f"   [{k}] §4.1 section NOT FOUND"); defects.append(f"{k}: §4.1 not found"); continue
        ex = extract(h); codes = ex.codes; txt = "".join(ex.text)
        missing = [x for x in INTENDED_41 if x not in codes]
        vis = "".join(codes) + txt
        ph = collections.Counter(PLACE.findall(vis))
        swallowed = {p: raw_ph[p] - ph.get(p, 0) for p in raw_ph if raw_ph[p] > ph.get(p, 0)}
        bs_prose = [m.start() for m in re.finditer(r"\\", txt)]
        bs_code = [c for c in codes if "\\" in c and not re.fullmatch(r"[^\\]*(\\n[^\\]*)+", c)]
        diff = list(difflib.unified_diff(exp41, codes, lineterm="", n=0))
        print(f"   [{k}] <code> spans: {len(codes)} (raw CommonMark: {len(exp41)}; sequence equal: {codes == exp41}); intended literals missing: {len(missing)}/{len(INTENDED_41)} {missing[:3]}")
        print(f"   [{k}] placeholders raw {dict(raw_ph)} vs rendered-visible {dict(ph)} -> swallowed: {swallowed or 0}; raw HTML tags passed: {dict(ex.raw_tags) or 0}")
        print(f"   [{k}] backslashes in prose outside code: {len(bs_prose)}; code spans with a backslash other than the intended '\\n' notation: {bs_code or 0}")
        if diff: print("      diff(raw->rendered): " + " | ".join(diff[2:12]))
        if missing or swallowed or bs_prose or bs_code or codes != exp41 or ex.raw_tags:
            defects.append(f"{k} §4.1: missing={len(missing)} swallowed={swallowed} prose-backslashes={len(bs_prose)} code-bs={bs_code} seq_equal={codes == exp41}")
    # ---------------- B. whole documents
    print("\n== B. Whole-document code-span parity (raw CommonMark/GFM-correct sequence vs each rendering)")
    tot = collections.Counter()
    leak_rows = []
    defects_ph = []
    for d in DOCS:
        exp = [x for _, x in expected_spans(raw[d])]
        g = extract(open(os.path.join(R, "gfm__" + d.replace("/", "__") + ".html"), encoding="utf-8").read())
        sp = os.path.join(R, "site__" + d.replace("/", "__") + ".html")
        sh = section(open(sp, encoding="utf-8").read(), r"<h1[^>]*>", r"</main>|<footer") if os.path.exists(sp) else None
        title = raw[d].split("\n")[0].lstrip("# ").strip().replace("`", "")
        bd = bundle_doc(bh, title)
        rows = {"GFM": g, "site-page": extract(sh) if sh else None, "bundle": extract(bd) if bd else None}
        for k, ex in rows.items():
            if ex is None: print(f"   {d} [{k}] n/a"); continue
            codes = ex.codes
            sm = difflib.SequenceMatcher(a=exp, b=codes, autojunk=False)
            ops = [(op, exp[a1:a2], codes[b1:b2]) for op, a1, a2, b1, b2 in sm.get_opcodes() if op != "equal"]
            vis = "".join(ex.text)
            bsp = [vis[max(0, m.start() - 25): m.end() + 25].replace("\n", " ") for m in re.finditer(r"\\", vis) if not LATEX.match(vis, m.start())]
            pipes = [c for c in codes if "\\|" in c]
            ca, cb = collections.Counter(exp), collections.Counter(codes)
            content_diff = (ca - cb) + (cb - ca)
            order_only = bool(ops) and not content_diff
            tot[(k, "docs")] += 1; tot[(k, "spans")] += len(codes); tot[(k, "content_diff")] += sum(content_diff.values()); tot[(k, "order_only_docs")] += order_only; tot[(k, "prose_bs")] += len(bsp); tot[(k, "pipe_leak")] += len(pipes)
            if content_diff or bsp or pipes:
                leak_rows.append((d, k, ops, bsp, pipes))
            print(f"   {d:44} [{k:9}] spans={len(codes):4} raw={len(exp):4} content-diff={sum(content_diff.values()):3} order-only={order_only!s:5} prose-'\\'={len(bsp):3} code-'\\|'={len(pipes)}")
            if order_only: print("      order-only (same multiset), e.g.: " + " ; ".join(f"{op} {a[:2]}->{b[:2]}" for op, a, b in ops[:2]))
            nofence = re.sub(r"(?ms)^\s*(```|~~~).*?^\s*\1\s*$", "", raw[d])
            rph = collections.Counter(PLACE.findall(nofence)); vph = collections.Counter(PLACE.findall("".join(codes) + vis))
            sw = {k: rph[k] - vph.get(k, 0) for k in rph if rph[k] > vph.get(k, 0)}
            tot[(k, "swallowed_placeholders")] += sum(sw.values())
            if sw:
                print(f"      swallowed <...> placeholders: {sw}"); defects_ph.append(f"{d} [{k}] swallowed {sw}")
    print("\n== B'. Details of every divergence (first 6 per doc/renderer)")
    for d, k, ops, bsp, pipes in leak_rows:
        for op, a, b in ops[:6]: print(f"   {d} [{k}] {op}: raw={a[:2]} rendered={b[:2]}")
        for s in bsp[:6]: print(f"   {d} [{k}] prose backslash: ...{s}...")
        for p in pipes[:6]: print(f"   {d} [{k}] code with '\\|': {p[:120]!r}")
    # SPEC-01 '|' table cells
    print("\n== C. SPEC-01 table cells containing '|' inside code (draft.24 G-04 sibling)")
    s01 = raw["spec/SPEC-01-wire-and-crypto.md"].split("\n")
    cells = [(i, l.count("\\|")) for i, l in enumerate(s01, 1) if l.lstrip().startswith("|") and "\\|" in l]
    unesc = []
    for i, l in enumerate(s01, 1):
        if l.lstrip().startswith("|"):
            for t in scan(l):
                if t[0] == "code" and re.search(r"(?<!\\)\|", t[1]): unesc.append((i, t[1][:60]))
    print(f"   SPEC-01 table rows using '\\|' inside cells: {cells}; unescaped '|' inside a code span in a table row: {unesc or 0}")
    g01 = extract(open(os.path.join(R, "gfm__spec__SPEC-01-wire-and-crypto.md.html"), encoding="utf-8").read()).codes
    want = ["^(0|[1-9][0-9]{0,19})$", "r || s"]
    for w in want:
        print(f"   GFM has <code>{w}</code>: {w in g01}")
    nont = []
    for d in DOCS:
        for i, l in enumerate(raw[d].split("\n"), 1):
            if "\\|" in l and not l.lstrip().startswith("|"): nont.append(f"{d}:{i}")
    print(f"   '\\|' on non-table lines (renders as a literal backslash in GFM code spans): {nont or 0}")
    if nont: defects.append(f"non-table \\| lines {nont}")
    print("\n== Summary per renderer:", {f"{k}/{m}": v for (k, m), v in sorted(tot.items())})
    defects += defects_ph
    for d, k, ops, bsp, pipes in leak_rows:
        defects.append(f"{d} [{k}] diff-ops={len(ops)} prose-backslash={len(bsp)} code-\\|={len(pipes)}")
    if defects:
        print("DEFECTS:\n   " + "\n   ".join(defects))
        print(f"RESULT: CONFIRMED {len(defects)} rendering divergence(s); see DEFECTS (first: {defects[0][:160]})")
        return 0
    print("RESULT: NOT-CONFIRMED CONFORMANCE §4.1 renders every intended literal under GFM and seallink.org (0 swallowed placeholders, 0 stray backslashes) and all 14 normative .md code-span sequences match")
    return 1
if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:
        import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
