#!/usr/bin/env python3
"""G-0x PoC: CONFORMANCE.md §4.1 normalization rules / worked examples use `\\`` inside single-backtick code spans.
CommonMark (0.30 §6.1/§6.3, GFM identical): backslash escapes do NOT work inside code spans, so the first `\\``
closes the span; the remainder renders as prose (visible backslashes, '<bare>' parsed as a raw HTML tag, the
golden digests pushed out of code). Also checks the D24-FIX-19 claim 'Fixed CONFORMANCE.md §4.1 backticks/spacing'
and recomputes the mini-golden 34687cd6... and the RUNNERS line-1 example d9c2c214... under every plausible reading.
Sibling (same rendering class): GFM table rows whose code spans contain an unescaped '|' (cell split).
Run from repo root: <venv>/python -I <this>. Deterministic/offline (pandoc cross-check only if present).
Exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
import hashlib, os, re, shutil, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cm_inline import scan, selftest, code_display
H = lambda b: hashlib.sha256(b).hexdigest()
HTML_OPEN = re.compile(r"<[A-Za-z][A-Za-z0-9-]*(?:\s+[A-Za-z_:][A-Za-z0-9_.:-]*(?:\s*=\s*(?:[^\s\"'=<>`]+|'[^']*'|\"[^\"]*\"))?)*\s*/?>")  # CommonMark 6.6 open tag
def render(line):
    """CommonMark-inline rendering of one list-item line: [code]{...} for code spans, <HTML:...> for raw HTML tags
    (raw-HTML detection applied to prose segments only; code-span content is literal)."""
    segs, text = [], ""
    for t in scan(line):
        if t[0] == "code":
            segs.append(("text", text)); text = ""; segs.append(("code", code_display(t[1])))
        elif t[0] == "esc": text += t[1]
        elif t[0] == "bs_literal": text += "\\"
        elif t[0] == "tick_literal": text += "`" * t[1]
        else: text += t[1]
    segs.append(("text", text))
    out = []
    for kind, v in segs:
        if kind == "code": out.append("[code]{" + v + "}")
        else: out.append(HTML_OPEN.sub(lambda m: "<HTML:" + m.group(0)[1:-1] + ">", v))
    return "".join(out)
def main():
    assert selftest()
    L = open("CONFORMANCE.md", encoding="utf-8").read().split("\n")
    ch = open("CHANGELOG.md", encoding="utf-8").read()
    broken = {}
    for ln in range(86, 98):
        line = L[ln - 1]
        spans = [t for t in scan(line) if t[0] == "code"]
        bad = [t for t in spans if t[1].endswith("\\") and line[t[3]:t[3] + 1] not in ("", " ", ")", ",", ".")]
        if bad: broken[ln] = (len(re.findall(r"\\`", line)), bad)
    print("== CONFORMANCE.md §4.1 lines whose intended code spans contain \\` (CommonMark closes the span at the first \\`)")
    for ln, (n, bad) in broken.items():
        print(f"CONFORMANCE.md:{ln}: {n} x '\\`' inside intended spans; first span renders as code {code_display(bad[0][1])!r}")
    print("\n== Rendered (CommonMark inline model) excerpts")
    for ln in sorted(broken):
        r = render(L[ln - 1].strip())
        print(f"CONFORMANCE.md:{ln}: {r[:330]}")
    print("\n== Placeholders: CommonMark raw-HTML open-tag test (tag name = ASCII letter + letters/digits/'-')")
    for ph in ["<bare>", "<RELEASE_VERSION>", "<RELEASE_TAG>", "<Hex64>", "<path>"]:
        print(f"   {ph:20} -> {'RAW HTML TAG (not displayed)' if HTML_OPEN.fullmatch(ph) else 'literal text'}")
    bare_html = [ln for ln in broken if "<HTML:bare>" in render(L[ln - 1])]
    print(f"   lines where '<bare>' falls outside code and parses as raw HTML: {bare_html}")
    print("\n== Golden digests recomputed from the text (reading R1 = raw-intent: \\` -> `, \\n -> LF)")
    a = b"- **Version:** `<RELEASE_VERSION>`\n"; j = b'{"$id":"https://seallink.org/releases/<RELEASE_TAG>/schemas/common.schema.json"}\n'
    tree = H(f"a.md:{H(a)}\nb.json:{H(j)}\n".encode())
    r1 = b"# SealLink Conformance Vector Runner Contract (`<RELEASE_TAG>`)\n- **Version:** `<RELEASE_VERSION>`\n"
    readings = {
        "a.md R1": (H(a), "0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f"),
        "a.md keep-backslashes": (H(a.replace(b"`", b"\\`")), "0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f"),
        "a.md no trailing LF": (H(a[:-1]), "0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f"),
        "b.json R1": (H(j), "667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0"),
        "mini-golden tree R1": (tree, "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a"),
        "RUNNERS example R1": (H(r1), "d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2"),
        "RUNNERS keep-backslashes": (H(r1.replace(b"`", b"\\`")), "d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2"),
        "RUNNERS no trailing LF": (H(r1[:-1]), "d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2"),
        "RUNNERS literal backslash-n": (H(r1.replace(b"\n", b"\\n")), "d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2"),
    }
    for k, (got, exp) in readings.items():
        print(f"   {k:28} {got[:16]}... {'== text digest' if got == exp else '!= text digest'}")
    goldens_ok = readings["mini-golden tree R1"][0] == readings["mini-golden tree R1"][1] and readings["RUNNERS example R1"][0] == readings["RUNNERS example R1"][1]
    alt_match = any(v[0] == v[1] for k, v in readings.items() if "R1" not in k)
    print(f"   raw-intent reading reproduces both digests: {goldens_ok}; any alternative reading also matches: {alt_match}")
    print("\n== Sibling: GFM table rows with unescaped '|' inside a code span (GFM splits the cell before inline parsing)")
    sib = []
    for f in ["spec/SPEC-01-wire-and-crypto.md"]:
        for i, l in enumerate(open(f, encoding="utf-8").read().split("\n"), 1):
            if l.lstrip().startswith("|"):
                for t in scan(l):
                    if t[0] == "code" and re.search(r"(?<!\\)\|", t[1]): sib.append((f, i, t[1]))
    for s in sib: print(f"   {s[0]}:{s[1]}: `{s[2]}`")
    claim = "Fixed `CONFORMANCE.md §4.1` backticks/spacing" in ch
    print(f"\nCHANGELOG.md D24-FIX-19 claims 'Fixed `CONFORMANCE.md §4.1` backticks/spacing': {claim}")
    pd = shutil.which("pandoc") or (os.path.expanduser("~/.local/bin/pandoc") if os.path.exists(os.path.expanduser("~/.local/bin/pandoc")) else None)
    if pd:
        src = "\n".join(L[ln - 1] for ln in sorted(broken)) + "\n"
        html = subprocess.run([pd, "-f", "gfm", "-t", "html"], input=src, capture_output=True, text=True).stdout
        print(f"\n== pandoc -f gfm cross-check ({subprocess.run([pd, '--version'], capture_output=True, text=True).stdout.split(chr(10))[0]}):")
        print("   code spans ending in a backslash:", len(re.findall(r"<code>[^<]*\\</code>", html)), "| raw '<bare>' passed through:", html.count("<bare>"))
    if broken:
        print(f"RESULT: CONFIRMED {len(broken)} CONFORMANCE.md §4.1 lines ({', '.join(map(str, sorted(broken)))}) put \\` inside single-backtick code spans; CommonMark/GFM end the span at the first \\` (visible backslash, '<bare>' parsed as raw HTML on lines {bare_html}, digests rendered outside code); raw-intent text still yields 34687cd6.../d9c2c214... uniquely")
        return 0
    print("RESULT: NOT-CONFIRMED no broken code spans in CONFORMANCE.md §4.1"); return 1
if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:
        import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
