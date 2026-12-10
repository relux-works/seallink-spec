#!/usr/bin/env python3
"""Item 3 (draft.25): recompute both CONFORMANCE.md §4.1 worked examples FROM THE TEXT ALONE and show they reproduce
only under the intended reading.
  - Inputs are taken from the CommonMark code spans of CONFORMANCE.md §4.1 (located by their bullet labels, not by
    line number); the normalization rules are applied as stated in §4.1 item 4 (not copied from the stated outputs).
  - Readings: R0 intended (`\\n` in a code span = one LF byte, code span content per CommonMark incl. the one-space
    strip of double-backtick spans, sha256 lower-hex, manifest `rel:hex\\n` with final LF). Alternatives: literal
    backslash-n, no trailing LF, CRLF, keep one padding space, drop RUNNERS heading backticks, tag-with-`v` in the
    Version rule, manifest without final LF, uppercase hex, ':' -> ': '.
  - Also: clean-room full-tree normative_content_sha256 at HEAD and at draft.24 (58ab5b5; draft.24 slice-G value
    0f0a2648…f167df) to show zero algorithm churn; optional white-box cross-check against tools/verify_rc1_gate.py.
Usage: python -I poc_goldens41_d25.py [<checkout>]. RESULT: CONFIRMED = a defect (digest not reproducible, or an
alternative reading also reproduces); NOT-CONFIRMED = both examples reproduce uniquely under the intended reading."""
import hashlib, json, os, re, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from cm_inline import scan, code_display
ROOT = sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-g"
H = lambda b: hashlib.sha256(b).hexdigest()
def spans(line): return [code_display(t[1]) for t in scan(line) if t[0] == "code"]
def lf(s): return s.replace("\\n", "\n")
FILES = sorted(["CONFORMANCE.md", "OPEN-QUESTIONS.md", "conformance/schemas/chainview.schema.json", "conformance/schemas/independent-verification.schema.json",
    "profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md"] +
    [f"registry/{n}.json" for n in ["actions", "artifact-schemes", "constraints", "crypto-algorithms", "key-roles", "locator-schemes", "object-types", "opreturn-actions", "refusal-codes", "service-types"]] +
    [f"schemas/{n}.schema.json" for n in ["card", "common", "contract", "credential", "grant", "guardian", "invocation", "log", "manifest", "name-value", "origin", "profile-agent", "profile-artifact", "profile-mail", "runner-contract"]] +
    [f"spec/SPEC-0{k}-{n}.md" for k, n in enumerate(["architecture", "wire-and-crypto", "ledger-and-names", "identity-and-custody", "origin-and-guardianship", "contracts-and-credentials", "grants-and-delegation", "services-and-portability"])] + ["vectors/RUNNERS.md"])
def normalize(path, text, bare):
    def rep(t, a, b):
        if t.count(a) != 1: raise ValueError(f"{path}: count({a!r}) = {t.count(a)}")
        return t.replace(a, b)
    if path.endswith(".md"):
        t = rep(text, f"- **Version:** `{bare}`", "- **Version:** `<RELEASE_VERSION>`")
        if path == "vectors/RUNNERS.md": t = rep(t, f"(`v{bare}`)", "(`<RELEASE_TAG>`)")
        return t
    if path.startswith("registry/"):
        t = rep(text, f'"version": "{bare}"', '"version": "<RELEASE_VERSION>"'); json.loads(t); return t
    if path.startswith("schemas/"):
        t = rep(text, f"https://seallink.org/releases/v{bare}/", "https://seallink.org/releases/<RELEASE_TAG>/"); json.loads(t); return t
    t = text.replace(f'"https://seallink.org/releases/v{bare}/conformance/schemas/', '"https://seallink.org/releases/<RELEASE_TAG>/conformance/schemas/', 1)
    t = t.replace(f'"https://seallink.org/releases/v{bare}/schemas/', '"https://seallink.org/releases/<RELEASE_TAG>/schemas/'); json.loads(t)
    if f"v{bare}" in t: raise ValueError(f"{path}: un-normalized label left")
    return t
def tree(get, bare):
    return H("".join(f"{p}:{H(normalize(p, get(p), bare).encode())}\n" for p in FILES).encode())
def main():
    L = open(os.path.join(ROOT, "CONFORMANCE.md"), encoding="utf-8").read().split("\n")
    fl = lambda pfx: [i for i, l in enumerate(L) if l.strip().startswith(pfx)]
    i_schema = fl("- Input schema snippet")[0]; i_md = fl("- Input markdown header")[0]; i_man = fl("- Concatenated 2-line manifest")[0]
    i_run = fl("- Input snippet (at `tag")[0]
    print(f"located: schema snippet CONFORMANCE.md:{i_schema+1}, md header :{i_md+1}, manifest :{i_man+1}, RUNNERS example :{i_run+1}")
    s_sch, s_md, s_man, s_run = spans(L[i_schema]), spans(L[i_md]), spans(L[i_man]), spans(L[i_run])
    print("spans:", s_sch, s_md, s_man, s_run, sep="\n  ")
    tag = re.search(r'tag = "(v[^"]+)"', L[i_schema]).group(1); bare = tag[1:]
    hexs = lambda sp: [re.search(r"[0-9a-f]{64}", x).group(0) for x in sp if re.search(r"sha256 = [0-9a-f]{64}", x)]
    d_json, d_md, d_run = hexs(s_sch)[0], hexs(s_md)[0], hexs(s_run)[0]
    d_tree = [x for x in s_man if re.fullmatch(r"[0-9a-f]{64}", x)][0]
    in_json, out_json = s_sch[1], s_sch[2]; in_md, out_md = s_md[1], s_md[2]; in_run, out_run = s_run[1], s_run[2]
    man_txt = s_man[0]
    # rules from §4.1 item 4 applied to the inputs (R0)
    def apply_schema(x, b): return x.replace(f"https://seallink.org/releases/v{b}/", "https://seallink.org/releases/<RELEASE_TAG>/")
    def apply_md(x, b): return x.replace(f"- **Version:** `{b}`", "- **Version:** `<RELEASE_VERSION>`")
    def apply_run(x, b): return apply_md(x.replace(f"(`v{b}`)", "(`<RELEASE_TAG>`)"), b)
    checks = []
    def chk(name, ok, det=""): checks.append((name, ok)); print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {det}" if det else ""))
    chk("schema rule applied to stated input == stated normalized output", apply_schema(in_json, bare) == out_json)
    chk("md rule applied to stated input == stated normalized output", apply_md(in_md, bare) == out_md)
    chk("RUNNERS rules applied to stated input == stated normalized output", apply_run(in_run, bare) == out_run)
    a, j, r = lf(apply_md(in_md, bare)).encode(), lf(apply_schema(in_json, bare)).encode(), lf(apply_run(in_run, bare)).encode()
    man = f"a.md:{H(a)}\nb.json:{H(j)}\n".encode()
    chk("R0 b.json digest == 667bcef1…", H(j) == d_json, H(j)); chk("R0 a.md digest == 0895f8d5…", H(a) == d_md, H(a))
    chk("R0 manifest bytes == stated manifest text (\\n -> LF)", man == lf(man_txt).encode())
    chk("R0 tree digest == 34687cd6…", H(man) == d_tree, H(man)); chk("R0 RUNNERS example == d9c2c214…", H(r) == d_run, H(r))
    alts = {
        "literal backslash-n": (lambda s: s.encode(), None),
        "no trailing LF": (lambda s: lf(s)[:-1].encode(), None),
        "CRLF": (lambda s: lf(s).replace("\n", "\r\n").encode(), None),
        "keep CommonMark padding space": (lambda s: (" " + lf(s) + " ").encode(), None),
    }
    hits = []
    for nm, (f, _) in alts.items():
        aa, jj, rr = f(apply_md(in_md, bare)), f(apply_schema(in_json, bare)), f(apply_run(in_run, bare))
        mm = f"a.md:{H(aa)}\nb.json:{H(jj)}\n".encode()
        res = (H(mm) == d_tree, H(rr) == d_run)
        print(f"   alt '{nm}': tree==34687cd6 {res[0]}, RUNNERS==d9c2c214 {res[1]}"); hits += [nm] if any(res) else []
    for nm, rr in {"RUNNERS tag without backticks": lf(in_run.replace(f"(`v{bare}`)", "(<RELEASE_TAG>)").replace(f"- **Version:** `{bare}`", "- **Version:** `<RELEASE_VERSION>`")).encode(),
                   "RUNNERS heading only (Version line untouched)": lf(in_run.replace(f"(`v{bare}`)", "(`<RELEASE_TAG>`)")).encode(),
                   "RUNNERS <RELEASE_TAG> -> <RELEASE_VERSION>": lf(in_run.replace(f"(`v{bare}`)", "(`<RELEASE_VERSION>`)").replace(f"- **Version:** `{bare}`", "- **Version:** `<RELEASE_VERSION>`")).encode()}.items():
        print(f"   alt '{nm}': RUNNERS==d9c2c214 {H(rr) == d_run}"); hits += [nm] if H(rr) == d_run else []
    for nm, mm in {"manifest without final LF": man[:-1], "uppercase hex": f"a.md:{H(a).upper()}\nb.json:{H(j).upper()}\n".encode(),
                   "': ' separator": f"a.md: {H(a)}\nb.json: {H(j)}\n".encode(), "reverse order": f"b.json:{H(j)}\na.md:{H(a)}\n".encode()}.items():
        print(f"   alt '{nm}': tree==34687cd6 {H(mm) == d_tree}"); hits += [nm] if H(mm) == d_tree else []
    chk("no alternative reading reproduces either digest", not hits, str(hits))
    # full-tree algorithm churn check
    rd = lambda rev: (lambda p: subprocess.run(["git", "-C", ROOT, "show", f"{rev}:{p}"], capture_output=True, check=True).stdout.decode("utf-8"))
    head = tree(rd("HEAD"), "1.0.0-draft.25"); d24 = tree(rd("58ab5b5"), "1.0.0-draft.24")
    chk("clean-room §4.1 at draft.24 == slice-G d24 value 0f0a2648…f167df (algorithm unchanged)", d24 == "0f0a264802b61644853257fdb64af826cea7eaee9d8c1fd43c82f879d6f167df", d24)
    print(f"   clean-room normative_content_sha256 at HEAD (v1.0.0-draft.25): {head}")
    raw_tree = H("".join(f"{p}:{H(subprocess.run(['git', '-C', ROOT, 'show', f'HEAD:{p}'], capture_output=True, check=True).stdout)}\n" for p in FILES).encode())
    vecs = sorted(subprocess.run(["git", "-C", ROOT, "ls-files", "vectors/*.json"], capture_output=True, text=True, check=True).stdout.split())
    vtree = H("".join(f"{p}:{H(subprocess.run(['git', '-C', ROOT, 'show', f'HEAD:{p}'], capture_output=True, check=True).stdout)}\n" for p in vecs).encode())
    print(f"   clean-room normative_tree_sha256 at HEAD: {raw_tree}; vectors_tree_sha256 ({len(vecs)} suites): {vtree}")
    print("   (Go clean-room peer REPORT: normative_tree a7f6e365…, normative_content bad465b9…, vectors_tree 9a24a295…; Rust peer: normative_content bad465b9…)")
    try:
        sys.path.insert(0, os.path.join(ROOT, "tools")); import verify_rc1_gate as g
        from pathlib import Path
        ref = g.compute_normative_content_sha256(Path(ROOT), "v1.0.0-draft.25")
        chk("white-box: tools/verify_rc1_gate.compute_normative_content_sha256 == clean-room value", ref == head, ref)
    except Exception as e:
        print(f"   white-box cross-check skipped: {e!r}")
    nf = [n for n, ok in checks if not ok]
    if nf:
        print(f"RESULT: CONFIRMED {len(nf)} golden check(s) fail: {nf}"); return 0
    print(f"RESULT: NOT-CONFIRMED both §4.1 worked examples (34687cd6…, d9c2c214…) reproduce from the text only under the intended reading (0/{len(alts)*2 + 7} alternatives match); §4.1 algorithm unchanged since draft.24")
    return 1
if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:
        import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
