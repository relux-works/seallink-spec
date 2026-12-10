#!/usr/bin/env python3
"""Slice G (draft.25; d24 checker re-used unchanged except argv[1] = checkout): mechanical local-link check over EVERY git-tracked Markdown file (SealLink v1.0.0-draft.25).

Usage (read-only; uses `git ls-files` only):
    <venv-python> -I check_links_d25.py [<checkout>] [--verbose] [--json OUT]

What is a link: inline links/images `[t](dest "title")`, reference definitions `[ref]: dest`, raw-HTML
`href=`/`src=` attributes, and autolinks `<scheme:...>`. Text inside fenced code blocks and inline code spans
is ignored (GFM). Escaped brackets are ignored.

Checks for every non-external link:
  L1 BROKEN-PATH     relative/absolute-in-repo target does not exist on disk
  L2 ESCAPES-REPO    target resolves outside the repository root
  L3 UNTRACKED       target exists on disk but is not git-tracked (or a directory with no tracked file)
  L4 BROKEN-ANCHOR   `#fragment` into a Markdown file matches no heading slug of the target (GitHub rules:
                     text content of the rendered heading, lowercased, every char removed except letters, marks,
                     numbers, connector punctuation (`_`), `-` and ASCII space; spaces -> `-`; duplicates get
                     `-1`, `-2`, ... suffixes; inline code backticks / emphasis markers / link URLs / HTML tags dropped)
  L5 LINE-ANCHOR-MD  `#Lnn` line anchor into a Markdown file: GitHub renders .md files, so no element `Lnn`
                     exists in the default (rendered) view; counted as a broken anchor under the heading-slug rule
  L6 BAD-LINE-ANCHOR `#Lnn[-Lmm]` into a non-Markdown file beyond the file's last line
  L7 BAD-JSON-PTR    `#/...` JSON-pointer fragment into a .json file that does not resolve
  L8 CASE-ANCHOR     fragment matches a slug only case-insensitively (informational)
Also reported (informational): undefined reference-style link labels, external links (not fetched),
links into the project's own GitHub repo by absolute URL (path checked against the working tree).

Ends with exactly one line `RESULT: CONFIRMED|NOT-CONFIRMED <reason>`.
Exit 0 if at least one broken local link (L1-L7) exists, 1 if none, 2 on error.
"""
import json
import os
import re
import subprocess
import sys
import unicodedata
from html import unescape
from urllib.parse import unquote

VERBOSE = "--verbose" in sys.argv
_ARGS = [a for a in sys.argv[1:] if not a.startswith("--")]
_JS = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
if _JS: _ARGS = [a for a in _ARGS if a != _JS]; _JS = os.path.abspath(_JS)
os.chdir(_ARGS[0] if _ARGS else "/home/agent/seallink-spec-d25-cold-1fd89b-g")


def git_ls(*args):
    out = subprocess.run(["git", "ls-files", "-z", *args], capture_output=True, check=True).stdout
    return [p.decode("utf-8") for p in out.split(b"\0") if p]


ROOT = os.path.realpath(".")
if not os.path.isdir(".git") and not os.path.isfile(".git"):
    print("RESULT: NOT-CONFIRMED error: run from the repository root")
    sys.exit(2)

TRACKED = set(git_ls())
MD_FILES = sorted(git_ls("*.md"))
TRACKED_DIRS = set()
for p in TRACKED:
    d = os.path.dirname(p)
    while d:
        TRACKED_DIRS.add(d)
        d = os.path.dirname(d)


def read(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


# ------------------------------------------------------------------ Markdown scanning helpers
FENCE_RE = re.compile(r"^( {0,3})(`{3,}|~{3,})(.*)$")


def iter_non_code_lines(text):
    """yield (lineno, line) for lines outside fenced code blocks."""
    fence = None
    for i, line in enumerate(text.split("\n"), 1):
        m = FENCE_RE.match(line)
        if fence is None:
            if m and not (m.group(2)[0] == "`" and "`" in m.group(3)):
                fence = (m.group(2)[0], len(m.group(2)))
                continue
            yield i, line
        else:
            if m and m.group(2)[0] == fence[0] and len(m.group(2)) >= fence[1] and not m.group(3).strip():
                fence = None
            continue


def mask_code_spans(line):
    """replace the content of inline code spans (and their backticks) by spaces, keep length."""
    out = list(line)
    i = 0
    n = len(line)
    while i < n:
        if line[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if line[i] == "`":
            j = i
            while j < n and line[j] == "`":
                j += 1
            run = j - i
            k = j
            found = -1
            while k < n:
                if line[k] == "`":
                    m = k
                    while m < n and line[m] == "`":
                        m += 1
                    if m - k == run:
                        found = k
                        break
                    k = m
                else:
                    k += 1
            if found < 0:
                i = j
                continue
            for x in range(i, found + run):
                out[x] = " "
            i = found + run
            continue
        i += 1
    return "".join(out)


def code_spans(line):
    """return list of (start, end, content) code spans in a line."""
    res = []
    i, n = 0, len(line)
    while i < n:
        if line[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if line[i] == "`":
            j = i
            while j < n and line[j] == "`":
                j += 1
            run = j - i
            k = j
            found = -1
            while k < n:
                if line[k] == "`":
                    m = k
                    while m < n and line[m] == "`":
                        m += 1
                    if m - k == run:
                        found = k
                        break
                    k = m
                else:
                    k += 1
            if found < 0:
                i = j
                continue
            content = line[j:found]
            if len(content) >= 2 and content[0] == " " and content[-1] == " " and content.strip():
                content = content[1:-1]
            res.append((i, found + run, content))
            i = found + run
            continue
        i += 1
    return res


INLINE_LINK_RE = re.compile(
    r"(!?)\[((?:[^\[\]\\]|\\.|\[(?:[^\[\]\\]|\\.)*\])*)\]"          # [text] with one nesting level
    r"\(\s*(<[^<>\n]*>|(?:[^\s()\\]|\\.|\((?:[^\s()\\]|\\.)*\))*)"   # destination
    r"(?:\s+(\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|\((?:[^()\\]|\\.)*\)))?\s*\)")
REF_DEF_RE = re.compile(r"^ {0,3}\[((?:[^\[\]\\]|\\.)+)\]:\s*(<[^<>\n]*>|\S+)")
REF_USE_RE = re.compile(r"(!?)\[((?:[^\[\]\\]|\\.|\[(?:[^\[\]\\]|\\.)*\])*)\]\[((?:[^\[\]\\]|\\.)*)\]")
HTML_ATTR_RE = re.compile(r"<[A-Za-z][^<>]*?\b(href|src)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", re.I)
AUTOLINK_RE = re.compile(r"<([A-Za-z][A-Za-z0-9+.\-]{1,31}:[^<>\s]*)>")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:")


# ------------------------------------------------------------------ GitHub heading slugs
ATX_RE = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$")


def heading_text(raw):
    """approximate the rendered text content of an inline-Markdown heading."""
    spans = code_spans(raw)
    pieces, last = [], 0
    for s, e, content in spans:
        pieces.append(("md", raw[last:s]))
        pieces.append(("code", content))
        last = e
    pieces.append(("md", raw[last:]))
    out = []
    for kind, seg in pieces:
        if kind == "code":
            out.append(seg)
            continue
        # images -> alt text is not text content (GitHub uses node.text); drop entirely
        seg = re.sub(r"!\[((?:[^\[\]]|\[[^\[\]]*\])*)\]\([^)]*\)", "", seg)
        # inline links -> link text
        seg = re.sub(r"\[((?:[^\[\]]|\[[^\[\]]*\])*)\]\((?:[^()]|\([^()]*\))*\)", r"\1", seg)
        # reference links -> text
        seg = re.sub(r"\[((?:[^\[\]]|\[[^\[\]]*\])*)\]\[[^\]]*\]", r"\1", seg)
        # autolinks -> url text
        seg = re.sub(r"<([A-Za-z][A-Za-z0-9+.\-]{1,31}:[^<>\s]*)>", r"\1", seg)
        # html tags
        seg = re.sub(r"</?[A-Za-z][^<>]*>", "", seg)
        # backslash escapes
        seg = re.sub(r"\\([!-/:-@\[-`{-~])", r"\1", seg)
        # emphasis with '_' (only word-boundary delimiters; intraword '_' is literal)
        seg = re.sub(r"(?<![A-Za-z0-9_])(_{1,3})(?=\S)(.+?)(?<=\S)\1(?![A-Za-z0-9_])", r"\2", seg)
        seg = unescape(seg)
        out.append(seg)
    return "".join(out).strip()


def gh_slug_base(text):
    text = text.lower()
    keep = []
    for ch in text:
        if ch == " " or ch == "-":
            keep.append(ch)
            continue
        cat = unicodedata.category(ch)
        if cat[0] in ("L", "M", "N") or cat == "Pc":
            keep.append(ch)
    return "".join(keep).replace(" ", "-")


_SLUG_CACHE = {}


def md_anchors(path):
    """return (ordered list of slugs, dict slug->line) for a Markdown file."""
    if path in _SLUG_CACHE:
        return _SLUG_CACHE[path]
    counts = {}
    slugs, where, texts = [], {}, {}
    for i, line in iter_non_code_lines(read(path)):
        m = ATX_RE.match(line)
        if not m:
            continue
        txt = heading_text(m.group(2) or "")
        base = gh_slug_base(txt)
        slug = base
        if base in counts:
            counts[base] += 1
            slug = f"{base}-{counts[base]}"
            while slug in where:
                counts[base] += 1
                slug = f"{base}-{counts[base]}"
        else:
            counts[base] = 0
        slugs.append(slug)
        where[slug] = i
        texts[slug] = txt
    # explicit html anchors (none expected)
    for i, line in iter_non_code_lines(read(path)):
        for m in re.finditer(r"<a\s[^>]*\b(?:name|id)\s*=\s*[\"']([^\"']+)[\"']", line, re.I):
            where.setdefault(m.group(1), i)
            slugs.append(m.group(1))
    _SLUG_CACHE[path] = (slugs, where, texts)
    return _SLUG_CACHE[path]


# ------------------------------------------------------------------ JSON pointer
def json_ptr_ok(path, frag):
    try:
        doc = json.loads(read(path))
    except Exception:
        return False
    if frag in ("", "/"):
        return True
    cur = doc
    for tok in frag.lstrip("/").split("/"):
        tok = unquote(tok).replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and tok in cur:
            cur = cur[tok]
        elif isinstance(cur, list) and tok.isdigit() and int(tok) < len(cur):
            cur = cur[int(tok)]
        else:
            return False
    return True


# ------------------------------------------------------------------ main scan
def own_repo_prefixes():
    """https://github.com/<owner>/<repo>/(blob|tree)/<ref>/ prefixes for this repo (from README/CHANGELOG links)."""
    pref = set()
    for p in MD_FILES:
        for m in re.finditer(r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/(?:blob|tree)/", read(p)):
            pref.add((m.group(1), m.group(2)))
    return pref


problems = []   # (code, file, line, dest, message)
info = []       # (code, file, line, dest, message)
stats = {"files": 0, "links": 0, "local": 0, "external": 0, "same_file_anchor": 0, "with_fragment": 0,
         "ref_defs": 0, "html_attr": 0, "autolinks": 0, "own_repo_abs": 0}
external_hosts = {}


SCOPE = {"nonarchive": {"links": 0, "local": 0, "external": 0, "with_fragment": 0, "files": set()},
         "archive": {"links": 0, "local": 0, "external": 0, "with_fragment": 0, "files": set()}}


def _scope(src):
    return "archive" if src.startswith("archive/") else "nonarchive"


def check_dest(src, ln, dest_raw, kind):
    stats["links"] += 1
    sc = SCOPE[_scope(src)]
    sc["links"] += 1
    sc["files"].add(src)
    if SCHEME_RE.match(dest_raw.strip().strip("<>")) or dest_raw.strip().startswith("//"):
        sc["external"] += 1
    else:
        sc["local"] += 1
        if "#" in dest_raw:
            sc["with_fragment"] += 1
    dest = dest_raw.strip()
    if dest.startswith("<") and dest.endswith(">"):
        dest = dest[1:-1]
    dest = re.sub(r"\\([!-/:-@\[-`{-~])", r"\1", dest)
    dest = unescape(dest)
    if not dest:
        problems.append(("L1", src, ln, dest_raw, "empty link destination"))
        return
    if SCHEME_RE.match(dest) and not re.match(r"^[A-Za-z]:[\\/]", dest):
        stats["external"] += 1
        host = re.sub(r"^[A-Za-z][A-Za-z0-9+.\-]*://", "", dest).split("/")[0]
        external_hosts[host] = external_hosts.get(host, 0) + 1
        m = re.match(r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/(blob|tree)/([^/]+)/([^#?]*)(?:[?][^#]*)?(?:#(.*))?$", dest)
        if m and (m.group(1), m.group(2)) in OWN:
            stats["own_repo_abs"] += 1
            rel = unquote(m.group(5)).rstrip("/")
            exists = (rel in TRACKED) or (rel in TRACKED_DIRS) or rel == ""
            info.append(("I-OWNREPO", src, ln, dest, f"absolute link into own repo (ref `{m.group(4)}`), path "
                         f"`{rel}` {'exists in HEAD' if exists else 'DOES NOT EXIST in HEAD'}"))
        return
    if dest.startswith("//"):
        stats["external"] += 1
        return
    stats["local"] += 1
    frag = None
    if "#" in dest:
        dest, frag = dest.split("#", 1)
        stats["with_fragment"] += 1
    if "?" in dest:
        dest = dest.split("?", 1)[0]
    path_part = unquote(dest)
    if path_part == "":
        target = src
        stats["same_file_anchor"] += 1
    else:
        base = ROOT if path_part.startswith("/") else os.path.join(ROOT, os.path.dirname(src))
        absn = os.path.normpath(os.path.join(base, path_part.lstrip("/") if path_part.startswith("/") else path_part))
        if not (absn == ROOT or absn.startswith(ROOT + os.sep)):
            problems.append(("L2", src, ln, dest_raw, f"target `{path_part}` resolves outside the repository ({absn})"))
            return
        target = os.path.relpath(absn, ROOT)
        if not os.path.exists(absn):
            problems.append(("L1", src, ln, dest_raw, f"target `{target}` does not exist"))
            return
        if os.path.isdir(absn):
            if target not in TRACKED_DIRS and target != ".":
                problems.append(("L3", src, ln, dest_raw, f"directory `{target}` contains no git-tracked file"))
            if frag:
                info.append(("I-DIRFRAG", src, ln, dest_raw, f"fragment `#{frag}` on a directory link"))
            return
        if target not in TRACKED:
            problems.append(("L3", src, ln, dest_raw, f"target `{target}` exists but is not git-tracked"))
            return
    if frag is None or frag == "":
        return
    fr = unquote(frag)
    if target.endswith(".md"):
        slugs, where, texts = md_anchors(target)
        if fr in where:
            return
        if re.fullmatch(r"L\d+(?:C\d+)?(?:-L\d+(?:C\d+)?)?", fr):
            nlines = read(target).count("\n") + 1
            n = int(re.match(r"L(\d+)", fr).group(1))
            problems.append(("L5", src, ln, dest_raw,
                             f"GitHub line anchor `#{fr}` into rendered Markdown `{target}` (no heading slug; "
                             f"line {n} {'exists' if n <= nlines else 'is beyond EOF'}: "
                             f"{read(target).split(chr(10))[n - 1][:90]!r})" if n <= nlines else
                             f"GitHub line anchor `#{fr}` beyond EOF of `{target}`"))
            return
        low = {s.lower(): s for s in where}
        if fr.lower() in low:
            info.append(("L8", src, ln, dest_raw, f"anchor `#{fr}` matches `{low[fr.lower()]}` only case-insensitively"))
            return
        near = [s for s in where if s.startswith(fr[:12])][:3]
        problems.append(("L4", src, ln, dest_raw, f"anchor `#{fr}` matches no heading slug in `{target}`"
                         + (f" (nearest: {near})" if near else "")))
        return
    if re.fullmatch(r"L\d+(?:-L\d+)?", fr):
        nlines = read(target).count("\n") + (0 if read(target).endswith("\n") else 1)
        hi = max(int(x) for x in re.findall(r"\d+", fr))
        if hi > nlines:
            problems.append(("L6", src, ln, dest_raw, f"line anchor `#{fr}` beyond last line {nlines} of `{target}`"))
        return
    if target.endswith(".json") and fr.startswith("/"):
        if not json_ptr_ok(target, fr):
            problems.append(("L7", src, ln, dest_raw, f"JSON pointer `#{fr}` does not resolve in `{target}`"))
        return
    info.append(("I-FRAG", src, ln, dest_raw, f"unverifiable fragment `#{fr}` into non-Markdown `{target}`"))


OWN = set()


def main():
    global OWN
    OWN = own_repo_prefixes()
    for src in MD_FILES:
        stats["files"] += 1
        text = read(src)
        lines = list(iter_non_code_lines(text))
        defs = {}
        for ln, line in lines:
            m = REF_DEF_RE.match(line)
            if m:
                defs[m.group(1).strip().lower()] = (ln, m.group(2))
        for ln, line in lines:
            masked = mask_code_spans(line)
            masked = masked.replace("\\[", "  ").replace("\\]", "  ")
            if REF_DEF_RE.match(masked):
                stats["ref_defs"] += 1
                m = REF_DEF_RE.match(masked)
                check_dest(src, ln, m.group(2), "refdef")
                continue
            for m in INLINE_LINK_RE.finditer(masked):
                check_dest(src, ln, line[m.start(3):m.end(3)], "inline")
            for m in REF_USE_RE.finditer(masked):
                label = (m.group(3) or m.group(2)).strip().lower()
                if label and label not in defs:
                    info.append(("I-UNDEF-REF", src, ln, m.group(0)[:60], f"reference label `[{label}]` has no definition"))
            for m in HTML_ATTR_RE.finditer(masked):
                stats["html_attr"] += 1
                v = m.group(2).strip("\"'")
                check_dest(src, ln, v, "html")
            for m in AUTOLINK_RE.finditer(masked):
                stats["autolinks"] += 1
                check_dest(src, ln, m.group(1), "autolink")
            # shortcut reference links [label] with a definition
            for m in re.finditer(r"(?<![\]\\!])\[((?:[^\[\]\\]|\\.)+)\](?![\(\[:])", masked):
                label = m.group(1).strip().lower()
                if label in defs:
                    pass  # definition target already checked once
    by = {}
    for p in problems:
        by.setdefault(p[0], []).append(p)
    print("== Slice G check_links: every git-tracked *.md (SealLink v1.0.0-draft.25) ==")
    print(f"files {stats['files']}; links {stats['links']} (local {stats['local']}, external {stats['external']}, "
          f"same-file anchors {stats['same_file_anchor']}, with fragment {stats['with_fragment']}, ref defs {stats['ref_defs']}, "
          f"html attrs {stats['html_attr']}, autolinks {stats['autolinks']}, own-repo absolute {stats['own_repo_abs']})")
    print(f"external hosts: {dict(sorted(external_hosts.items()))}")
    names = {"L1": "BROKEN-PATH", "L2": "ESCAPES-REPO", "L3": "UNTRACKED", "L4": "BROKEN-ANCHOR",
             "L5": "LINE-ANCHOR-INTO-RENDERED-MD", "L6": "BAD-LINE-ANCHOR", "L7": "BAD-JSON-POINTER"}
    for code in ("L1", "L2", "L3", "L4", "L5", "L6", "L7"):
        items = by.get(code, [])
        print(f"-- {code} {names[code]}: {len(items)}")
        for _, f, ln, dest, msg in items:
            print(f"   {f}:{ln}: ({dest}) {msg}")
    ib = {}
    for i in info:
        ib.setdefault(i[0], []).append(i)
    for code in sorted(ib):
        print(f"-- info {code}: {len(ib[code])}")
        for _, f, ln, dest, msg in (ib[code] if VERBOSE or code != "I-OWNREPO" else ib[code][:20]):
            print(f"   {f}:{ln}: ({dest}) {msg}")
    if "--json" in sys.argv:
        with open(_JS, "w", encoding="utf-8") as fh:
            json.dump({"stats": stats, "problems": problems, "info": info}, fh, indent=1)
    for k, sc in SCOPE.items():
        np_ = sum(1 for p in problems if _scope(p[1]) == k)
        print(f"scope {k}: files-with-links {len(sc['files'])}; links {sc['links']} (local {sc['local']}, external {sc['external']}, local-with-fragment {sc['with_fragment']}); broken {np_}")
    nonarch_md = [m for m in MD_FILES if not m.startswith("archive/")]
    print(f"tracked .md files: {len(MD_FILES)} (non-archive {len(nonarch_md)}, archive {len(MD_FILES) - len(nonarch_md)})")
    dec = [p for p in problems if p[1].startswith("decisions/")]
    print(f"broken links inside decisions/: {len(dec)}")
    n = len(problems)
    if n:
        files = sorted({p[1] for p in problems})
        print(f"RESULT: CONFIRMED {n} broken local link(s) in {len(files)} tracked Markdown file(s): "
              + ", ".join(f"{k}={len(v)}" for k, v in sorted(by.items())))
        return 0
    print(f"RESULT: NOT-CONFIRMED 0 broken local links across {stats['files']} tracked Markdown files "
          f"({stats['local']} local links checked)")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
