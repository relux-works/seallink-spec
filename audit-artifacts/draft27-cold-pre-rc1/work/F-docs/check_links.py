#!/usr/bin/env python3
"""Slice F / claim 6: local file + anchor link check across every tracked *.md file, GitHub semantics.

Links are extracted from the pandoc GFM AST (so links inside code spans / fenced blocks are ignored exactly as GitHub
ignores them).  Anchors are checked against GitHub heading slugs (html-pipeline TocFilter semantics: rendered heading
text -> downcase -> drop every char that is not \\w, '-' or ' ' -> ' ' => '-' ; duplicates get -1, -2, ...),
plus explicit <a id/name> anchors.  JSON targets with '#/json/pointer' fragments are resolved as JSON Pointers.
'#L<n>' fragments are checked against the target's line count.  External http(s) links are only counted.

Optionally (--site) every anchor is ALSO checked against tools/build_site.py's own slug function (the seallink.org /
release-HTML renderer) to detect anchors that work on GitHub but not in the web edition.

Usage: python3 -I check_links.py [REPO_ROOT] [--site]
Ends with RESULT: CONFIRMED (broken links listed) or RESULT: REFUTED (0 broken GitHub links).
"""
import json
import pathlib
import re
import subprocess
import sys
import urllib.parse

args = [a for a in sys.argv[1:] if not a.startswith("--")]
ROOT = pathlib.Path(args[0] if args else "/home/agent/seallink-spec-d27-cold-ced2a8-f")
SITE = "--site" in sys.argv
PANDOC = "/home/agent/.local/bin/pandoc"

tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files", "*.md"], capture_output=True, text=True, check=True).stdout.split()
print(f"[corpus] tracked .md files: {len(tracked)}")


def ast(path):
    out = subprocess.run([PANDOC, "-f", "gfm", "-t", "json", str(path)], capture_output=True, check=True).stdout
    return json.loads(out)


def stringify(inls):
    s = []
    for x in inls:
        t = x.get("t")
        if t == "Str":
            s.append(x["c"])
        elif t in ("Space", "SoftBreak", "LineBreak"):
            s.append(" ")
        elif t == "Code":
            s.append(x["c"][1])
        elif t in ("Emph", "Strong", "Strikeout", "Superscript", "Subscript", "SmallCaps", "Underline"):
            s.append(stringify(x["c"]))
        elif t == "Link":
            s.append(stringify(x["c"][1]))
        elif t == "Image":
            s.append(stringify(x["c"][1]))
        elif t == "Span":
            s.append(stringify(x["c"][1]))
        elif t == "Quoted":
            q = '"' if x["c"][0]["t"] == "DoubleQuote" else "'"
            s.append(q + stringify(x["c"][1]) + q)
        elif t == "Math":
            s.append(x["c"][1])
        elif t == "RawInline":
            pass  # GitHub strips tags from heading text
    return "".join(s)


def gh_slug(text):
    t = text.lower()
    t = re.sub(r"[^\w\- ]", "", t)
    return t.replace(" ", "-")


def collect(node, links, heads, ids):
    if isinstance(node, dict):
        t = node.get("t")
        if t == "Header":
            heads.append(stringify(node["c"][2]))
        elif t == "Link":
            links.append((node["c"][2][0], stringify(node["c"][1])))
        elif t in ("RawInline", "RawBlock"):
            for m in re.finditer(r"<a\s[^>]*\b(?:id|name)\s*=\s*\"([^\"]+)\"", node["c"][1]):
                ids.add(m.group(1))
            for m in re.finditer(r"<a\s[^>]*\bhref\s*=\s*\"([^\"]+)\"", node["c"][1]):
                links.append((m.group(1), "<a href>"))
        for v in node.values():
            collect(v, links, heads, ids)
    elif isinstance(node, list):
        for v in node:
            collect(v, links, heads, ids)


cache = {}


def anchors_for(md_rel):
    if md_rel in cache:
        return cache[md_rel]
    links, heads, ids = [], [], set()
    collect(ast(ROOT / md_rel), links, heads, ids)
    seen, gh = {}, set(ids)
    for h in heads:
        base = gh_slug(h)
        n = seen.get(base, 0)
        gh.add(base if n == 0 else f"{base}-{n}")
        seen[base] = n + 1
    cache[md_rel] = (gh, heads, links)
    return cache[md_rel]


site_slug = None
if SITE:
    sys.path.insert(0, str(ROOT / "tools"))
    import build_site  # noqa: E402

    def site_anchors(md_rel):
        # mirror build_site.markdown_to_html heading-id assignment (custom {#id}, _slugify, -2/-3 duplicate suffixes)
        ids_ = set()
        seen = {}
        for line in (ROOT / md_rel).read_text("utf-8").splitlines():
            m = re.match(r"^(#{1,6})\s+(.*)$", line)
            if not m:
                continue
            raw = m.group(2).strip()
            cm = re.search(r"\s*\{#([A-Za-z0-9_-]+)\}\s*$", raw)
            base = cm.group(1) if cm else (build_site._slugify(raw) or "section")
            c = seen.get(base, 0) + 1
            seen[base] = c
            ids_.add(base if c == 1 else f"{base}-{c}")
        return ids_

counts = {"links": 0, "external": 0, "local_files": 0, "anchors": 0, "same_file_anchors": 0, "json_pointer": 0, "line_anchor": 0, "mailto": 0}
broken, site_broken = [], []
by_kind = {}
for rel in tracked:
    _, _, links = anchors_for(rel)
    base_dir = (ROOT / rel).parent
    for target, text in links:
        counts["links"] += 1
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target):
            counts["mailto" if target.startswith("mailto:") else "external"] += 1
            continue
        path_part, _, frag = target.partition("#")
        path_part = urllib.parse.unquote(path_part)
        frag = urllib.parse.unquote(frag)
        if path_part == "":
            tgt = (ROOT / rel).resolve()
            counts["same_file_anchors"] += 1
        else:
            tgt = ((ROOT / path_part.lstrip("/")) if path_part.startswith("/") else (base_dir / path_part)).resolve()
            counts["local_files"] += 1
        try:
            tgt_rel = tgt.relative_to(ROOT.resolve()).as_posix()
        except ValueError:
            broken.append((rel, target, "escapes repository"))
            continue
        if not tgt.exists():
            broken.append((rel, target, "missing file/dir"))
            continue
        tracked_ok = subprocess.run(["git", "-C", str(ROOT), "ls-files", "--error-unmatch", tgt_rel], capture_output=True).returncode == 0 or tgt.is_dir()
        if not tracked_ok:
            broken.append((rel, target, "target not tracked by git"))
            continue
        kind = tgt_rel.split("/")[0] if "/" in tgt_rel else ("<root>/" + tgt_rel.rsplit(".", 1)[-1])
        if tgt.is_dir():
            kind += "/ (dir)"
        by_kind[kind] = by_kind.get(kind, 0) + 1
        if not frag:
            continue
        if re.fullmatch(r"L\d+(-L\d+)?", frag):
            counts["line_anchor"] += 1
            n = int(re.match(r"L(\d+)", frag).group(1))
            if n > len(tgt.read_text("utf-8").splitlines()):
                broken.append((rel, target, "line anchor beyond EOF"))
            continue
        if tgt_rel.endswith(".json"):
            counts["json_pointer"] += 1
            try:
                doc = json.loads(tgt.read_text("utf-8"))
                for tok in frag.lstrip("/").split("/") if frag.startswith("/") else [None]:
                    if tok is None:
                        raise KeyError("non-pointer fragment")
                    tok = tok.replace("~1", "/").replace("~0", "~")
                    doc = doc[int(tok)] if isinstance(doc, list) else doc[tok]
            except Exception as e:
                broken.append((rel, target, f"JSON pointer unresolved ({e})"))
            continue
        if tgt_rel.endswith(".md"):
            counts["anchors"] += 1
            gh, heads, _ = anchors_for(tgt_rel)
            if frag not in gh:
                broken.append((rel, target, "anchor not a GitHub heading slug"))
            if SITE and frag not in site_anchors(tgt_rel):
                site_broken.append((rel, target))
            continue
        broken.append((rel, target, "fragment on non-md/non-json target"))

print(f"[links] total={counts['links']} external={counts['external']} mailto={counts['mailto']} local-file links={counts['local_files']} "
      f"same-file anchors={counts['same_file_anchors']} md anchors checked={counts['anchors']} json-pointer={counts['json_pointer']} line-anchors={counts['line_anchor']}")
print(f"[links] resolved local targets by area: {dict(sorted(by_kind.items()))}")
if SITE:
    print(f"[site] anchors valid on GitHub but NOT produced by tools/build_site.py slugger: {len(site_broken)}")
    for r, t in site_broken:
        print(f"   {r}: ({t})")
print(f"[links] broken (GitHub semantics): {len(broken)}")
for r, t, why in broken:
    print(f"   {r}: ({t}) -> {why}")
print("RESULT: CONFIRMED" if broken else "RESULT: REFUTED")
