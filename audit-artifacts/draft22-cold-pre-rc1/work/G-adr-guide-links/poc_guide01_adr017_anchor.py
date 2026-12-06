#!/usr/bin/env python3
"""Slice G PoC: guides/GUIDE-01-custody-and-signers.md:40 -> ADR-017 link (the D22-FIX-11 "GUIDE-01 ADR-017 link" fix).

Checks:
  1. the link target file exists and is tracked (the draft.21 path `ADR-017-quantum-readiness-...` was broken);
  2. the fragment `#L35` is a GitHub *source-view* line anchor. GitHub renders .md files, so in the default (rendered)
     view no element `L35` exists; under GitHub heading-slug rules the fragment matches no heading of ADR-017;
  3. the project's own site renderer (tools/build_site.markdown_to_html, rendered in memory, nothing written) maps the
     link to `/decisions/ADR-017-....html#L35`, and the rendered ADR-017 page has no `id="L35"` -> dead fragment on
     seallink.org too (build_site.py only checks same-page `#frag` links and links inside /decisions/ pages);
  4. the targeted line (ADR-017:35, Consequences) itself defers back to GUIDE-01 ("documented honestly in `GUIDE-01`"),
     so the two informative documents point at each other for the PQ / address-reuse trade-off.
Run from repo root: <venv-python> -B audit-artifacts/draft22-cold-pre-rc1/work/G-adr-guide-links/poc_guide01_adr017_anchor.py
Ends with one RESULT line. Exit 0 if the dead anchor is confirmed, 1 if not, 2 on error.
"""
import importlib.util
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    guide = "guides/GUIDE-01-custody-and-signers.md"
    with open(guide, encoding="utf-8") as f:
        gl = f.read().split("\n")
    line40 = gl[39]
    m = re.search(r"\]\((\.\./decisions/(ADR-017-[^)#]+\.md))#([^)]+)\)", line40)
    if not m:
        print("RESULT: NOT-CONFIRMED GUIDE-01:40 no longer links ADR-017 with a fragment")
        return 1
    rel, fname, frag = m.group(1), m.group(2), m.group(3)
    target = os.path.normpath(os.path.join("guides", rel))
    tracked = subprocess.run(["git", "ls-files", "--error-unmatch", target], capture_output=True).returncode == 0
    print(f"[1] GUIDE-01:40 link -> {target} (exists={os.path.isfile(target)}, tracked={tracked}), fragment #{frag}")

    cl = load("check_links_g", os.path.join(HERE, "check_links.py"))
    slugs, where_, texts = cl.md_anchors(target)
    print(f"[2] GitHub heading slugs of {target}: {slugs}")
    gh_dead = frag not in where_
    print(f"    #{frag} matches a heading slug: {not gh_dead} (a `#Lnn` anchor only resolves in GitHub's ?plain=1 source view)")

    sys.path.insert(0, os.path.join(os.getcwd(), "tools"))
    bs = load("build_site_g", os.path.join("tools", "build_site.py"))
    link_map = {f"decisions/{fname}": f"/decisions/{fname[:-3]}.html", fname: f"/decisions/{fname[:-3]}.html"}
    with open(guide, encoding="utf-8") as f:
        g_html, _ = bs.markdown_to_html(f.read(), link_map)
    hrefs = sorted(set(re.findall(r'href="(/decisions/ADR-017[^"]*)"', g_html)))
    with open(target, encoding="utf-8") as f:
        a_html, _ = bs.markdown_to_html(f.read(), link_map)
    ids = re.findall(r'\bid="([^"]+)"', a_html)
    site_dead = any(h.endswith("#" + frag) for h in hrefs) and frag not in ids
    print(f"[3] site renderer: GUIDE-01 href(s) {hrefs}; rendered ADR-017 ids {ids}; id '{frag}' present: {frag in ids}")

    with open(target, encoding="utf-8") as f:
        al = f.read().split("\n")
    n = int(re.match(r"L(\d+)", frag).group(1)) if re.match(r"L\d+", frag) else None
    tl = al[n - 1] if n else ""
    circular = "documented honestly in `GUIDE-01`" in tl
    print(f"[4] {target}:{n}: {tl[:60]!r}... -> defers back to GUIDE-01: {circular}")

    if tracked and gh_dead and site_dead:
        print(f"RESULT: CONFIRMED GUIDE-01:40 path fixed but fragment #{frag} resolves on neither GitHub's rendered view nor "
              f"seallink.org (no heading/id); targeted ADR-017:{n} points back to GUIDE-01 (circular: {circular})")
        return 0
    print(f"RESULT: NOT-CONFIRMED tracked={tracked} github_dead={gh_dead} site_dead={site_dead}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
