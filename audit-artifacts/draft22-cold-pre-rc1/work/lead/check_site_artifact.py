#!/usr/bin/env python3
"""Check the built-but-undeployed seallink.org site produced by Release run 47582875345 (artifact `seallink-site`,
job "Verify Signed Tag & Build seallink.org Static Site") — i.e. exactly what the failed Cloudflare deploy would have
published — against the immutable GitHub Releases and the signed tag.
  1. /releases/<CUR>/seallink-spec-<CUR>.{md,html}(.sha256) == GitHub Release <CUR> assets (API `digest`);
  2. 17/17 schemas: /releases/<CUR>/schemas/*.schema.json + /releases/<CUR>/conformance/schemas/*.schema.json and the latest
     aliases /schemas/, /conformance/schemas/ byte-identical to the tag; 10/10 registries under /releases/<CUR>/registry/;
  3. every historical Release tag draft.2..draft.21: /releases/<tag>/seallink-spec-<tag>.{md,html} SHA-256 == that tag's
     Release asset digest (draft.2 `.md` must be the verbatim Release bytes; draft.17 has no Release);
  4. /decisions/index.html + 38 ADR pages present;
  5. static injection scan (Cloudflare analytics / email-obfuscation / rocket-loader markers) over every .html file.
Usage: check_site_artifact.py <site_dir> <repo_root_at_tag> <releases_api_json>
"""
import hashlib
import json
import re
import sys
from pathlib import Path

SITE, REPO, RELS = (Path(a).resolve() for a in sys.argv[1:4])
CUR = "v1.0.0-draft.22"
rels = {r["tag_name"]: r for r in json.loads(RELS.read_text(encoding="utf-8"))}
problems = []


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def asset_digest(tag: str, name: str):
    r = rels.get(tag)
    if not r:
        return None
    a = next((a for a in r["assets"] if a["name"] == name), None)
    return (a.get("digest") or "").replace("sha256:", "") if a else None


print(f"== 1. current release {CUR} (release exists={CUR in rels}, immutable={rels.get(CUR, {}).get('immutable')})")
for ext in ("md", "html", "md.sha256", "html.sha256"):
    nm = f"seallink-spec-{CUR}.{ext}"
    p = SITE / "releases" / CUR / nm
    dg = asset_digest(CUR, nm)
    ok = p.is_file() and dg == sha(p)
    print(f"   {nm:45s} site={'present' if p.is_file() else 'MISSING'} sha={sha(p)[:12] if p.is_file() else '-'} release={str(dg)[:12]} parity={ok}")
    if not ok:
        problems.append(f"current {nm} parity failed")

print("== 2. schemas / registries")
n_ok = 0
cands = [(f, SITE / "releases" / CUR / "schemas" / f.name, SITE / "schemas" / f.name) for f in sorted((REPO / "schemas").glob("*.schema.json"))]
cands += [(f, SITE / "releases" / CUR / "conformance" / "schemas" / f.name, SITE / "conformance" / "schemas" / f.name)
          for f in sorted((REPO / "conformance/schemas").glob("*.schema.json"))]
for src, rel_p, alias_p in cands:
    ok = rel_p.is_file() and rel_p.read_bytes() == src.read_bytes() and alias_p.is_file() and alias_p.read_bytes() == src.read_bytes()
    n_ok += ok
    if not ok:
        problems.append(f"schema {src.name}: release copy {rel_p.is_file()} alias {alias_p.is_file()} identical={ok}")
print(f"   schemas byte-identical (versioned + alias): {n_ok}/{len(cands)}")
r_ok = sum(1 for f in sorted((REPO / "registry").glob("*.json"))
           if (SITE / "releases" / CUR / "registry" / f.name).is_file() and (SITE / "releases" / CUR / "registry" / f.name).read_bytes() == f.read_bytes())
print(f"   registries byte-identical: {r_ok}/10")
if r_ok != 10:
    problems.append(f"registries {r_ok}/10")

print("== 3. historical archives vs GitHub Release digests")
tags = sorted((t for t in rels if t.startswith("v1.0.0-draft.") and t != CUR), key=lambda t: int(t.rsplit(".", 1)[1]))
tags = sorted(set(tags) | {"v1.0.0-draft.17"}, key=lambda t: int(t.rsplit(".", 1)[1]))
summary = {}
for tag in tags:
    row = {}
    for ext in ("md", "html"):
        nm = f"seallink-spec-{tag}.{ext}"
        p = SITE / "releases" / tag / nm
        dg = asset_digest(tag, nm)
        got = sha(p) if p.is_file() else None
        row[ext] = ("present" if got else "absent", None if dg is None else (dg == got))
        if dg is not None and dg != got:
            problems.append(f"archive {tag} .{ext}: site {str(got)[:12]} != release {dg[:12]}")
    summary[tag] = row
    print(f"   {tag:17s} md={row['md'][0]:7s} parity={row['md'][1]!s:5s} | html={row['html'][0]:7s} parity={row['html'][1]!s:5s} | release={'yes' if tag in rels else 'NO'}")

print("== 4. decisions")
dec = sorted(p.name for p in (SITE / "decisions").glob("ADR-*.html"))
print(f"   decisions/index.html={'present' if (SITE / 'decisions' / 'index.html').is_file() else 'MISSING'}; ADR pages={len(dec)}")
if len(dec) != 38:
    problems.append(f"decisions ADR pages {len(dec)} != 38")

print("== 5. static injection scan")
pat = re.compile(rb"static\.cloudflareinsights\.com|cf-beacon|beacon\.min\.js|/cdn-cgi/|__cf_email__|data-cfemail|rocket-loader|data-cf-settings")
hits = [str(p.relative_to(SITE)) for p in SITE.rglob("*.html") if pat.search(p.read_bytes())]
n_html = sum(1 for _ in SITE.rglob("*.html"))
print(f"   html files scanned: {n_html}; files with injection markers: {len(hits)} {hits[:5]}")
if hits:
    problems.append(f"static injection markers in {len(hits)} files")

for p in problems:
    print("PROBLEM:", p)
print("RESULT:", f"CONFIRMED {len(problems)} problem(s) in the built site artifact" if problems else
      "NOT-CONFIRMED built site artifact is byte-consistent with the immutable Releases and the tag")
sys.exit(0 if problems else 1)
