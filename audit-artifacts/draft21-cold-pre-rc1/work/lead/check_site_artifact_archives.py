#!/usr/bin/env python3
"""Compare the draft.21 *built* (never deployed) seallink.org site artifact against GitHub Release assets.

The site was built by job 145586480339 of Release run 47484888327 and uploaded as artifact `seallink-site`. The
following Cloudflare deploy job failed (auth 10000), so this artifact is the ONLY observable output of the draft.21
D21-FIX-30 "verbatim historical archive staging" builder.

For every archived tag directory releases/<tag>/ in the artifact, this script compares seallink-spec-<tag>.{md,html}
(and the .sha256 sidecars) with the GitHub Release assets. Release asset bytes are authenticated against the GitHub
API `digest` field before use. It also checks releases/v1.0.0-draft.21/{schemas,registry}/*.json and
conformance/schemas/chainview.schema.json against `git show bd4e015:<path>`, and reports whether a
releases/<tag>/decisions/ subtree exists.

Usage: check_site_artifact_archives.py <artifact_dir> <gh_asset_cache_dir> <repo_root> <out_json>
  gh_asset_cache_dir/<tag>/<asset> ; missing assets are downloaded with `gh release download` (a cache dir per tag).
Prints a table and a RESULT line. RESULT: CONFIRMED means at least one archived .md/.html in the artifact differs
from its GitHub Release asset.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ART = Path(sys.argv[1]).resolve()
CACHE = Path(sys.argv[2]).resolve()
REPO = Path(sys.argv[3]).resolve()
OUT = Path(sys.argv[4]).resolve()
R = "relux-works/seallink-spec"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def gh_json(*args):
    p = subprocess.run(["gh", "api", *args], capture_output=True, text=True)
    return json.loads(p.stdout) if p.returncode == 0 else None


rows = []
mismatch = []
for tdir in sorted((ART / "releases").iterdir(), key=lambda p: p.name):
    if not tdir.is_dir():
        continue
    tag = tdir.name
    rel = gh_json(f"repos/{R}/releases/tags/{tag}")
    digests = {a["name"]: (a.get("digest") or "").removeprefix("sha256:") for a in (rel or {}).get("assets", [])}
    for ext in ("md", "md.sha256", "html", "html.sha256"):
        name = f"seallink-spec-{tag}.{ext}"
        art_f = tdir / name
        art_h = sha(art_f.read_bytes()) if art_f.is_file() else None
        gh_h = None
        gh_auth = None
        if rel is not None and name in digests:
            cf = CACHE / tag / name
            if not cf.is_file():
                cf.parent.mkdir(parents=True, exist_ok=True)
                subprocess.run(["gh", "release", "download", tag, "-R", R, "--pattern", name, "--dir", str(cf.parent), "--clobber"],
                               capture_output=True)
            if cf.is_file():
                gh_h = sha(cf.read_bytes())
                gh_auth = (gh_h == digests[name]) if digests[name] else None
        status = ("NO-GH-RELEASE" if rel is None else "NO-GH-ASSET" if name not in digests else
                  "MISSING-IN-ARTIFACT" if art_h is None else "MATCH" if art_h == gh_h else "DIFFER")
        if status == "DIFFER":
            mismatch.append(f"{tag}/{name}")
        rows.append({"tag": tag, "asset": name, "artifact_sha256": art_h, "gh_sha256": gh_h,
                     "gh_bytes_match_api_digest": gh_auth, "status": status})

# draft.21 normative JSON subtrees vs tag tree
sub_rows = []
d21 = ART / "releases" / "v1.0.0-draft.21"
for rel_dir in ("schemas", "registry", "conformance/schemas"):
    for f in sorted((d21 / rel_dir).glob("*.json")) if (d21 / rel_dir).is_dir() else []:
        rel_path = f"{rel_dir}/{f.name}"
        git = subprocess.run(["git", "show", f"bd4e015:{rel_path}"], cwd=REPO, capture_output=True)
        sub_rows.append({"path": rel_path, "match_tag": git.returncode == 0 and git.stdout == f.read_bytes()})
decisions_subtree = (d21 / "decisions").exists()
site_decisions = sorted(p.name for p in (ART / "decisions").glob("*")) if (ART / "decisions").is_dir() else []

by_status = {}
for r in rows:
    by_status[r["status"]] = by_status.get(r["status"], 0) + 1
for r in rows:
    print(f"{r['tag']:18s} {r['asset']:44s} {r['status']:20s} gh_auth={r['gh_bytes_match_api_digest']}")
print("status counts:", by_status)
print(f"draft.21 JSON subtree files vs tag: {sum(x['match_tag'] for x in sub_rows)}/{len(sub_rows)} byte-identical")
print(f"releases/v1.0.0-draft.21/decisions/ present in artifact: {decisions_subtree}; site-level /decisions/ entries: {len(site_decisions)}")
OUT.write_text(json.dumps({"rows": rows, "status_counts": by_status, "draft21_subtree": sub_rows,
                           "draft21_decisions_subtree_present": decisions_subtree,
                           "site_decisions_entries": site_decisions}, indent=2) + "\n", encoding="utf-8")
print(f"RESULT: {'CONFIRMED' if mismatch else 'NOT-CONFIRMED'} (artifact archive assets differing from GitHub Release: {mismatch or 'none'})")
sys.exit(0 if mismatch else 1)
