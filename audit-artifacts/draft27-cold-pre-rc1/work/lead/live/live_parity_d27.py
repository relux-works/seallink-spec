#!/usr/bin/env python3
"""Live supply-chain / site parity for v1.0.0-draft.27 (run after the Release + deploy).
Usage: live_parity_d27.py <repo_root_at_tag> <local_site_build_dir> <outdir>
Requires: gh (authenticated, read-only API), curl. No tools/ imports."""
import hashlib, json, os, subprocess, sys, urllib.request
repo, site, outd = sys.argv[1:4]
TAG = "v1.0.0-draft.27"
H = lambda b: hashlib.sha256(b).hexdigest()
res = {"tag": TAG}
def sh(*a, binary=False):
    r = subprocess.run(list(a), capture_output=True)
    return r.returncode, (r.stdout if binary else r.stdout.decode("utf-8", "replace")), r.stderr.decode("utf-8", "replace")
def curl(url, extra=()):
    rc, body, err = sh("curl", "-sS", "--compressed", "-o", "-", "-w", "\n%{http_code}", *extra, url, binary=True)
    i = body.rfind(b"\n")
    return int(body[i+1:] or 0), body[:i]
# 1. Release metadata
rc, out, err = sh("gh", "api", f"repos/relux-works/seallink-spec/releases/tags/{TAG}")
if rc != 0:
    res["release"] = f"NOT PUBLISHED ({err.strip()[:120]})"
    print(json.dumps(res, indent=1)); sys.exit(0)
rel = json.loads(out)
res["release"] = {"immutable": rel.get("immutable"), "published_at": rel.get("published_at"), "prerelease": rel.get("prerelease"),
                  "target_commitish": rel.get("target_commitish"),
                  "assets": {a["name"]: {"size": a["size"], "digest": a.get("digest")} for a in rel["assets"]}}
# 2. Download assets and compare with local deterministic builds
assets = {}
for a in rel["assets"]:
    rc, body, err = sh("gh", "api", "-H", "Accept: application/octet-stream", f"repos/relux-works/seallink-spec/releases/assets/{a['id']}", binary=True)
    assets[a["name"]] = body
    open(os.path.join(outd, "release-" + a["name"]), "wb").write(body)
md = f"seallink-spec-{TAG}.md"; html = f"seallink-spec-{TAG}.html"
loc_md = open(os.path.join(site, "releases", TAG, md), "rb").read()
loc_html = open(os.path.join(site, "releases", TAG, html), "rb").read()
res["asset_md"] = {"bytes": len(assets[md]), "sha256": H(assets[md]), "eq_local_build": assets[md] == loc_md,
                   "sha256_file": assets[md + ".sha256"].decode().strip()}
res["asset_html"] = {"bytes": len(assets[html]), "sha256": H(assets[html]), "eq_local_build": assets[html] == loc_html,
                     "sha256_file": assets[html + ".sha256"].decode().strip()}
res["asset_digest_fields_match"] = all((a.get("digest") or "").endswith(H(assets[a["name"]])) for a in rel["assets"])
# 3. Live site release files
base = f"https://seallink.org/releases/{TAG}/"
live = {}
for name in (md, html, md + ".sha256", html + ".sha256"):
    code, body = curl(base + name)
    open(os.path.join(outd, "live-" + name), "wb").write(body)
    live[name] = {"http": code, "bytes": len(body), "sha256": H(body), "eq_release_asset": body == assets.get(name)}
res["live_release_files"] = live
# 4. 17 schemas live vs repo bytes
sch = {}
for d in ("schemas", "conformance/schemas"):
    for f in sorted(os.listdir(os.path.join(repo, d))):
        if not f.endswith(".schema.json"): continue
        rel_p = f"{d}/{f}"
        code, body = curl(base + rel_p)
        sch[rel_p] = {"http": code, "eq_repo": body == open(os.path.join(repo, rel_p), "rb").read()}
res["live_schemas_ok"] = f"{sum(1 for v in sch.values() if v['http']==200 and v['eq_repo'])}/{len(sch)}"
res["live_schemas"] = sch
# 5. Live site full mirror of local release dir (every file in the local build releases/<TAG>/)
mism = []; n = 0
for dp, dn, fn in os.walk(os.path.join(site, "releases", TAG)):
    for f in fn:
        p = os.path.join(dp, f); relp = os.path.relpath(p, os.path.join(site, "releases", TAG))
        code, body = curl(base + relp); n += 1
        if code != 200 or body != open(p, "rb").read(): mism.append((relp, code, len(body)))
res["live_release_dir_files_checked"] = n
res["live_release_dir_mismatches"] = mism
# 6. Historical archive parity draft.2 .. draft.26
hist = {}
for k in range(2, 27):
    t = f"v1.0.0-draft.{k}"
    rc, out, err = sh("gh", "api", f"repos/relux-works/seallink-spec/releases/tags/{t}")
    if rc != 0: hist[t] = "no-release"; continue
    r = json.loads(out); a = {x["name"]: x for x in r["assets"]}
    mdn = f"seallink-spec-{t}.md"
    exp = None
    if mdn + ".sha256" in a:
        rc2, b2, _ = sh("gh", "api", "-H", "Accept: application/octet-stream", f"repos/relux-works/seallink-spec/releases/assets/{a[mdn+'.sha256']['id']}", binary=True)
        exp = b2.decode().split()[0]
    code, body = curl(f"https://seallink.org/releases/{t}/{mdn}")
    hist[t] = {"http": code, "live_sha256": H(body), "release_sha256": exp, "match": exp == H(body), "immutable": r.get("immutable")}
res["historical_archive"] = hist
res["historical_archive_match"] = f"{sum(1 for v in hist.values() if isinstance(v, dict) and v['match'])}/{len(hist)}"
# 7. index
code, body = curl("https://seallink.org/")
res["index"] = {"http": code, "mentions_tag": body.count(TAG.encode()), "bytes": len(body)}
print(json.dumps(res, indent=1))
