#!/usr/bin/env python3
"""Read-only capture of the release catalogue, site, archive bytes and GitHub posture.

Run from the repository root with network access, curl and gh (read access).
GitHub settings visibility depends on the credential. No keys or tokens are logged.
"""
import concurrent.futures
import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

REPO = "relux-works/seallink-spec"
BASE = "https://seallink.org"
TARGET = "v1.0.0-draft.22"
COMMIT = "20750efe02d677e7ec7922bb781577bebe9f4c81"
CF = re.compile(rb"<script\b[^>]*\b(?:src\s*=\s*[\"'][^\"']*(?:static\.cloudflareinsights\.com|cdn-cgi/scripts/[^\x22\x27]*email-decode)|data-cf-beacon\s*=)|\bdata-cfemail\s*=|href\s*=\s*[\"'][^\"']*/cdn-cgi/l/email-protection", re.I)
def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")

def api(path):
    r = subprocess.run(["gh", "api", f"repos/{REPO}/{path}"], capture_output=True, text=True)
    if r.returncode:
        return {"error": r.stderr.strip()}
    return json.loads(r.stdout)

def fetch(url):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "body"
        result = subprocess.run(["curl", "-sSL", "--retry", "2", "--max-time", "60", "--output", str(path),
                                 "--write-out", "%{http_code}", url], capture_output=True, text=True)
        if result.returncode:
            return {"url": url, "transport_error": result.stderr.strip()}, b""
        raw = path.read_bytes()
        return {"url": url, "http": int(result.stdout), "size": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest()}, raw

def archive(x):
    tag, ext, meta = x
    file = f"seallink-spec-{tag}.{ext}"
    path = f"{tag}/{file}"
    live, a = fetch(f"{BASE}/releases/{path}")
    remote, b = fetch(f"https://github.com/{REPO}/releases/download/{path}")
    result = {"tag": tag, "ext": ext, "site": live, "github": remote,
              "asset_digest": (meta or {}).get("digest"), "asset_bytes": (meta or {}).get("size"),
              "byte_equal": live.get("http") == remote.get("http") == 200 and a == b,
              "digest_match": bool(meta and "sha256:" + remote.get("sha256","") == meta.get("digest")
                                   and meta.get("size") == remote.get("size"))}
    if ext == "html":
        result["cf_html_markers"] = len(CF.findall(a))
    return result

def schema(path):
    raw = path.read_bytes()
    url = json.loads(raw)["$id"]
    assert url == f"{BASE}/releases/{TARGET}/{path}"
    live, raw_live = fetch(url)
    return {"path": str(path), "tag_sha256": hashlib.sha256(raw).hexdigest(), "live": live,
            "byte_equal": live.get("http") == 200 and raw == raw_live}

def page(relative):
    live, body = fetch(f"{BASE}{relative}")
    return {**live, "badges": sorted(set(x.decode() for x in re.findall(rb'<span class="badge">(?:Protocol Specification &middot; )?(v1\.0\.0-draft\.\d+)</span>',body))),
            "cf_html_markers": len(CF.findall(body)),
            "adr_links": sorted(set(x.decode() for x in re.findall(rb'href="([^"]*ADR-\d{3}[^"]*)"', body)))}

def main():
    started = now()
    catalogue = api("releases?per_page=100")
    assert isinstance(catalogue, list), catalogue
    releases = {v["tag_name"]: v for v in catalogue}
    work = []
    for n in range(2,23):
        tag = f"v1.0.0-draft.{n}"
        assets = {a["name"]:a for a in releases.get(tag, {}).get("assets", [])}
        for ext in (["md"] if n==2 else ["md","html"]):
            work.append((tag,ext,assets.get(f"seallink-spec-{tag}.{ext}")))
    paths = sorted(Path("schemas").glob("*.schema.json")) + sorted(Path("conformance/schemas").glob("*.schema.json"))
    assert len(paths) == 17
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        archives = list(pool.map(archive,work))
        schemas = list(pool.map(schema,paths))
        pages = list(pool.map(page, ["/", "/decisions/"]))
    settings = {p: api(p) for p in ("immutable-releases","actions/permissions/workflow","actions/permissions",
                "rules/branches/main","environments/production","environments/production/deployment-branch-policies")}
    rulesets = api("rulesets")
    settings["rulesets"] = [api(f"rulesets/{r['id']}") for r in rulesets] if isinstance(rulesets,list) else rulesets
    runs = api("actions/runs?head_sha=" + COMMIT)
    print(json.dumps({"started":started, "finished":now(), "commit":COMMIT,
                      "target_release_api":{k:v for k,v in api(f"releases/tags/{TARGET}").items() if k in ("error","tag_name","immutable","published_at","html_url")},
                      "draft17_release_api":{k:v for k,v in api("releases/tags/v1.0.0-draft.17").items() if k in ("error","tag_name","immutable")},
                      "github_target_release_page": fetch(f"https://github.com/{REPO}/releases/tag/{TARGET}")[0],
                      "release_flags":{k:releases[k]["immutable"] for k in releases},
                      "workflow_runs":[{k:r[k] for k in ("name","event","status","conclusion","html_url","head_sha")} for r in runs["workflow_runs"]],
                      "archives":archives,"schemas":schemas,"pages":pages,"settings":settings},indent=2))

if __name__ == "__main__":
    main()
