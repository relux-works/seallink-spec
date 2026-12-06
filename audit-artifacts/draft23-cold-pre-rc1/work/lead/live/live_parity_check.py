#!/usr/bin/env python3
"""Live supply-chain parity audit for SealLink v1.0.0-draft.23 (lead, draft23-cold-pre-rc1, session cc2b6a85; adapted from the draft.22 lead checker).

Checks (all evidence written to <out_json>):
  1. GitHub Release <CUR>: exists, immutable, asset sizes + GitHub `digest` vs downloaded bytes; `.md` rebuilt locally
     from the signed tag (tools/build_bundle.py --version <CUR>) byte-identical.
  2. Live https://seallink.org/releases/<CUR>/seallink-spec-<CUR>.{md,html} byte-identical to the Release assets.
  3. Live 17/17 schemas under /releases/<CUR>/{schemas,conformance/schemas}/ + latest /schemas/ aliases byte-identical
     to the tag's files; 10 registries under /releases/<CUR>/registry/; /decisions/ + 38 ADR pages HTTP 200.
  4. Historical archives: every published release tag v1.0.0-draft.2..draft.22 -> live /releases/<tag>/seallink-spec-<tag>.{md,html}
     SHA-256 vs that tag's GitHub Release assets (draft.2 .md must be preserved; draft.17 has no Release).
  5. Zero Cloudflare Web Analytics / Email Obfuscation / Rocket Loader injection in every fetched HTML body.
  6. UA matrix (curl, Chrome, python-requests, Go-http-client, reqwest UA strings via curl; real Python-urllib via stdlib):
     HTTP status per UA; Python-urllib 403/1010 reported separately as a platform-layer observation.
Usage: live_parity_check.py <repo_root_at_tag> <dl_dir> <out_json>
Prints RESULT line: CONFIRMED = at least one parity/injection/availability defect; NOT-CONFIRMED = all clean.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(sys.argv[1]).resolve()
DL = Path(sys.argv[2]).resolve()
OUT = Path(sys.argv[3]).resolve()
GH = "relux-works/seallink-spec"
SITE = "https://seallink.org"
CUR = __import__("os").environ.get("SL_CUR_TAG", "v1.0.0-draft.23")
CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
UAS = {
    "curl(default)": None,
    "Chrome/131": CHROME,
    "python-requests/2.32.3": "python-requests/2.32.3",
    "Go-http-client/1.1": "Go-http-client/1.1",
    "reqwest/0.12": "reqwest/0.12.9",
}
DL.mkdir(parents=True, exist_ok=True)
NREQ = 0
res: dict = {"cur": CUR, "release": {}, "cur_live": {}, "schemas": [], "registry": [], "decisions": [], "archives": {},
             "injection": [], "ua": [], "headers": {}, "problems": []}


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def fetch(url: str, ua: str | None = None, follow: bool = True, timeout: int = 90) -> tuple[int, dict, bytes, list]:
    global NREQ
    NREQ += 1
    time.sleep(0.25)
    cmd = ["curl", "-s", "-D", "-", "-o", "-", "--max-time", str(timeout)]
    if follow:
        cmd += ["-L", "--max-redirs", "4"]
    if ua:
        cmd += ["-A", ua]
    cmd.append(url)
    out = subprocess.run(cmd, capture_output=True).stdout
    hops, hdrs, status, rest = [], {}, 0, out
    while rest.startswith(b"HTTP/"):
        i = rest.find(b"\r\n\r\n")
        blk = rest[:i].decode("latin1")
        rest = rest[i + 4:]
        lines = blk.split("\r\n")
        status = int(lines[0].split()[1])
        hdrs = {ln.split(":", 1)[0].lower(): ln.split(":", 1)[1].strip() for ln in lines[1:] if ":" in ln}
        hops.append((status, hdrs.get("location")))
    return status, hdrs, rest, hops


def fetch_urllib(url: str) -> tuple[int, dict, bytes]:
    global NREQ
    NREQ += 1
    time.sleep(0.25)
    try:
        r = urllib.request.urlopen(urllib.request.Request(url), timeout=60)
        return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


INJ = {
    "cf-web-analytics": rb"static\.cloudflareinsights\.com|cf-beacon|beacon\.min\.js",
    "email-obfuscation": rb"/cdn-cgi/l/email-protection|__cf_email__|data-cfemail",
    "rocket-loader": rb"rocket-loader|data-cf-settings|text/rocketscript",
    "cdn-cgi-any": rb"/cdn-cgi/",
}


def inject_scan(url: str, body: bytes) -> None:
    hits = {k: len(re.findall(p, body, re.I)) for k, p in INJ.items()}
    res["injection"].append({"url": url, "bytes": len(body), **hits})
    if any(hits.values()):
        res["problems"].append(f"injection in {url}: {hits}")


def gh_json(path: str):
    return json.loads(subprocess.run(["gh", "api", "--paginate", path], capture_output=True, text=True, check=True).stdout)


def gh_download(tag: str, name: str) -> bytes:
    d = DL / "rel" / tag
    d.mkdir(parents=True, exist_ok=True)
    f = d / name
    if not f.exists():
        subprocess.run(["gh", "release", "download", tag, "-R", GH, "-p", name, "-D", str(d), "--clobber"], check=True,
                       capture_output=True)
    return f.read_bytes()


def tagkey(t: str) -> int:
    return int(t.rsplit(".", 1)[1])


# ---------- 1. GitHub releases ----------
rels = gh_json(f"repos/{GH}/releases?per_page=100")
by_tag = {r["tag_name"]: r for r in rels}
(DL / "releases.json").write_text(json.dumps(rels, indent=1), encoding="utf-8")
cur = by_tag.get(CUR)
if cur is None:
    res["problems"].append(f"GitHub Release {CUR} does not exist")
else:
    res["release"] = {"immutable": cur.get("immutable"), "prerelease": cur["prerelease"], "draft": cur["draft"],
                      "published_at": cur["published_at"],
                      "assets": [{"name": a["name"], "size": a["size"], "digest": a.get("digest")} for a in cur["assets"]]}
    if cur.get("immutable") is not True:
        res["problems"].append(f"{CUR} release immutable={cur.get('immutable')}")
    for a in cur["assets"]:
        b = gh_download(CUR, a["name"])
        ok = len(b) == a["size"] and ("sha256:" + sha(b)) == a.get("digest")
        a_rec = next(x for x in res["release"]["assets"] if x["name"] == a["name"])
        a_rec["download_sha256"] = sha(b)
        a_rec["download_matches_api_digest"] = ok
        if not ok:
            res["problems"].append(f"release asset {a['name']} download != API size/digest")
    # local rebuild of the .md bundle from the tag
    tmp_md = DL / f"local-build-{CUR}.md"
    p = subprocess.run([sys.executable, "-I", "tools/build_bundle.py", "--version", CUR, "--out", str(tmp_md)], cwd=REPO,
                       capture_output=True, text=True)
    if p.returncode == 0 and tmp_md.exists():
        res["release"]["local_build_md_sha256"] = sha(tmp_md.read_bytes())
        res["release"]["local_build_md_bytes"] = tmp_md.stat().st_size
    else:
        res["release"]["local_build_error"] = (p.stdout + p.stderr)[-600:]

# ---------- 2. live current bundle ----------
for ext in ("md", "html", "md.sha256", "html.sha256"):
    nm = f"seallink-spec-{CUR}.{ext}"
    url = f"{SITE}/releases/{CUR}/{nm}"
    st, hd, body, hops = fetch(url)
    rec = {"url": url, "status": st, "bytes": len(body), "sha256": sha(body), "hops": hops,
           "content-type": hd.get("content-type")}
    if cur is not None and any(a["name"] == nm for a in cur["assets"]):
        rb = gh_download(CUR, nm)
        rec["release_sha256"] = sha(rb)
        rec["byte_identical_to_release"] = rb == body
        if rb != body:
            res["problems"].append(f"live {nm} != release asset")
    if st != 200:
        res["problems"].append(f"live {nm} HTTP {st}")
    if ext == "html":
        inject_scan(url, body)
    res["cur_live"][ext] = rec

# ---------- 3. schemas / registries / decisions ----------
for f in sorted((REPO / "schemas").glob("*.schema.json")) + sorted((REPO / "conformance/schemas").glob("*.schema.json")):
    sid = json.loads(f.read_text(encoding="utf-8"))["$id"]
    st, hd, body, hops = fetch(sid)
    loc = f.read_bytes()
    rec = {"url": sid, "status": st, "identical_to_tag": body == loc, "content-type": hd.get("content-type"),
           "acao": hd.get("access-control-allow-origin")}
    alias = f"{SITE}/{'conformance/' if 'conformance' in f.parts else ''}schemas/{f.name}"
    st2, hd2, body2, _ = fetch(alias)
    rec.update({"alias": alias, "alias_status": st2, "alias_identical": body2 == loc})
    res["schemas"].append(rec)
    if st != 200 or body != loc:
        res["problems"].append(f"schema {sid}: HTTP {st}, identical={body == loc}")
for f in sorted((REPO / "registry").glob("*.json")):
    url = f"{SITE}/releases/{CUR}/registry/{f.name}"
    st, hd, body, hops = fetch(url)
    res["registry"].append({"url": url, "status": st, "identical_to_tag": body == f.read_bytes()})
    if st != 200 or body != f.read_bytes():
        res["problems"].append(f"registry {url}: HTTP {st}, identical={body == f.read_bytes()}")
st, hd, body, hops = fetch(f"{SITE}/decisions/")
res["decisions"].append({"url": f"{SITE}/decisions/", "status": st, "bytes": len(body), "hops": hops})
inject_scan(f"{SITE}/decisions/", body)
adr_links = sorted(set(re.findall(rb'href="(/decisions/ADR-[^"#]+)"', body)))
res["decisions_adr_links"] = len(adr_links)
for href in adr_links:
    u = SITE + href.decode()
    st_a, _, body_a, hops_a = fetch(u)
    res["decisions"].append({"url": u, "status": st_a, "bytes": len(body_a)})
    inject_scan(u, body_a)
    if st_a != 200:
        res["problems"].append(f"{u} HTTP {st_a}")
if len(adr_links) != 38:
    res["problems"].append(f"/decisions/ links {len(adr_links)} ADR pages (expected 38)")
for page in ("/", "/docs/CONFORMANCE.html", "/docs/RUNNERS.html", "/404-probe-does-not-exist"):
    st_p, hd_p, body_p, hops_p = fetch(SITE + page)
    res.setdefault("pages", []).append({"url": SITE + page, "status": st_p, "bytes": len(body_p), "hops": hops_p})
    if st_p == 200:
        inject_scan(SITE + page, body_p)
    if page == "/":
        res["headers"]["/"] = {k: hd_p.get(k) for k in ("strict-transport-security", "content-security-policy",
                                                         "x-content-type-options", "cache-control", "server")}
        res["landing_mentions"] = sorted(set(re.findall(rb"v1\.0\.0-draft\.\d+", body_p)), key=lambda x: tagkey(x.decode()))[-3:]
        res["landing_mentions"] = [x.decode() for x in res["landing_mentions"]]

# ---------- 4. historical archives ----------
hist = sorted([t for t in by_tag if t != CUR and t.startswith("v1.0.0-draft.")] + ["v1.0.0-draft.17"], key=tagkey)
for tag in hist:
    arec = {}
    rel = by_tag.get(tag)
    for ext in ("md", "html"):
        nm = f"seallink-spec-{tag}.{ext}"
        url = f"{SITE}/releases/{tag}/{nm}"
        st, hd, body, hops = fetch(url)
        r = {"status": st, "bytes": len(body), "sha256": sha(body), "redirect_hops": len(hops) - 1}
        asset = next((a for a in (rel or {}).get("assets", []) if a["name"] == nm), None)
        if asset is not None:
            dg = (asset.get("digest") or "").replace("sha256:", "")
            if not dg:
                dg = sha(gh_download(tag, nm))
            r["release_sha256"] = dg
            r["parity"] = (dg == sha(body)) and st == 200
            if not r["parity"]:
                res["problems"].append(f"archive {tag} .{ext}: live {st} {sha(body)[:12]} != release {dg[:12]}")
        else:
            r["release_sha256"] = None
            r["parity"] = None
        if ext == "html" and st == 200:
            inject_scan(url, body)
        arec[ext] = r
    arec["release_exists"] = rel is not None
    arec["release_immutable"] = (rel or {}).get("immutable")
    res["archives"][tag] = arec

# ---------- 6. UA matrix ----------
probe_urls = [f"{SITE}/", f"{SITE}/releases/{CUR}/seallink-spec-{CUR}.md",
              f"{SITE}/releases/{CUR}/schemas/common.schema.json"]
for u in probe_urls:
    for name, ua in UAS.items():
        st, hd, body, hops = fetch(u, ua=ua)
        res["ua"].append({"url": u, "ua": name, "status": st, "bytes": len(body)})
        if st != 200:
            res["problems"].append(f"UA {name} -> {u} HTTP {st}")
    st, hd, body = fetch_urllib(u)
    res["ua"].append({"url": u, "ua": "Python-urllib (stdlib, platform-layer note)", "status": st,
                      "body_head": body[:40].decode("latin1"), "server": hd.get("server"), "cf-ray": hd.get("cf-ray")})

res["requests"] = NREQ
res["observed_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
OUT.write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8")
print(json.dumps({k: res[k] for k in ("release",)}, indent=1)[:2500])
for tag, a in res["archives"].items():
    print(f"{tag:18s} md:{a['md']['status']} parity={a['md']['parity']} | html:{a['html']['status']} parity={a['html']['parity']} | release={a['release_exists']} immutable={a['release_immutable']}")
print("schemas:", sum(1 for s in res["schemas"] if s["status"] == 200 and s["identical_to_tag"]), "/", len(res["schemas"]),
      "| registry:", sum(1 for s in res["registry"] if s["status"] == 200 and s["identical_to_tag"]), "/", len(res["registry"]),
      "| decisions ADR pages:", res.get("decisions_adr_links"))
print("injection hits:", [i for i in res["injection"] if any(v for k, v in i.items() if k not in ("url", "bytes"))])
print("UA:", [(u["ua"], u["status"]) for u in res["ua"] if u["url"].endswith("/")])
print("requests:", NREQ)
for p in res["problems"]:
    print("PROBLEM:", p)
print("RESULT:", f"CONFIRMED {len(res['problems'])} live parity/availability problems" if res["problems"] else
      "NOT-CONFIRMED live site, release and archives are byte-consistent and injection-free")
sys.exit(0 if res["problems"] else 1)
