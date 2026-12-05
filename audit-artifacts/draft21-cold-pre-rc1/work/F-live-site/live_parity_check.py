#!/usr/bin/env python3
"""Live site / GitHub release parity, injection, UA, subtree, header checks. Run: python -I live_parity_check.py"""
import hashlib, json, os, re, subprocess, sys, time, urllib.request, urllib.error
HERE = os.path.dirname(os.path.abspath(__file__))
DL = "/tmp/claude-1001/s/447856876254/scratchpad/dl-F"
REPO = "/home/agent/seallink-spec-d21-cold-66"
GH = "relux-works/seallink-spec"
SITE = "https://seallink.org"
CUR = "v1.0.0-draft.21"
CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
NREQ = 0
HOPS = []
def sha(b): return hashlib.sha256(b).hexdigest()
def fetch(url, ua=None, accept=None, timeout=60):
    """curl-based so default UA is curl's own; returns (status, headers dict, body)"""
    global NREQ; NREQ += 1; time.sleep(0.28)
    cmd = ["curl", "-s", "-L", "--max-redirs", "3", "-D", "-", "-o", "-", "--max-time", str(timeout), url]
    if ua: cmd[1:1] = ["-A", ua]
    if accept: cmd[1:1] = ["-H", "Accept: " + accept]
    out = subprocess.run(cmd, capture_output=True).stdout
    # split header blocks
    hdrs = {}; status = 0; rest = out; global HOPS; HOPS = []
    while rest.startswith(b"HTTP/"):
        i = rest.find(b"\r\n\r\n"); blk = rest[:i].decode("latin1"); rest = rest[i+4:]
        lines = blk.split("\r\n"); status = int(lines[0].split()[1])
        hdrs = {l.split(":",1)[0].lower(): l.split(":",1)[1].strip() for l in lines[1:] if ":" in l}
        HOPS.append((status, hdrs.get("location")))
    return status, hdrs, rest
def fetch_py(url, ua):
    """stdlib client for UA matrix"""
    global NREQ; NREQ += 1; time.sleep(0.28)
    req = urllib.request.Request(url, headers={"User-Agent": ua} if ua else {})
    try:
        r = urllib.request.urlopen(req, timeout=60); return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()
INJ = {"cf-analytics": rb"static\.cloudflareinsights\.com|cf-beacon|beacon\.min\.js",
       "email-obf": rb"/cdn-cgi/l/email-protection|__cf_email__|data-cfemail",
       "rocketloader": rb"rocket-loader|rocketloader|data-cf-settings|text/rocketscript",
       "cdn-cgi": rb"/cdn-cgi/"}
def inject_scan(b): return {k: len(re.findall(p, b, re.I)) for k, p in INJ.items()}
def gh_assets():
    p = os.path.join(DL, "assets.tsv")
    rows = [l.rstrip("\n").split("\t") for l in open(p)]
    d = {}
    for t, n, sz, dg in rows: d.setdefault(t, {})[n] = (int(sz), dg.replace("sha256:", ""))
    return d
def gh_download(tag, name):
    p = os.path.join(DL, "rel", tag); os.makedirs(p, exist_ok=True); f = os.path.join(p, name)
    if not os.path.exists(f):
        global NREQ; NREQ += 1; time.sleep(0.28)
        subprocess.run(["gh", "release", "download", tag, "-R", GH, "-p", name, "-D", p, "--clobber"], check=True, capture_output=True)
    return open(f, "rb").read()
def tagkey(t): return int(t.rsplit(".", 1)[1])
res = {"parity": {}, "injection": [], "ua": [], "subtree": [], "headers": []}
assets = gh_assets()
tags = sorted(set(assets) | {"v1.0.0-draft.17", CUR}, key=tagkey)
# ---- 1/2 parity
print("== PARITY ==")
live_cache = {}
for t in tags:
    rows = []
    names = sorted(assets.get(t, {}))
    if not names: names = [f"seallink-spec-{t}{e}" for e in (".md", ".md.sha256", ".html", ".html.sha256")]
    for n in names:
        gh = None
        if t in assets:
            gb = gh_download(t, n); gh = sha(gb)
            api_ok = (gh == assets[t][n][1])
        else: api_ok = None
        st, h, body = fetch(f"{SITE}/releases/{t}/{n}")
        lv = sha(body) if st == 200 else None
        live_cache[(t, n)] = (st, h, body); hops = [x for x in HOPS if x[0] in (301,302,307,308)]
        if gh is None: cls = "NO-GH-ASSET" if st == 200 else "BOTH-MISSING"
        elif st != 200: cls = f"MISSING-LIVE({st})"
        else: cls = "MATCH" if gh == lv else "MISMATCH"
        rows.append({"file": n, "gh_sha": gh, "gh_api_digest_ok": api_ok, "live_status": st, "live_sha": lv, "class": cls,
                     "live_size": len(body) if st == 200 else None, "redirects": hops})
    res["parity"][t] = rows
    c = {}
    for r in rows: c[r["class"]] = c.get(r["class"], 0) + 1
    print("   redirects:", sorted({str(r["redirects"]) for r in rows if r["redirects"]})[:1]); print(f"RESULT parity {t}: compared={len(rows)} {c}")
# bundle sha256 sidecar consistency (release asset <-> its own sidecar)
for t in assets:
    for n in assets[t]:
        if n.endswith(".sha256"):
            side = open(os.path.join(DL, "rel", t, n), "rb").read().decode().split()[0]
            tgt = os.path.join(DL, "rel", t, n[:-7])
            if os.path.exists(tgt):
                ok = side == sha(open(tgt, "rb").read())
                print(f"RESULT sidecar {t} {n}: {'OK' if ok else 'MISMATCH'}")
                res.setdefault("sidecar", []).append({"tag": t, "file": n, "ok": ok})
# ---- 3 injection
print("== INJECTION ==")
urls = ["/", f"/releases/{CUR}/", "/releases/v1.0.0-draft.20/seallink-spec-v1.0.0-draft.20.html",
        "/releases/v1.0.0-draft.20/seallink-spec-v1.0.0-draft.20.md",
        "/releases/v1.0.0-draft.19/seallink-spec-v1.0.0-draft.19.html", "/releases/v1.0.0-draft.10/seallink-spec-v1.0.0-draft.10.html",
        "/releases/v1.0.0-draft.3/seallink-spec-v1.0.0-draft.3.html", "/releases/v1.0.0-draft.20/", "/decisions/"]
for u in urls:
    for label, ua, acc in (("curl-default", None, None), ("chrome", CHROME, "text/html")):
        st, h, b = fetch(SITE + u, ua, acc); hp = [x for x in HOPS if x[0] in (301,302,307,308)]
        rel = None
        m = re.match(r"/releases/(v[^/]+)/(seallink-spec-[^/]+\.(md|html))$", u)
        if m and st == 200 and (m.group(1), m.group(2)) in live_cache and live_cache[(m.group(1), m.group(2))][0] == 200:
            ref = live_cache[(m.group(1), m.group(2))][2]; rel = "identical-to-default-fetch" if ref == b else "DIFFERS"
            if m.group(1) in assets and m.group(2) in assets[m.group(1)]:
                rel = "identical-to-GH-asset" if sha(b) == assets[m.group(1)][m.group(2)][1] else "DIFFERS-FROM-GH-ASSET"
        sc = inject_scan(b)
        res["injection"].append({"url": u, "ua": label, "status": st, "len": len(b), "sha": sha(b), "scan": sc, "vs_release": rel, "redirects": hp,
                                 "content_type": h.get("content-type")})
        print(f"RESULT inject {u} [{label}] status={st} len={len(b)} hits={ {k:v for k,v in sc.items() if v} or 0 } vs_release={rel} redirects={hp}")
# any hit across all parity bodies
tot = {k: 0 for k in INJ}
for (t, n), (st, h, b) in live_cache.items():
    if st == 200:
        for k, v in inject_scan(b).items(): tot[k] += v
print("RESULT inject-all-parity-bodies:", tot)
res["inject_all_bodies"] = tot
# ---- 4 UA matrix
print("== UA ==")
tgt = f"{SITE}/releases/v1.0.0-draft.20/seallink-spec-v1.0.0-draft.20.md.sha256"
for name, ua, mode in [("curl-default", None, "curl"), ("python-requests/2.32.3", "python-requests/2.32.3", "curl"),
                       ("Go-http-client/1.1", "Go-http-client/1.1", "curl"), ("reqwest/0.12.9", "reqwest/0.12.9", "curl"),
                       ("curl/8.5.0", "curl/8.5.0", "curl"), ("Python-urllib/3.12", "Python-urllib/3.12", "urllib"),
                       ("urllib-default(Python-urllib/3.14)", None, "urllib")]:
    st, h, b = fetch(tgt, ua) if mode == "curl" else fetch_py(tgt, ua)
    r = {"ua": name, "status": st, "body": b[:120].decode("latin1"), "server": h.get("server"), "cf-ray": h.get("cf-ray"), "cf-mitigated": h.get("cf-mitigated")}
    res["ua"].append(r); print("RESULT ua", json.dumps(r))
# ---- 5 subtrees
print("== SUBTREES ==")
def gitshow(tag, path):
    p = subprocess.run(["git", "-C", REPO, "show", f"{tag}:{path}"], capture_output=True); return p.stdout if p.returncode == 0 else None
for tag, gtag in ((CUR, "bd4e015"), ("v1.0.0-draft.20", "v1.0.0-draft.20")):
    base = f"/releases/{tag}/"
    st, _, idx = fetch(SITE + base + "schemas/")
    idx2 = fetch(SITE + base)[2]
    print(f"RESULT subtree {tag} schemas-index status={st}")
    files = sorted(set(re.findall(rb'href="(/releases/[^"]+/(?:schemas|registry)/[^"]+\.json)"', idx + idx2)))
    files = sorted({f.decode() for f in files if f.decode().startswith(base)})
    if not files:
        files = [base + "schemas/" + n for n in ("common.schema.json",)]
    cnt = {"match": 0, "mismatch": 0, "missing_live": 0, "missing_git": 0}
    for f in files:
        rel = f[len(base):]
        gb = gitshow(gtag, rel); st, _, lb = fetch(SITE + f)
        if st != 200: k = "missing_live"
        elif gb is None: k = "missing_git"
        else: k = "match" if gb == lb else "mismatch"
        cnt[k] += 1; res["subtree"].append({"tag": tag, "path": rel, "status": st, "class": k})
        if k in ("mismatch", "missing_git"): print("  ", k, rel)
    # git side: files absent from live
    gl = subprocess.run(["git", "-C", REPO, "ls-tree", "-r", "--name-only", gtag, "schemas/", "registry/"], capture_output=True, text=True).stdout.split()
    live_rel = {x["path"] for x in res["subtree"] if x["tag"] == tag}
    miss = [g for g in gl if g.endswith(".json") and g not in live_rel]
    print(f"RESULT subtree {tag} files={len(files)} {cnt} git-json-not-linked={len(miss)}")
    # decisions md
    for dp in ("decisions/README.md", "decisions/ADR-002.md"):
        st = fetch(SITE + base + dp)[0]; print(f"RESULT subtree {tag} {dp} live-status={st}")
st = fetch(SITE + "/decisions/")[0]; print("RESULT /decisions/ index status", st)
# ---- 6 headers
print("== HEADERS ==")
for u in ["/", "/releases/", "/decisions/", "/robots.txt", "/releases/v1.0.0-draft.20/",
          "/releases/v1.0.0-draft.20/seallink-spec-v1.0.0-draft.20.md", "/releases/v1.0.0-draft.20/seallink-spec-v1.0.0-draft.20.html",
          "/releases/v1.0.0-draft.20/seallink-spec-v1.0.0-draft.20.md.sha256", "/releases/v1.0.0-draft.20/schemas/common.schema.json",
          "/releases/v1.0.0-draft.20/vectors/constraints-and-schemas.json", "/releases/v1.0.0-draft.3/seallink-spec-v1.0.0-draft.3.html"]:
    st, h, b = fetch(SITE + u)
    r = {"url": u, "status": st, **{k: h.get(k) for k in ("content-type", "cache-control", "etag", "content-security-policy", "strict-transport-security", "x-content-type-options", "referrer-policy", "access-control-allow-origin", "location", "content-disposition")}}
    res["headers"].append(r)
    print("RESULT hdr", u, st, "ct=", r["content-type"], "etag=", r["etag"], "hsts=", r["strict-transport-security"], "xcto=", r["x-content-type-options"], "csp=", bool(r["content-security-policy"]))
res["requests"] = NREQ
json.dump(res, open(os.path.join(HERE, "live_evidence.json"), "w"), indent=1)
print("requests:", NREQ)
