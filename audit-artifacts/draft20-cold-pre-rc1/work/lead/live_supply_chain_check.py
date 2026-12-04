#!/usr/bin/env python3
"""Live supply-chain check: seallink.org vs GitHub Release assets vs the signed tag.

Usage:
    python3 live_supply_chain_check.py [--repo PATH] [--out DIR] [--tags-all]

What it does (network: seallink.org + github.com, anonymous, generic client names only):
  1. For the current tag (v1.0.0-draft.20) and the previous one (v1.0.0-draft.19) download the release bundle
     `.md` / `.html` from the GitHub Release (public asset URL) and from seallink.org, each with BOTH `curl`
     and Python `urllib`, and compare SHA-256 (also against the `.sha256` assets and GitHub's own asset digests,
     when `gh` is available).
  2. Checks the literal `.html` URL without following redirects (what `curl -O` does).
  3. With --tags-all: repeats the `.md` / `.html` archive comparison for every GitHub release (archive immutability).
  4. Fetches every schema `$id` URL of the tag (15 + chainview) and compares bytes with `git show <tag>:<path>`;
     same for the previous tag (archive immutability of schema endpoints).
  5. Checks https://seallink.org/decisions/ for the version string and the ADR-021 link, and resolves the link.

Prints a table and ends with `LIVE-CHECK: n OK, m DEVIATION` (exit 0 when no deviation, 1 otherwise).
Every fetched body is kept under --out for later inspection.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

SITE = "https://seallink.org"
GH = "https://github.com/relux-works/seallink-spec"
TAG = "v1.0.0-draft.20"
PREV = "v1.0.0-draft.19"
PREV_MD_SHA = "fbd4d8a018cae8069f424a44129866ed76628060569207e076be37b3e75a4aed"  # stated in the audit brief
UA_URLLIB = "conformance-audit-urllib/1.0"


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found; pass --repo")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def curl(url: str, out: Path, follow: bool) -> dict:
    hdr = out.with_suffix(out.suffix + ".hdr")
    cmd = ["curl", "-sS", "--max-time", "120", "-o", str(out), "-D", str(hdr),
           "-w", "%{http_code}\t%{num_redirects}\t%{url_effective}\t%{content_type}"]
    if follow:
        cmd.append("-L")
    cmd.append(url)
    cp = subprocess.run(cmd, capture_output=True, text=True)
    code, nred, eff, ctype = (cp.stdout.split("\t") + ["", "", "", ""])[:4]
    body = out.read_bytes() if out.is_file() else b""
    heads = {}
    if hdr.is_file():
        for ln in hdr.read_text(errors="replace").splitlines():
            if ":" in ln and not ln.startswith("HTTP/"):
                k, v = ln.split(":", 1)
                heads[k.strip().lower()] = v.strip()  # last response wins
    return {"tool": "curl -L" if follow else "curl", "status": code, "redirects": nred, "final_url": eff,
            "content_type": ctype, "sha256": sha(body), "size": len(body), "headers": heads, "err": cp.stderr.strip()}


class _Rec(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.chain = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append((code, newurl))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def py(url: str, out: Path, ua: str | None = UA_URLLIB) -> dict:
    rec = _Rec()
    opener = urllib.request.build_opener(rec)
    req = urllib.request.Request(url, headers=({"User-Agent": ua} if ua else {}))
    try:
        with opener.open(req, timeout=120) as r:
            body = r.read()
            status, heads, eff = r.status, {k.lower(): v for k, v in r.headers.items()}, r.geturl()
    except urllib.error.HTTPError as e:
        body, status, heads, eff = e.read(), e.code, {k.lower(): v for k, v in e.headers.items()}, url
    except Exception as e:  # noqa: BLE001
        return {"tool": "urllib", "status": f"ERR {type(e).__name__}: {e}", "redirects": len(rec.chain), "final_url": url,
                "content_type": "", "sha256": sha(b""), "size": 0, "headers": {}, "err": str(e)}
    out.write_bytes(body)
    return {"tool": "urllib" if ua else "urllib(default UA)", "status": str(status), "redirects": str(len(rec.chain)),
            "final_url": eff, "content_type": heads.get("content-type", ""), "sha256": sha(body), "size": len(body),
            "headers": heads, "err": ""}


class Report:
    def __init__(self):
        self.ok = 0
        self.dev = 0
        self.lines: list[str] = []

    def row(self, good: bool, what: str, detail: str = ""):
        self.ok += good
        self.dev += (not good)
        ln = f"{'OK       ' if good else 'DEVIATION'} {what}" + (f"  [{detail}]" if detail else "")
        self.lines.append(ln)
        print(ln, flush=True)

    def note(self, s: str):
        self.lines.append(s)
        print(s, flush=True)


def git_show(repo: Path, tag: str, path: str) -> bytes | None:
    cp = subprocess.run(["git", "-C", str(repo), "show", f"{tag}:{path}"], capture_output=True)
    return cp.stdout if cp.returncode == 0 else None


def gh_digests(tag: str) -> dict:
    try:
        cp = subprocess.run(["gh", "release", "view", tag, "--repo", "relux-works/seallink-spec", "--json", "assets"],
                            capture_output=True, text=True, timeout=60)
        return {a["name"]: (a.get("digest") or "").removeprefix("sha256:") for a in json.loads(cp.stdout)["assets"]}
    except Exception:  # noqa: BLE001
        return {}


def bundle_check(rep: Report, out: Path, tag: str, exts=("md", "html"), expect_md: str | None = None, verbose=True):
    digs = gh_digests(tag)
    for ext in exts:
        name = f"seallink-spec-{tag}.{ext}"
        gh_url = f"{GH}/releases/download/{tag}/{name}"
        site_url = f"{SITE}/releases/{tag}/{name}"
        g_c = curl(gh_url, out / f"gh_curl__{name}", True)
        g_p = py(gh_url, out / f"gh_py__{name}")
        s_c0 = curl(site_url, out / f"site_curl_nofollow__{name}", False)
        s_c = curl(site_url, out / f"site_curl__{name}", True)
        s_p = py(site_url, out / f"site_py__{name}")
        s_pd = py(site_url, out / f"site_pydef__{name}", ua=None)
        sha_asset = curl(gh_url + ".sha256", out / f"gh_curl__{name}.sha256", True)
        declared = (out / f"gh_curl__{name}.sha256").read_text(errors="replace").split()[0] if sha_asset["status"] == "200" else ""
        if verbose:
            rep.note(f"--- {tag} .{ext}: GitHub asset sha256 curl={g_c['sha256'][:16]} urllib={g_p['sha256'][:16]} size={g_c['size']}"
                     f" | .sha256 asset={declared[:16]} | gh API digest={digs.get(name, '')[:16]}")
            rep.note(f"    site: curl(no -L) HTTP {s_c0['status']} size={s_c0['size']} location={s_c0['headers'].get('location', '-')}"
                     f" cache-control={s_c0['headers'].get('cache-control', '-')}")
            rep.note(f"    site: curl -L HTTP {s_c['status']} redirects={s_c['redirects']} final={s_c['final_url']} type={s_c['content_type']}"
                     f" sha256={s_c['sha256'][:16]} size={s_c['size']}")
            rep.note(f"    site: urllib HTTP {s_p['status']} redirects={s_p['redirects']} sha256={s_p['sha256'][:16]} size={s_p['size']}"
                     f" | urllib default UA HTTP {s_pd['status']} sha256={s_pd['sha256'][:16]}")
        rep.row(g_c["status"] == "200" and g_c["sha256"] == g_p["sha256"], f"{tag} .{ext}: GitHub asset identical via curl and urllib", g_c["sha256"])
        if declared:
            rep.row(declared == g_c["sha256"], f"{tag} .{ext}: GitHub asset matches its published .sha256 asset")
        if digs.get(name):
            rep.row(digs[name] == g_c["sha256"], f"{tag} .{ext}: GitHub asset matches GitHub API digest")
        if expect_md and ext == "md":
            rep.row(g_c["sha256"] == expect_md, f"{tag} .md: GitHub asset equals the SHA-256 stated in the brief ({expect_md[:16]}…)")
            rep.row(s_c["sha256"] == expect_md, f"{tag} .md: seallink.org copy equals the SHA-256 stated in the brief")
        rep.row(s_c0["status"] == "200", f"{tag} .{ext}: seallink.org literal URL answers HTTP 200 without following redirects",
                f"HTTP {s_c0['status']} -> {s_c0['headers'].get('location', '')}" if s_c0["status"] != "200" else "")
        rep.row(s_c["status"] == "200" and s_c["sha256"] == g_c["sha256"], f"{tag} .{ext}: seallink.org (curl -L) byte-identical to GitHub asset",
                f"site={s_c['sha256'][:16]} gh={g_c['sha256'][:16]} sizes {s_c['size']}/{g_c['size']}")
        rep.row(s_p["status"] == "200" and s_p["sha256"] == g_c["sha256"], f"{tag} .{ext}: seallink.org (urllib) byte-identical to GitHub asset",
                f"site={s_p['sha256'][:16]} gh={g_c['sha256'][:16]} sizes {s_p['size']}/{g_c['size']}")
        rep.row(s_pd["status"] == "200" and s_pd["sha256"] == g_c["sha256"], f"{tag} .{ext}: seallink.org (urllib, default Python UA) byte-identical to GitHub asset",
                f"HTTP {s_pd['status']} site={s_pd['sha256'][:16]}")
        if ext == "html" and s_c["status"] == "200" and s_c["sha256"] != g_c["sha256"]:
            a, b = (out / f"site_curl__{name}").read_bytes(), (out / f"gh_curl__{name}").read_bytes()
            i = next((k for k in range(min(len(a), len(b))) if a[k] != b[k]), min(len(a), len(b)))
            rep.note(f"    first differing byte at offset {i}: site …{a[max(0, i - 60):i + 200]!r}")
            rep.note(f"                                         gh   …{b[max(0, i - 60):i + 200]!r}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    ap.add_argument("--out", default="")
    ap.add_argument("--tags-all", action="store_true")
    ap.add_argument("--ua-matrix", action="store_true")
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(Path(__file__).resolve().parent)
    out = Path(a.out or (Path(os.environ.get("TMPDIR", "/tmp")) / "seallink-live-check")).resolve()
    out.mkdir(parents=True, exist_ok=True)
    rep = Report()
    now = subprocess.run(["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"], capture_output=True, text=True).stdout.strip()
    rep.note(f"# live supply-chain check at {now}; repo={repo.name}; bodies -> {out}")

    rep.note("\n## 1. Release bundles: seallink.org vs GitHub Release")
    bundle_check(rep, out, TAG)
    bundle_check(rep, out, PREV, expect_md=PREV_MD_SHA)

    rep.note("\n## 2. Schema $id endpoints vs the signed tag")
    for tag in (TAG, PREV):
        names = subprocess.run(["git", "-C", str(repo), "ls-tree", "--name-only", f"{tag}:schemas"], capture_output=True, text=True).stdout.split()
        paths = [f"schemas/{n}" for n in names if n.endswith(".schema.json")] + ["conformance/schemas/chainview.schema.json"]
        bad = []
        for pth in paths:
            want = git_show(repo, tag, pth)
            url = f"{SITE}/releases/{tag}/{pth}"
            got = curl(url, out / f"schema__{tag}__{pth.replace('/', '__')}", False)
            body = (out / f"schema__{tag}__{pth.replace('/', '__')}").read_bytes()
            idok = False
            try:
                idok = json.loads(body).get("$id") == url
            except Exception:  # noqa: BLE001
                pass
            jsonct = "json" in got["content_type"]
            if not (got["status"] == "200" and want is not None and body == want and idok and jsonct):
                bad.append(f"{pth}: HTTP {got['status']} type={got['content_type']} same_bytes={body == want} id_ok={idok}")
            if pth.endswith("chainview.schema.json") and tag == TAG:
                rep.note(f"    chainview: HTTP {got['status']} content-type={got['content_type']} nosniff={got['headers'].get('x-content-type-options', '-')}"
                         f" cors={got['headers'].get('access-control-allow-origin', '-')} cache-control={got['headers'].get('cache-control', '-')} sha256={got['sha256']}")
                g2 = py(url, out / "schema_py_chainview.json")
                rep.row(g2["status"] == "200" and g2["sha256"] == got["sha256"], "chainview.schema.json identical via urllib")
        rep.row(not bad, f"{tag}: all {len(paths)} schema endpoints HTTP 200, JSON content-type, byte-identical to the tag, $id == URL", "; ".join(bad)[:600])

    rep.note("\n## 3. /decisions/ index")
    d = curl(f"{SITE}/decisions/", out / "decisions_index.html", True)
    html = (out / "decisions_index.html").read_text(errors="replace")
    rep.row(d["status"] == "200" and "1.0.0-draft.20" in html, "seallink.org/decisions/ renders 1.0.0-draft.20", f"HTTP {d['status']}")
    link = "ADR-021-self-describing-0x13-and-0x0c-recovery.html"
    rep.row(link in html, f"seallink.org/decisions/ links {link}")
    rep.row("ADR-021-80-byte" not in html, "seallink.org/decisions/ no longer links the renamed draft.19 ADR-021 file")
    l0 = curl(f"{SITE}/decisions/{link}", out / "adr021_nofollow.html", False)
    l1 = curl(f"{SITE}/decisions/{link}", out / "adr021.html", True)
    adr = (out / "adr021.html").read_text(errors="replace")
    rep.note(f"    ADR-021 link: no-follow HTTP {l0['status']} location={l0['headers'].get('location', '-')}; -L HTTP {l1['status']} size={l1['size']}")
    rep.row(l1["status"] == "200" and "78" in adr and "0x0c" in adr, "ADR-021 page resolves (following redirects) and describes the 78-byte 0x0c")
    idx = curl(f"{SITE}/", out / "index.html", True)
    rep.row(idx["status"] == "200" and "draft.20" in (out / "index.html").read_text(errors="replace"), "seallink.org/ front page shows draft.20",
            f"cache-control={idx['headers'].get('cache-control', '-')}")

    if a.tags_all:
        rep.note("\n## 4. Archive immutability for every GitHub release (.md and .html vs seallink.org)")
        cp = subprocess.run(["gh", "api", "repos/relux-works/seallink-spec/releases", "--paginate", "--jq", ".[].tag_name"], capture_output=True, text=True)
        tags = [t for t in cp.stdout.split() if t not in (TAG, PREV)]
        for t in sorted(tags, key=lambda s: int(s.rsplit(".", 1)[1])):
            digs = gh_digests(t)
            for ext in ("md", "html"):
                name = f"seallink-spec-{t}.{ext}"
                if name not in digs:
                    rep.note(f"    {t} .{ext}: no GitHub asset (skipped)")
                    continue
                s = curl(f"{SITE}/releases/{t}/{name}", out / f"arch__{name}", True)
                rep.row(s["status"] == "200" and s["sha256"] == digs[name], f"{t} .{ext}: seallink.org archive byte-identical to GitHub asset",
                        f"HTTP {s['status']} site={s['sha256'][:16]} gh={digs[name][:16]}")

    if a.ua_matrix:
        rep.note("\n## 5. Client User-Agent matrix on a canonical schema $id URL (same URL, same instant)")
        url = f"{SITE}/releases/{TAG}/schemas/common.schema.json"
        blocked = []
        for ua in ("Python-urllib/3.12", "Python-urllib/3.14", "python-requests/2.32.3", "Go-http-client/2.0", "reqwest/0.12", "Wget/1.24.5",
                   "curl/8.18.0", "node", "axios/1.7.2", "Java/21.0.1", "okhttp/4.12.0", "Mozilla/5.0 (X11; Linux x86_64)"):
            cp = subprocess.run(["curl", "-sS", "--max-time", "60", "-o", str(out / "ua_body"), "-A", ua, "-w", "%{http_code}\t%{content_type}", url],
                                capture_output=True, text=True)
            code, ctype = (cp.stdout.split("\t") + [""])[:2]
            body = (out / "ua_body").read_bytes()[:60]
            rep.note(f"    {ua:34s} HTTP {code} {ctype}" + (f"  body={body!r}" if code != "200" else ""))
            if code != "200":
                blocked.append(ua)
        d0 = py(url, out / "ua_urllib_default", ua=None)
        rep.note(f"    urllib.request.urlopen() with its default User-Agent -> HTTP {d0['status']}")
        rep.row(not blocked and d0["status"] == "200", "schema $id URL is retrievable by stock HTTP clients incl. Python urllib's default User-Agent",
                f"blocked: {blocked}; urllib default: HTTP {d0['status']}")

    print(f"\nLIVE-CHECK: {rep.ok} OK, {rep.dev} DEVIATION")
    return 0 if rep.dev == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
