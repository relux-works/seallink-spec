#!/usr/bin/env python3
"""Fetch the two published renderings used by item 2 into <outdir>/render/ (read-only network):
  (a) GitHub GFM rendering: POST /markdown {mode: gfm, context: relux-works/seallink-spec} via `gh api` for each
      normative .md of the checkout (raw bytes at the checkout's HEAD);
  (b) seallink.org HTML: per-document pages (/docs/CONFORMANCE, /spec/SPEC-0x-..., /profiles/..., ) and the draft.25
      single-page bundle /releases/v1.0.0-draft.25/seallink-spec-v1.0.0-draft.25(.html).
Usage: python -I fetch_renderings.py [<checkout>] [<outdir>]. Writes render/manifest.json (url/sha256/bytes/time)."""
import hashlib, json, os, subprocess, sys, time, urllib.request
ROOT = sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-g"
OUTD = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(__file__))
R = os.path.join(OUTD, "render"); os.makedirs(R, exist_ok=True)
DOCS = {"CONFORMANCE.md": "/docs/CONFORMANCE", "OPEN-QUESTIONS.md": "/docs/OPEN-QUESTIONS",
        "spec/SPEC-00-architecture.md": "/spec/SPEC-00-architecture", "spec/SPEC-01-wire-and-crypto.md": "/spec/SPEC-01-wire-and-crypto",
        "spec/SPEC-02-ledger-and-names.md": "/spec/SPEC-02-ledger-and-names", "spec/SPEC-03-identity-and-custody.md": "/spec/SPEC-03-identity-and-custody",
        "spec/SPEC-04-origin-and-guardianship.md": "/spec/SPEC-04-origin-and-guardianship", "spec/SPEC-05-contracts-and-credentials.md": "/spec/SPEC-05-contracts-and-credentials",
        "spec/SPEC-06-grants-and-delegation.md": "/spec/SPEC-06-grants-and-delegation", "spec/SPEC-07-services-and-portability.md": "/spec/SPEC-07-services-and-portability",
        "profiles/PROFILE-agent-v1.md": "/profiles/PROFILE-agent-v1", "profiles/PROFILE-artifact-v1.md": "/profiles/PROFILE-artifact-v1",
        "profiles/PROFILE-mail-v1.md": "/profiles/PROFILE-mail-v1", "vectors/RUNNERS.md": None}
BUNDLE = "/releases/v1.0.0-draft.25/seallink-spec-v1.0.0-draft.25"
man = {}
def save(name, data, src):
    p = os.path.join(R, name); open(p, "wb").write(data)
    man[name] = dict(source=src, bytes=len(data), sha256=hashlib.sha256(data).hexdigest(), fetched=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "spec-audit-fetch/1"})
    with urllib.request.urlopen(req, timeout=60) as r: return r.read(), r.geturl()
for md, site in DOCS.items():
    raw = subprocess.run(["git", "-C", ROOT, "show", f"HEAD:{md}"], capture_output=True, check=True).stdout
    body = json.dumps({"text": raw.decode("utf-8"), "mode": "gfm", "context": "relux-works/seallink-spec"}).encode()
    pl = os.path.join(R, "_payload.json"); open(pl, "wb").write(body)
    out = subprocess.run(["gh", "api", "-X", "POST", "/markdown", "--input", pl], capture_output=True)
    if out.returncode != 0: print("gh api failed", md, out.stderr[:300]); sys.exit(2)
    save("gfm__" + md.replace("/", "__") + ".html", out.stdout, f"gh api POST /markdown mode=gfm context=relux-works/seallink-spec text=HEAD:{md}")
    if site:
        data, final = get("https://seallink.org" + site)
        save("site__" + md.replace("/", "__") + ".html", data, final)
    time.sleep(0.5)
os.remove(os.path.join(R, "_payload.json"))
data, final = get("https://seallink.org" + BUNDLE); save("site__bundle-draft.25.html", data, final)
data, final = get("https://seallink.org" + BUNDLE + ".md"); save("site__bundle-draft.25.md", data, final)
head = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
json.dump({"checkout_head": head, "files": man}, open(os.path.join(R, "manifest.json"), "w"), indent=1, sort_keys=True)
for k, v in sorted(man.items()): print(f"{k}: {v['bytes']} B {v['sha256'][:16]} <- {v['source']}")
