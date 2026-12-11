#!/usr/bin/env python3
"""F-04: the seallink.org / signed-release HTML renderer (tools/build_site.py markdown_to_html — also used for the
`seallink-spec-<tag>.html` GitHub Release asset, .github/workflows/release.yml:376-377) does NOT render CONFORMANCE.md
§4.1 as CommonMark: fenced code blocks inside list items keep the 2-space list indentation inside <pre>, and nested
lists deeper than one level are flattened.  As displayed, the OpenSSH golden (signer line, payload, armored signature)
no longer reproduces: payload SHA-256 != 4dda6b71..., and `ssh-keygen -Y verify` fails to parse the armor.
CHANGELOG.md:25 claims build_site.py was verified with "CommonMark `CONFORMANCE.md §4.1`".

Usage: python3 -I f04_site_render_golden.py [REPO_ROOT]   (imports tools/build_site.py read-only; writes nothing)
RESULT: CONFIRMED if the site-rendered golden differs from the CommonMark rendering / fails verification.
"""
import hashlib
import html
import json
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d27-cold-ced2a8-f")
sys.path.insert(0, str(ROOT / "tools"))
import build_site  # noqa: E402

md = (ROOT / "CONFORMANCE.md").read_text("utf-8")
out, _ = build_site.markdown_to_html(md, {})
blocks = [html.unescape(x) for x in re.findall(r"<pre><code[^>]*>(.*?)</code></pre>", out, re.S)]
signer = next(b for b in blocks if "example-go@test.invalid ssh-ed25519" in b)
payload = next(b for b in blocks if '"canonical_ndjson_sha256":"1111' in b)
sig = next(b for b in blocks if "BEGIN SSH SIGNATURE" in b)
print(f"[site] signer block   : {signer[:60]!r}")
print(f"[site] payload block  : {payload[:60]!r}")
print(f"[site] signature block: {sig.splitlines()[0]!r} ... ({len(sig.splitlines())} lines)")
pb = (payload + "\n").encode()
want = "4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6"
print(f"[site] sha256(displayed payload + LF) = {hashlib.sha256(pb).hexdigest()} (documented {want})")
with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    (td / "implementer-signers").write_text(signer + "\n")
    (td / "payload.sig").write_text(sig + "\n")
    (td / "payload.json").write_bytes(pb)
    with open(td / "payload.json", "rb") as fh:
        r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", "implementer-signers", "-I", "example-go@test.invalid", "-n",
                            "seallink-rc-attestation-v1", "-s", "payload.sig"], stdin=fh, cwd=td, capture_output=True, text=True)
    print(f"[site] ssh-keygen -Y verify on displayed golden: rc={r.returncode} {(r.stdout + r.stderr).strip()!r}")
# nested-list flattening of §4.1 item 4 (CommonMark: worked examples nested under their bullet)
i = out.find("Worked mini-golden")
seg = out[i - 30:i + 400]
flattened = "</strong></li><li>Input schema snippet" in seg
print(f"[site] §4.1 'Worked mini-golden' sub-bullets flattened into sibling items: {flattened}")
ast = json.loads(subprocess.run(["/home/agent/.local/bin/pandoc", "-f", "commonmark", "-t", "json"], input=md.encode(),
                                capture_output=True, check=True).stdout)
txt = json.dumps(ast)
print(f"[commonmark] payload block rendered without indentation: {chr(34) + '{' + chr(92) + chr(34) + 'canonical_ndjson_sha256' in txt}")
cl = (ROOT / "CHANGELOG.md").read_text("utf-8").splitlines()[24]
print(f"[claim] CHANGELOG.md:25 contains 'CommonMark `CONFORMANCE.md §4.1`': {'CommonMark `CONFORMANCE.md §4.1`' in cl}")
rel = (ROOT / ".github/workflows/release.yml").read_text("utf-8").splitlines()
print(f"[release] release.yml:376-377 builds the HTML asset with build_site.py: {'build_site.py' in rel[375] and 'seallink-spec-${TAG}.html' in rel[376]}")
bad = hashlib.sha256(pb).hexdigest() != want or r.returncode != 0
print("RESULT: CONFIRMED" if bad else "RESULT: REFUTED")
