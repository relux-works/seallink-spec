#!/usr/bin/env python3
"""Regression of prior slice-H H-04 / H-06 (lead M-1 / L-11) on draft.23 (D23-FIX-17): CONFORMANCE §4.1 digest framing
and attestation contract.
  1. the worked mini-golden (2 normalised snippets + 2-line manifest) reproduces;
  2. the RUNNERS.md line-1 rule "`(v<bare>)` -> `(<RELEASE_TAG>)`" vs the actual line-1 bytes;
  3. normative_content_sha256 over the pinned 41 files under the two possible readings of that rule
     (keep vs drop the backticks around the tag), and normative_tree / vectors_tree digests (raw);
  4. the non-release OpenSSH golden verifies with stock ssh-keygen and fails on a 1-byte change;
  5. schema facts: language enum {go,rust} + contains go/rust; PrincipalStr ASCII class; no py_total in CONFORMANCE.
Prints facts; exit 0 always (evidence script, not a finding PoC)."""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import rp, read_text, load_json

conf = read_text("CONFORMANCE.md")
sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
a = b'{"$id":"https://seallink.org/releases/<RELEASE_TAG>/schemas/common.schema.json"}\n'
b = b"- **Version:** `<RELEASE_VERSION>`\n"
ok_golden = (sha(a) == "667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0"
             and sha(b) == "0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f"
             and sha(f"a.md:{sha(b)}\nb.json:{sha(a)}\n".encode()) == "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a")
print("1. mini-golden reproduces:", ok_golden)

m = re.search(r"\(\s*([0-9a-z]+(?:/[0-9a-z]+)*)\s*", conf)
files41 = re.findall(r"`([A-Za-z0-9_./-]+\.(?:md|json))`", conf[conf.index("Exact Pinned 41-File Normative Corpus"):conf.index("Clean-room reader allowlist")])
i9 = conf.index("Exact Pinned 9-File Vector Corpus")
files9 = re.findall(r"`(vectors/[a-z0-9-]+\.json)`", conf[i9:conf.index("Tree-Digest Framing (", i9)])
print(f"   pinned lists parsed: {len(files41)} normative, {len(files9)} vector files")
bare = "1.0.0-draft.23"
line1 = open(rp("vectors/RUNNERS.md"), encoding="utf-8").read().split("\n")[0]
print(f"2. RUNNERS.md line 1: {line1!r}")
print(f"   literal '(v{bare})' occurrences in line 1: {line1.count('(v' + bare + ')')}; "
      f"'(`v{bare}`)' occurrences: {line1.count('(`v' + bare + '`)')}")


def normalise(rel, data, keep_ticks):
    s = data.decode("utf-8")
    if rel.endswith(".md"):
        old = f"- **Version:** `{bare}`"
        assert s.count(old) == 1, (rel, s.count(old))
        s = s.replace(old, "- **Version:** `<RELEASE_VERSION>`")
        if rel == "vectors/RUNNERS.md":
            old1 = f"(`v{bare}`)"
            assert s.count(old1) == 1
            s = s.replace(old1, "(`<RELEASE_TAG>`)" if keep_ticks else "(<RELEASE_TAG>)")
    elif rel.startswith("registry/"):
        old = f'"version": "{bare}"'
        assert s.count(old) == 1, rel
        s = s.replace(old, '"version": "<RELEASE_VERSION>"')
        json.loads(s)
    elif rel.startswith("schemas/"):
        old = f'"$id": "https://seallink.org/releases/v{bare}/{rel}"'
        assert s.count(old) == 1, rel
        s = s.replace(old, f'"$id": "https://seallink.org/releases/<RELEASE_TAG>/{rel}"')
        json.loads(s)
    elif rel.startswith("conformance/schemas/"):
        n = s.count(f"https://seallink.org/releases/v{bare}/")
        assert n >= 1
        s = s.replace(f"https://seallink.org/releases/v{bare}/", "https://seallink.org/releases/<RELEASE_TAG>/")
        json.loads(s)
    return s.encode("utf-8")


def tree(pairs):
    return sha("".join(f"{p}:{sha(c)}\n" for p, c in sorted(pairs)).encode())


raw41 = [(p, open(rp(p), "rb").read()) for p in files41]
raw9 = [(p, open(rp(p), "rb").read()) for p in files9]
d_keep = tree([(p, normalise(p, c, True)) for p, c in raw41])
d_drop = tree([(p, normalise(p, c, False)) for p, c in raw41])
print(f"3. normative_tree_sha256 (raw 41) = {tree(raw41)}")
print(f"   vectors_tree_sha256 (raw 9)    = {tree(raw9)}")
print(f"   normative_content_sha256 keep-backticks reading = {d_keep}")
print(f"   normative_content_sha256 drop-backticks reading = {d_drop}   (differ: {d_keep != d_drop})")

golden = conf[conf.index("Non-Release OpenSSH Verification Golden"):]
signer = re.search(r"```text\n  (example-go@test\.invalid ssh-ed25519 [A-Za-z0-9+/=]+)\n", golden).group(1)
payload = re.search(r"```json\n  (\{.*\})\n  ```", golden).group(1) + "\n"
armored = "\n".join(l.strip() for l in re.search(r"(-----BEGIN SSH SIGNATURE-----.*?-----END SSH SIGNATURE-----)", golden, re.S).group(1).split("\n")) + "\n"
with tempfile.TemporaryDirectory() as td:
    open(os.path.join(td, "signers"), "w").write(signer + "\n")
    open(os.path.join(td, "p.sig"), "w").write(armored)
    res = {}
    for name, body in (("golden", payload), ("1-byte-changed", payload.replace("3050", "3051"))):
        pr = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", os.path.join(td, "signers"), "-I", "example-go@test.invalid",
                             "-n", "seallink-rc-attestation-v1", "-s", os.path.join(td, "p.sig")], input=body.encode(),
                            capture_output=True)
        res[name] = (pr.returncode, (pr.stdout + pr.stderr).decode().strip()[:90])
print(f"4. payload sha256 {sha(payload.encode())} (CONFORMANCE says 4dda6b71...c3b6); fields={len(json.loads(payload))}; "
      f"ssh-keygen: golden -> {res['golden']}; changed -> {res['1-byte-changed']}")
iv = load_json("conformance/schemas/independent-verification.schema.json")["$defs"]
print("5. language enum:", iv["ImplementerAttestation"]["properties"]["language"]["enum"],
      "| contains go/rust:", [c["contains"]["properties"]["language"]["const"] for c in iv["IndependentVerificationManifest"]["properties"]["implementations"]["allOf"]],
      "| PrincipalStr:", iv["PrincipalStr"]["pattern"], "| 'py_total' in CONFORMANCE:", "py_total" in conf)
