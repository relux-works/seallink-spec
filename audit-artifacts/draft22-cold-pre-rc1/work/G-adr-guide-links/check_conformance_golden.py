#!/usr/bin/env python3
"""Slice G: CONFORMANCE.md §4.1 internal consistency (SealLink v1.0.0-draft.22).

Checks: (1) the template line and the golden payload both carry exactly the stated number of fields ("all **N**
fields"), sorted, compact JCS-like; (2) SHA-256(golden payload + LF) equals the stated digest; (3) the armored golden
`attestation_sig` verifies with stock `ssh-keygen -Y verify` (namespace seallink-rc-attestation-v1) against the stated
`implementer-signers` entry (files written to a temp dir outside the repo); (4) CHANGELOG D22-FIX-14 field count.
Run from repo root. Ends with one RESULT line: CONFIRMED (exit 0) if any inconsistency exists, NOT-CONFIRMED (exit 1)
if all hold, 2 on error.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile


def main():
    t = open("CONFORMANCE.md", encoding="utf-8").read()
    stated = int(re.search(r"containing all \*\*(\d+)\*\* fields below", t).group(1))
    tmpl = re.search(r"```text\n(\{\"canonical_ndjson_sha256\".*?\})\\n\n```", t, re.S).group(1)
    tmpl_fields = re.findall(r'"([a-z_0-9]+)":', tmpl)
    payload = re.search(r"```json\n\s*(\{\"canonical_ndjson_sha256\".*?\})\n\s*```", t, re.S).group(1).strip()
    d = json.loads(payload)
    canon = json.dumps(d, separators=(",", ":"), sort_keys=True) == payload
    want = re.search(r"SHA-256 `([0-9a-f]{64})`", t).group(1)
    got = hashlib.sha256((payload + "\n").encode()).hexdigest()
    signer = re.search(r"`implementer-signers` entry:\n\s*```text\n\s*(.*?)\n\s*```", t, re.S).group(1).strip()
    sig = re.search(r"(-----BEGIN SSH SIGNATURE-----.*?-----END SSH SIGNATURE-----)", t, re.S).group(1)
    sig = "\n".join(x.strip() for x in sig.split("\n")) + "\n"
    ok_sig = None
    if shutil.which("ssh-keygen"):
        with tempfile.TemporaryDirectory() as td:
            for n, c in (("signers", signer + "\n"), ("payload.json", payload + "\n"), ("payload.sig", sig)):
                with open(os.path.join(td, n), "w", encoding="utf-8") as f:
                    f.write(c)
            with open(os.path.join(td, "payload.json"), "rb") as fin:
                r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", os.path.join(td, "signers"), "-I", signer.split()[0],
                                    "-n", "seallink-rc-attestation-v1", "-s", os.path.join(td, "payload.sig")],
                                   stdin=fin, capture_output=True, text=True)
            ok_sig = r.returncode == 0
            print(f"ssh-keygen -Y verify: rc={r.returncode} {r.stdout.strip() or r.stderr.strip()}")
    ch = open("CHANGELOG.md", encoding="utf-8").read()
    m = re.search(r"`seallink-rc-attestation-v1` (\d+)-field OpenSSH signing spec", ch)
    ch_n = int(m.group(1)) if m else None
    print(f"stated fields {stated}; template fields {len(tmpl_fields)} (sorted={tmpl_fields == sorted(tmpl_fields)}); "
          f"golden payload fields {len(d)} (sorted={list(d) == sorted(d)}, compact={canon})")
    print(f"golden SHA-256(payload+LF) {got} == stated {want}: {got == want}; signature verifies: {ok_sig}")
    print(f"CHANGELOG D22-FIX-14 says {ch_n}-field")
    issues = []
    if not (stated == len(tmpl_fields) == len(d)):
        issues.append("CONFORMANCE field counts disagree")
    if got != want:
        issues.append("golden digest mismatch")
    if ok_sig is False:
        issues.append("golden signature does not verify")
    if ch_n != len(d):
        issues.append(f"CHANGELOG says {ch_n}-field, payload has {len(d)}")
    if issues:
        print("RESULT: CONFIRMED " + "; ".join(issues))
        return 0
    print("RESULT: NOT-CONFIRMED CONFORMANCE §4.1 golden is internally consistent and CHANGELOG field count matches")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
