#!/usr/bin/env python3
"""Read the tagged workflow and illustrate its circular dependency using Git object encoding in memory."""
import hashlib
from pathlib import Path
import re

root = Path(__file__).resolve().parents[2]
release = (root / ".github/workflows/release.yml").read_text()
deploy = (root / ".github/workflows/deploy-site.yml").read_text()
runners = (root / "vectors/RUNNERS.md").read_text()
gate = (root / "CONFORMANCE.md").read_text()

def oid(kind, data):
    return hashlib.sha1(kind.encode() + b" " + str(len(data)).encode() + b"\0" + data).digest()

def commit_id(field):
    # A minimal, fixed example: only the text in the manifest varies.
    blob = oid("blob", ('{"commit":"' + field + '"}\n').encode())
    tree = oid("tree", b"100644 manifest.json\0" + blob)
    ident = b"A <a@example.invalid> 1000000000 +0000\n"
    return oid("commit", b"tree " + tree.hex().encode() + b"\nauthor " + ident + b"committer " + ident + b"\nexample\n").hex()

assert 'git checkout --detach "${TAG_COMMIT}"' in release
assert 'mp = pathlib.Path("conformance/independent-verification.json")' in release
assert 'doc.get("commit") != commit' in release
old = commit_id("0" * 40)
new = commit_id(old)
assert old != new and old == commit_id("0" * 40)
print("B3: manifest belongs to the compared commit; filling in the first computed ID changes it:", old, "->", new)
assert "byte-identical NDJSON" in gate and "ndjson" not in runners.lower()
print("B3 evidence: input digests and pass labels are compared; the runner contract does not define NDJSON output bytes.")
assert 'doc.get("vector_suite_sha256") != exp_suites' in release and 'get("status") != "pass"' in release
caller = release.split("  deploy_site:", 1)[1]
assert re.search(r"^    needs: \[publish\]$", caller, re.M)
assert "needs.lint.outputs.tag_commit" in caller and 'if [[ -n "${INPUT_TAG_COMMIT}"' in deploy
print("H7: deploy_site reads lint.tag_commit but only publish is a direct dependency; reusable workflow accepts an empty pin.")
