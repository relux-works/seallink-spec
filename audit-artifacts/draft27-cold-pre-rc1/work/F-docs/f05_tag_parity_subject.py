#!/usr/bin/env python3
"""F-05: the signed annotated tag v1.0.0-draft.27 is titled "... Go+Rust Parity ..." although no Go/Rust dual-impl
qualification exists for draft.27: every in-tree statement says the release closes draft.26 Go/Rust *findings*
"Prior to Independent Go+Rust Clean-Room Re-Qualification", all 11 maturity headers are `vectors`/`prose` (not
`dual-impl`), and there is no conformance/independent-verification.json / implementer-signers in the tree.

Usage: python3 -I f05_tag_parity_subject.py [REPO_ROOT]
RESULT: CONFIRMED if the tag subject asserts parity while the tree shows no dual-impl qualification.
"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d27-cold-ced2a8-f")
tag = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-p", "v1.0.0-draft.27"], capture_output=True, text=True, check=True).stdout
subject = next(l for l in tag.splitlines()[5:] if l.strip())
print(f"[tag] subject: {subject!r}")
says_parity = bool(re.search(r"Go\+Rust Parity", subject))
files = subprocess.run(["git", "-C", str(ROOT), "ls-tree", "-r", "--name-only", "HEAD"], capture_output=True, text=True, check=True).stdout.split()
has_attest = "conformance/independent-verification.json" in files or "conformance/implementer-signers" in files
print(f"[tree] conformance/independent-verification.json or implementer-signers present: {has_attest}")
mat = {}
for rel in [f for f in files if re.match(r"(spec/SPEC-0\d|profiles/PROFILE-)[^/]*\.md$", f)]:
    m = re.search(r"^- \*\*Evidence / Maturity:\*\* `([^`]+)`", (ROOT / rel).read_text("utf-8"), re.M)
    mat[rel] = m.group(1) if m else None
print(f"[tree] maturity headers: {sorted(set(mat.values()))} across {len(mat)} docs; dual-impl count = {sum(v == 'dual-impl' for v in mat.values())}")
cl = (ROOT / "CHANGELOG.md").read_text("utf-8").splitlines()[6]
rd = (ROOT / "README.md").read_text("utf-8").splitlines()[3]
print(f"[CHANGELOG.md:7] says 'Prior to Independent Go+Rust Clean-Room Re-Qualification': {'Prior to Independent Go+Rust Clean-Room Re-Qualification' in cl}")
print(f"[README.md:4]    says 'Prior to Independent Go+Rust Clean-Room Re-Qualification': {'Prior to Independent Go+Rust Clean-Room Re-Qualification' in rd}")
hist = [(i, l[:110]) for i, l in enumerate((ROOT / "CHANGELOG.md").read_text("utf-8").splitlines(), 1) if "Go+Rust Parity" in l or "Go/Rust Parity" in l]
print(f"[context] CHANGELOG lines using the same 'Go+Rust/Go/Rust Parity' idiom for finding-closure releases: {[i for i, _ in hist]}")
confirmed = says_parity and not has_attest and not any(v == "dual-impl" for v in mat.values())
print("RESULT: CONFIRMED" if confirmed else "RESULT: REFUTED")
