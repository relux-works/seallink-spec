#!/usr/bin/env python3
"""Slice F / claim 6 (textual anchors): every document-prefixed section reference such as `SPEC-04 §6.1`,
`PROFILE-artifact-v1 §3`, `CONFORMANCE.md §4.1`, `vectors/RUNNERS.md §7`, `OPEN-QUESTIONS §4` (incl. ranges `§1–6`,
`§5–§6`) appearing in any tracked .md / registry / schema file must resolve to a numbered heading in the target document.

Usage: python3 -I check_section_refs.py [REPO_ROOT]
RESULT: CONFIRMED (unresolved references listed, with file:line) or RESULT: REFUTED.
"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d27-cold-ced2a8-f")
DOCS = {}
for p in list((ROOT / "spec").glob("SPEC-0*.md")) + list((ROOT / "profiles").glob("PROFILE-*.md")):
    DOCS[p.name.split("-")[0] + "-" + p.name.split("-")[1] if p.name.startswith("SPEC") else p.stem] = p
DOCS["CONFORMANCE"] = ROOT / "CONFORMANCE.md"
DOCS["RUNNERS"] = ROOT / "vectors/RUNNERS.md"
DOCS["OPEN-QUESTIONS"] = ROOT / "OPEN-QUESTIONS.md"
DOCS["GUIDE-01"] = ROOT / "guides/GUIDE-01-custody-and-signers.md"

nums = {}
for k, p in DOCS.items():
    s = set()
    for l in p.read_text("utf-8").splitlines():
        m = re.match(r"^#{1,6}\s+(?:§\s*)?(\d+(?:\.\d+)*)\.?\s", l)
        if m:
            s.add(m.group(1))
    nums[k] = s

key_re = r"(SPEC-0\d|PROFILE-(?:agent|artifact|mail)-v1|CONFORMANCE|RUNNERS|OPEN-QUESTIONS|GUIDE-01)"
ref_re = re.compile(key_re + r"(?:\.md|[-a-z]*\.md)?`?\s*`?§\s*(\d+(?:\.\d+)*)(?:\s*[–-]\s*§?\s*(\d+(?:\.\d+)*))?")
files = subprocess.run(["git", "-C", str(ROOT), "ls-files", "*.md", "registry/*.json", "schemas/*.json", "conformance/schemas/*.json"],
                       capture_output=True, text=True, check=True).stdout.split()
total, bad = 0, []
for rel in files:
    for i, l in enumerate((ROOT / rel).read_text("utf-8").splitlines(), 1):
        for m in ref_re.finditer(l):
            doc, a, b = m.group(1), m.group(2), m.group(3)
            for sec in [a] + ([b] if b else []):
                total += 1
                if sec not in nums.get(doc, set()) and not any(n.startswith(sec + ".") for n in nums.get(doc, set())):
                    bad.append(f"{rel}:{i}: {m.group(0)!r} -> {doc} has no section {sec}")
print(f"[refs] document-prefixed § references checked: {total} across {len(files)} files")
hist = [b for b in bad if b.startswith("CHANGELOG.md:")]
live = [b for b in bad if not b.startswith("CHANGELOG.md:")]
print(f"[refs] unresolved outside historical CHANGELOG entries: {len(live)}")
for b in live:
    print("   " + b)
print(f"[refs] unresolved inside historical CHANGELOG entries (informational, sections renumbered since): {len(hist)}")
for b in hist:
    print("   " + b)
print("RESULT: CONFIRMED" if live else "RESULT: REFUTED")
