#!/usr/bin/env python3
"""Mechanical checker (docs slice): dangling cross-document section references.

Collects the numbered headings (`## N.` / `### N.M`) of every spec / profile / governance document, then scans all
documents for references of the form `SPEC-0N §a[.b]`, `PROFILE-x-v1[.md] §a[.b]`, `CONFORMANCE[.md] §a[.b]`,
`OPEN-QUESTIONS[.md] §a`, `GUIDE-01 §a`, `RUNNERS.md §a[.b]` and reports references to sections that do not exist.
Read-only census tool.
"""
import argparse
import pathlib
import re


def find_root(start: pathlib.Path) -> pathlib.Path:
    p = start.resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = pathlib.Path(args.repo).resolve() if args.repo else find_root(pathlib.Path(__file__).parent)

docs = {}
for p in sorted((ROOT / "spec").glob("SPEC-*.md")):
    docs[p.name[:7]] = p                      # SPEC-0N
for p in sorted((ROOT / "profiles").glob("PROFILE-*.md")):
    docs[p.stem] = p                          # PROFILE-mail-v1
docs["CONFORMANCE"] = ROOT / "CONFORMANCE.md"
docs["OPEN-QUESTIONS"] = ROOT / "OPEN-QUESTIONS.md"
docs["GUIDE-01"] = ROOT / "guides" / "GUIDE-01-custody-and-signers.md"
docs["RUNNERS"] = ROOT / "vectors" / "RUNNERS.md"

sections = {}
for key, p in docs.items():
    secs = set()
    for line in p.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^#{2,4}\s+(\d+(?:\.\d+)*)\.?\s", line)
        if m:
            secs.add(m.group(1))
    sections[key] = secs
    print(f"{key:22s} sections: {sorted(secs, key=lambda s: [int(x) for x in s.split('.')])}")

ref_rx = re.compile(
    r"(SPEC-0\d|PROFILE-[a-z]+-v1|CONFORMANCE|OPEN-QUESTIONS|GUIDE-01|RUNNERS)(?:\.md)?`?\s*(?:\]\([^)]*\))?\s*§\s*(\d+(?:\.\d+)*)"
    r"((?:\s*[,–-]\s*§?\s*\d+(?:\.\d+)*)*)")
scan = []
for g in ("*.md", "spec/*.md", "profiles/*.md", "decisions/*.md", "guides/*.md", "archive/*.md", "vectors/RUNNERS.md",
          "conformance/*/README.md", "registry/*.json", "schemas/*.json"):
    scan += sorted(ROOT.glob(g))
bad = 0
total = 0
for p in scan:
    rel = str(p.relative_to(ROOT))
    if rel == "CHANGELOG.md":
        continue
    for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        for m in ref_rx.finditer(line):
            key = m.group(1)
            nums = [m.group(2)] + re.findall(r"\d+(?:\.\d+)*", m.group(3) or "")
            # ranges like §1–4 : only check endpoints
            for s in nums:
                total += 1
                if s not in sections.get(key, set()):
                    # tolerate deeper refs (e.g. §3.2 when only §3 exists) separately
                    parent = s.split(".")[0]
                    kind = "MISSING-SUBSECTION" if parent in sections.get(key, set()) else "MISSING-SECTION"
                    bad += 1
                    print(f"{kind}: {rel}:{n}: {key} §{s}  ...{line[max(0, m.start() - 40):m.end() + 40]}...")
print(f"[{total} section references checked, {bad} dangling]")
