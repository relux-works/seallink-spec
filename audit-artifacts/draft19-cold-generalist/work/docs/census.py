#!/usr/bin/env python3
"""Mechanical census helper (docs slice): print every occurrence of a regex across the release's
documents with path:line and a +-N character context window (many lines are > 2000 chars).

usage: census.py REGEX [--ctx 70] [--scope docs|all|code|schemas] [--ignore-case]
Read-only.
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
ap.add_argument("regex")
ap.add_argument("--ctx", type=int, default=70)
ap.add_argument("--scope", default="docs")
ap.add_argument("--repo", default=None)
ap.add_argument("--ignore-case", action="store_true")
ap.add_argument("--max", type=int, default=400)
ap.add_argument("--files", default=None, help="comma separated glob override")
args = ap.parse_args()
ROOT = pathlib.Path(args.repo).resolve() if args.repo else find_root(pathlib.Path(__file__).parent)

DOCS = ["README.md", "CONFORMANCE.md", "OPEN-QUESTIONS.md", "SLIP-TEMPLATE.md", "spec/*.md", "profiles/*.md",
        "decisions/*.md", "guides/*.md", "archive/*.md", "vectors/RUNNERS.md", "conformance/*.json",
        "conformance/*/README.md"]
SCHEMAS = ["registry/*.json", "schemas/*.json", "conformance/schemas/*.json"]
CODE = ["tools/seallink_verifier.py", "tools/seallink_ref.py", "tools/nc_rpc_adapter.py"]
CI = [".github/workflows/*.yml"]
scopes = {"docs": DOCS, "schemas": SCHEMAS, "code": CODE, "ci": CI, "all": DOCS + SCHEMAS + CODE + CI,
          "norm": ["spec/*.md", "profiles/*.md"] + SCHEMAS, "docs+schemas": DOCS + SCHEMAS}
globs = args.files.split(",") if args.files else scopes[args.scope]
rx = re.compile(args.regex, re.I if args.ignore_case else 0)
count = 0
for g in globs:
    for path in sorted(ROOT.glob(g)):
        rel = str(path.relative_to(ROOT))
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except Exception:
            continue
        for n, line in enumerate(lines, 1):
            for m in rx.finditer(line):
                a = max(0, m.start() - args.ctx)
                b = min(len(line), m.end() + args.ctx)
                print(f"{rel}:{n}: …{line[a:b]}…")
                count += 1
                if count >= args.max:
                    raise SystemExit(f"[truncated at {args.max}]")
print(f"[{count} matches]")
