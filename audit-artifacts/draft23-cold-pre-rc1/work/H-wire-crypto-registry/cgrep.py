#!/usr/bin/env python3
"""Corpus grep helper: cgrep.py REGEX [WIDTH] [--all] -- searches the 41 normative files (and, with --all,
README/CHANGELOG/decisions/guides too) with Python re, printing path:line and a +/-WIDTH char window."""
import glob
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import CORPUS, REPO, read_text, line_of

pat = re.compile(sys.argv[1])
w = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 150
files = list(CORPUS)
if "--all" in sys.argv:
    files += ["README.md", "CHANGELOG.md"] + sorted(os.path.relpath(p, REPO) for p in glob.glob(os.path.join(REPO, "decisions", "*.md")))
    files += sorted(os.path.relpath(p, REPO) for p in glob.glob(os.path.join(REPO, "guides", "*.md")))
for rel in files:
    t = read_text(rel)
    for m in pat.finditer(t):
        s = t[max(0, m.start() - w): m.end() + w].replace("\n", " ⏎ ")
        print(f"{rel}:{line_of(t, m.start())}: ...{s}...")
