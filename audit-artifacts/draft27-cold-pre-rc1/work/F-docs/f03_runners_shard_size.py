#!/usr/bin/env python3
"""F-03: vectors/RUNNERS.md §1 suite inventory states every security shard is `<= 45 MiB`; shard 2/3 is 48.16 MiB
(the CHANGELOG / README / release notes state the actual cap `<= 55 MiB`).

Usage: python3 -I f03_runners_shard_size.py [REPO_ROOT]   -> RESULT: CONFIRMED if a shard exceeds its documented bound.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d27-cold-ced2a8-f")
bad = 0
for i, l in enumerate((ROOT / "vectors/RUNNERS.md").read_text("utf-8").splitlines(), 1):
    m = re.match(r"^\| `(security-conformance-0\d-[a-z-]+\.json)` .*?\(`<= (\d+) MiB`\)", l)
    if m:
        size = (ROOT / "vectors" / m.group(1)).stat().st_size
        cap = int(m.group(2)) * 1048576
        print(f"vectors/RUNNERS.md:{i}: {m.group(1)} documented <= {m.group(2)} MiB; actual {size} B = {size / 1048576:.2f} MiB -> {'OK' if size <= cap else 'EXCEEDS'}")
        bad += size > cap
for rel in ("README.md", "CHANGELOG.md", ".github/workflows/release.yml"):
    t = (ROOT / rel).read_text("utf-8")
    print(f"{rel}: mentions '<= 55 MiB': {t.count('<= 55 MiB')}  '<= 45 MiB': {t.count('<= 45 MiB')}")
print("RESULT: CONFIRMED" if bad else "RESULT: REFUTED")
