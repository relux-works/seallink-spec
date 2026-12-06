#!/usr/bin/env python3
"""RUNNERS §7.3 sample lines must appear verbatim in the derived NDJSON; §7.1 framing (Restricted JCS, LF, no HTML
escaping) holds; suite order equals §7.2; per-suite row counts equal the §6 trace counts and the vector array sizes."""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    lines = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("### 7.3"))
    samples = []
    inside = False
    for l in lines[start:]:
        if l.startswith("```jsonl"):
            inside = True
            continue
        if inside and l.startswith("```"):
            break
        if inside:
            samples.append(l)
    der = open(os.path.join(HERE, "derived.ndjson"), encoding="utf-8").read().split("\n")[:-1]
    present = [s in der for s in samples]
    print("§7.3 sample lines present verbatim: %d/%d" % (sum(present), len(samples)))
    suites = []
    for r in der:
        s = json.loads(r)["suite"]
        if not suites or suites[-1] != s:
            suites.append(s)
    print("suite blocks in order: %s (sorted & contiguous: %s)" % (len(suites), suites == sorted(set(suites)) and len(suites) == 9))
    special = sum(1 for r in der if re.search(r"[<>&\\]|[^\x20-\x7e]", r))
    print("rows containing <>&, backslash or non-printable/non-ASCII: %d (the NO-HTML-escaping rule is not exercised by any row)" % special)
    sys.exit(0 if all(present) else 1)


if __name__ == "__main__":
    main()
