#!/usr/bin/env python3
"""PoC B-07: RUNNERS §2.0 states the default auth_upgrade / session_lifecycle journal ids two ways: as
SHA256(UTF8("au-j")) / SHA256(UTF8("sl-j")) and as literal prefixes 75d8b218... / 022d29a1... The two disagree.
Run from repo root with the venv python. Exit 0 = CONFIRMED.
"""
import hashlib
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402


def main():
    L = B.runners_lines()
    bad = []
    for i, ln in enumerate(L, 1):
        for m in re.finditer(r'SHA256\(UTF8\("([^"]+)"\)\)` = `([0-9a-f]{8})\.\.\.`', ln):
            actual = hashlib.sha256(m.group(1).encode()).hexdigest()
            print("RUNNERS.md:%d  SHA256(UTF8(%r)) stated prefix %s, actual %s" % (i, m.group(1), m.group(2), actual))
            if not actual.startswith(m.group(2)):
                bad.append((i, m.group(1), m.group(2), actual[:8]))
    sec = B.load(B.SEC)["cases"]
    users = [c["id"] for c in sec if c["runner"] in ("auth_upgrade", "session_lifecycle") and "journal" not in c["inputs"]]
    print("rows that use the default journal (journal omitted): %d %s" % (len(users), users))
    if bad:
        print("RESULT: CONFIRMED %d documented default journal_id digests disagree with their own formula: %s" % (len(bad), bad))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
