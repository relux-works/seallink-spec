#!/usr/bin/env python3
"""PoC A-04 (LOW): RUNNERS cites the wrong SPEC-06 step for the mechanical terms_text ban.

RUNNERS.md:18  "(plus real Step-11c mechanical-action `GRANT_TEXT_FORBIDDEN` check)"
RUNNERS.md:319 "MUST execute the real `SPEC-06 §4 Step 11c` mechanical-action terms-text ban check"
SPEC-06:168    "11b. Mechanical effect text ban across ALL grants in `proof_path` (`GRANT_TEXT_FORBIDDEN`)"
SPEC-06:169    "11c. **Target authority verification (fail-closed):** ... -> `GRANT_TARGET_UNAUTHORIZED` / `SERVICE_PROVIDER_UNBOUND`"
Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import sys


def lines(p):
    return open(p, encoding="utf-8").read().splitlines()


def main():
    r = lines("vectors/RUNNERS.md")
    s = lines("spec/SPEC-06-grants-and-delegation.md")
    r_hits = [i + 1 for i, l in enumerate(r) if ("Step-11c" in l or "Step 11c" in l) and "GRANT_TEXT_FORBIDDEN" in l]
    b = [i + 1 for i, l in enumerate(s) if l.strip().startswith("- 11b.") and "GRANT_TEXT_FORBIDDEN" in l]
    c = [i + 1 for i, l in enumerate(s) if l.strip().startswith("- 11c.") and "Target authority" in l]
    print("RUNNERS lines citing Step 11c for GRANT_TEXT_FORBIDDEN: %s; SPEC-06 11b (text ban): %s; SPEC-06 11c (target authority): %s" % (r_hits, b, c))
    if r_hits and b and c:
        print("RESULT: CONFIRMED RUNNERS.md:%s cite 'Step 11c' for the terms_text ban, which SPEC-06:%d defines as Step 11b (11c at :%d is target "
              "authority -> GRANT_TARGET_UNAUTHORIZED)" % (",".join(map(str, r_hits)), b[0], c[0]))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as ex:  # noqa
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        sys.exit(2)
