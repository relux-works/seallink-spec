#!/usr/bin/env python3
"""Slice G PoC: the two normative descriptions of the rc1 clean-room corpus / gate digests disagree (draft.22).

OPEN-QUESTIONS.md (rc1 gate paragraph) still lists the pre-D22-FIX-14 corpus (`conformance/schemas/chainview.schema.json`
only) and the pre-dual-digest gate digests (no `normative_content_sha256`), while CONFORMANCE.md §4 defines the 41-file
corpus with `conformance/schemas/*.schema.json` [chainview + independent-verification] and dual digests; README.md and
CHANGELOG.md publish the 41-file / 17-schema / dual-digest claims. Run from repo root with the venv python.
Ends with one RESULT line: CONFIRMED (exit 0) if the two normative texts disagree, NOT-CONFIRMED (exit 1) otherwise.
"""
import re
import sys


def lines(p):
    with open(p, encoding="utf-8") as f:
        return f.read().split("\n")


def main():
    oq = lines("OPEN-QUESTIONS.md")
    cf = lines("CONFORMANCE.md")
    oq_i = next(i for i, l in enumerate(oq, 1) if "Pre-`v1.0.0-rc1` Blind Dual-Impl Gate" in l)
    cf_i = next(i for i, l in enumerate(cf, 1) if "41-file normative clean-room reader corpus" in l)
    oq_l, cf_l = oq[oq_i - 1], cf[cf_i - 1]
    cf_dig = next(i for i, l in enumerate(cf, 1) if "dual normative digests over all **41** normative files" in l)
    oq_ivs = "independent-verification.schema.json" in oq_l
    oq_dual = "normative_content_sha256" in oq_l
    oq_chainview_only = "`conformance/schemas/chainview.schema.json`, `CONFORMANCE.md`" in oq_l
    cf_both = "[`chainview.schema.json` + `independent-verification.schema.json`]" in cf_l
    print(f"OPEN-QUESTIONS.md:{oq_i}: corpus lists only conformance/schemas/chainview.schema.json: {oq_chainview_only}; "
          f"mentions independent-verification.schema.json: {oq_ivs}; mentions normative_content_sha256: {oq_dual}")
    print(f"CONFORMANCE.md:{cf_i}: 41-file corpus with both conformance schemas: {cf_both}; CONFORMANCE.md:{cf_dig}: dual digests over 41 files")
    if oq_chainview_only and not oq_ivs and not oq_dual and cf_both:
        print(f"RESULT: CONFIRMED OPEN-QUESTIONS.md:{oq_i} describes a 40-file corpus and single-digest gate; CONFORMANCE.md:{cf_i}/{cf_dig} define 41 files + dual digests")
        return 0
    print("RESULT: NOT-CONFIRMED the two normative rc1 corpus descriptions agree")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
