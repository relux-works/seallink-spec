#!/usr/bin/env python3
"""PoC (slice D, draft.23 @945e99c, clean-room) - regression of draft.22 M-9 / slice-D D-02.

Claim under test: RUNNERS.md:128 "Every positive, UNCERTAIN, and non-exempt ... fixture obeys global ChainView
physical-coherence invariants"; CHANGELOG.md:23 (D23-FIX-10) "forbidding allow_malformed_chain=true on positive cases".
Corpus facts about Namecoin name transactions that a physically realizable ChainView must satisfy:
  SPEC-02:51  "Two-step flow (OP_NAME_NEW committing salted HASH160(rand || name), followed >= 12 blocks later by
              OP_NAME_FIRSTUPDATE ...)" and "Namecoin OP_NAME_* transactions use transaction version 0x7100"
  SPEC-04:234 "(nVersion = 0x7100, max 1 name-input and max 1 name-output per transaction)"
  SPEC-02:147 an OP_NAME_UPDATE spends "the spent previous name input" (an update always has a name input)
This script lists POSITIVE fixtures whose ChainView contains name transactions no Namecoin chain can contain:
  * NAME_UPDATE / NAME_FIRSTUPDATE outputs created by a tx whose inputs (all prevout scripts known) carry no name input;
  * name txs with version != 0x7100; a second FIRSTUPDATE of a still-live name;
  * names[] lineage registrations contradicted by the materialized registration tx (not a FIRSTUPDATE of that name);
and shows that d19-mc3-v13-u13-version2-rejected kept its version-2 chain unchanged when its flag was deleted.
Exit 0 + RESULT: CONFIRMED if >= 1 positive fixture carries such a transaction."""
from __future__ import annotations

import collections
import contextlib
import io
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import physical_checker as pc  # noqa: E402

CATS = {"x2": "name tx version != 0x7100", "x10": "name output without a name input", "x16": "second FIRSTUPDATE of a live name",
        "x4b": "lineage registration contradicted by materialized tx", "x11": "multiple name outputs/inputs", "x13": "update input not same name",
        "x14": "FIRSTUPDATE input not NAME_NEW", "x15": "FIRSTUPDATE HASH160(rand||name) mismatch"}


def main() -> int:
    with contextlib.redirect_stdout(io.StringIO()):
        rows = pc.main(["x"])
    pos = [r for r in rows if r["scope"] in ("positive", "uncertain") and r["cat"] in CATS]
    by_case = collections.defaultdict(list)
    for r in pos:
        by_case[r["id"]].append(r)
    for cid in sorted(by_case):
        print(f"- {cid}")
        for r in by_case[cid]:
            print(f"     [{r['cat']}] {CATS[r['cat']]}: {r['detail'][:110]}")
    new = sorted(c for c in by_case if c.startswith("d23-"))
    d22 = json.loads(subprocess.run(["git", "show", "20750ef:vectors/security-conformance.json"], capture_output=True, check=True).stdout)
    d23 = json.loads(pathlib.Path("vectors/security-conformance.json").read_bytes())
    old = {c["id"]: c for c in d22["cases"]}
    cur = {c["id"]: c for c in d23["cases"]}
    vid = "d19-mc3-v13-u13-version2-rejected"
    same_chain = old[vid]["inputs"]["chain"] == cur[vid]["inputs"]["chain"]
    print(f"{vid}: draft.22 allow_malformed_chain={old[vid].get('allow_malformed_chain')} -> draft.23 "
          f"{cur[vid].get('allow_malformed_chain')}; chain byte-identical across releases: {same_chain}")
    print(f"   draft.22 note: {old[vid].get('note')!r}")
    print(f"   draft.23 note: {cur[vid].get('note')!r}")
    print(f"positive fixtures with consensus-impossible name transactions: {len(by_case)} ({len(pos)} instances); "
          f"new in draft.23 (D23-FIX-02): {len(new)} {new}")
    if by_case:
        print(f"RESULT: CONFIRMED {len(by_case)} positive fixtures ({len(new)} added by D23-FIX-02) contain name transactions no "
              f"Namecoin chain can hold; the version-2 positive merely lost its allow_malformed_chain flag (chain unchanged={same_chain})")
        return 0
    print("RESULT: NOT-CONFIRMED no positive fixture carries a consensus-impossible name transaction")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
