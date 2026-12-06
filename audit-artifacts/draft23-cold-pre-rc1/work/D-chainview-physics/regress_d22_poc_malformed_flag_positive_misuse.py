#!/usr/bin/env python3
# draft.23 regression re-run of the draft.22 slice-D PoC (copied unchanged except this line; imports this directory's draft.23 cvload/pc_prims/physical_checker).
"""PoC D-02 (slice D, clean-room): the malformed-chain exemption is applied to a POSITIVE fixture and is NOT applied to
positive fixtures resting on the same (and other) Namecoin-consensus-impossible name transactions.

Anchors:
  vectors/RUNNERS.md:122  "`allow_malformed_chain: true` is reserved strictly for explicit negative defense-in-depth fixtures
                           that intentionally present a malformed/double-spending `ChainView`."  and "Every positive ...
                           fixture obeys global `ChainView` physical-coherence invariants"
  spec/SPEC-02-ledger-and-names.md:51  "Namecoin `OP_NAME_*` transactions use transaction version `0x7100`"; two-step flow
                           NAME_NEW -> NAME_FIRSTUPDATE
  spec/SPEC-04-origin-and-guardianship.md:234  "unmodified Namecoin Core `nc28.0` (`nVersion = 0x7100`, max 1 name-input and
                           max 1 name-output per transaction)"
  spec/SPEC-02:150         an OP_NAME_UPDATE spends "the spent previous name input"
Checks: (1) positive cases carrying allow_malformed_chain:true; (2) positive cases (flag absent) whose ChainView contains a
name tx with version != 0x7100, a NAME_UPDATE/NAME_FIRSTUPDATE output whose tx has no name input (all prevout scripts known),
or a second NAME_FIRSTUPDATE of a still-live name -- facts no Namecoin chain can contain.
Prints one RESULT line; exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

POS = {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS"}


def main() -> int:
    r122 = pathlib.Path("vectors/RUNNERS.md").read_text(encoding="utf-8").splitlines()[121]
    a1 = "reserved strictly for explicit negative defense-in-depth fixtures" in r122
    sec = json.loads(pathlib.Path("vectors/security-conformance.json").read_bytes())
    flagged_pos = [(c["id"], c["expected_verdict"], c["note"][:110]) for c in sec["cases"]
                   if c.get("allow_malformed_chain") and c["expected_verdict"] in POS]
    print(f"anchor RUNNERS.md:122 'reserved strictly for ... negative' present={a1}")
    print(f"(1) positive cases flagged allow_malformed_chain: {len(flagged_pos)}")
    for x in flagged_pos:
        print("     ", x)
    import physical_checker as pc
    with contextlib.redirect_stdout(io.StringIO()):
        rows = pc.main(["x"])
    cons = {"x2", "x10", "x11", "x13", "x14", "x15", "x16", "x17", "x19"}
    pos_rows = [r for r in rows if r["scope"] == "positive" and r["cat"] in cons]
    ids = sorted({r["id"] for r in pos_rows})
    print(f"(2) unflagged POSITIVE fixtures containing consensus-impossible name txs: {len(ids)}")
    for i in ids:
        subs = sorted({(r["sub"], r["detail"][:70]) for r in pos_rows if r["id"] == i})
        print(f"     {i}")
        for s in subs:
            print(f"         {s[0]}: {s[1]}")
    same_premise = [r["id"] for r in pos_rows if r["sub"] == "name_tx_version_ne_0x7100"]
    exempt_premise = [r["id"] for r in rows if r["scope"] == "exempt" and r["cat"] == "x2"]
    print(f"    version-2 name-tx premise: flagged(exempt) {sorted(set(exempt_premise))} vs unflagged positive {sorted(set(same_premise))}")
    if a1 and flagged_pos and ids:
        print(f"RESULT: CONFIRMED {len(flagged_pos)} positive case uses the negative-only malformed-chain flag while {len(ids)} unflagged positive "
              f"fixtures (5 new D22-FIX-03 vectors) rest on name txs no Namecoin chain can contain")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
