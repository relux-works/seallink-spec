#!/usr/bin/env python3
"""PoC (slice D, draft.23 @945e99c, clean-room): the D23-FIX-10 wording overstates what the fixtures satisfy.

Claims (CHANGELOG.md:23, D23-FIX-10): "... physical-coherence gates (forbidding allow_malformed_chain=true on positive
cases, harmonizing block_time/MTP across all non-exempt snapshots, materializing complete name histories in chain.txs)";
CHANGELOG.md:77 (draft.22 D22-FIX-17 entry, still published): "enforced MTP(11) floor((b-a)/6) spacing".
Corpus: SPEC-02:68 "BIP-113 MTP(11) lock everywhere"; RUNNERS.md:123 lineage records authoritative "even in minimal
negative REFUSE snapshots that omit non-essential txs[] materialization" (so omission is allowed for negatives only).
Measures: (1) lineage txs NOT materialized in chain.txs per scope; (2) positive lineage updates whose SLNK opreturns[]
are absent from the materialized tx; (3) MTP lock within snapshots, floor((b-a)/6) stalls, and per-block-hash MTP conflicts
across non-exempt snapshots. Exit 0 + CONFIRMED if a claimed property fails on non-exempt snapshots."""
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

PY = sys.executable


def main() -> int:
    ch = pathlib.Path("CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    a1 = "harmonizing `block_time`/`MTP` across all non-exempt snapshots" in ch[22] and "materializing complete name histories in `chain.txs`" in ch[22]
    a2 = "floor((b-a)/6)" in ch[76]
    print(f"anchors CHANGELOG.md:23 present={a1}; CHANGELOG.md:77 floor((b-a)/6) present={a2}")
    with contextlib.redirect_stdout(io.StringIO()):
        rows = pc.main(["x"])
    def ids(pred, scope):
        rr = [r for r in rows if pred(r) and r["scope"] == scope]
        return len({(r["suite"], r["id"]) for r in rr}), len(rr), sorted({r["id"] for r in rr})
    for scope in ("positive", "negative"):
        n, k, l = ids(lambda r: r["cat"] == "x1m", scope)
        print(f"(1) {scope}: {n} fixtures / {k} lineage txs not materialized in chain.txs" + (f" {l}" if scope == "positive" else ""))
    n, k, l = ids(lambda r: r["cat"] == "g_lineage", "positive")
    print(f"(2) positive: {n} fixtures / {k} lineage SLNK OP_RETURNs absent from the materialized tx {l}")
    for scope in ("positive", "negative"):
        n, k, _ = ids(lambda r: r["cat"] == "x5", scope)
        n2, k2, l2 = ids(lambda r: r["cat"] == "x5b", scope)
        print(f"(3) {scope}: MTP-lock violations {n}; MTP floor((b-a)/6) stalls {n2} fixtures {l2[:6]}{'...' if len(l2) > 6 else ''}")
    g = subprocess.run([PY, "-P", "-s", str(HERE / "global_consistency.py")], capture_output=True, text=True).stdout
    g2 = next((l for l in g.splitlines() if l.startswith("G2 ")), "")
    print(f"(3) across non-exempt snapshots: {g2}")
    floor_neg = ids(lambda r: r["cat"] == "x5b", "negative")[0]
    mat_pos = ids(lambda r: r["cat"] == "x1m", "positive")[0] + ids(lambda r: r["cat"] == "g_lineage", "positive")[0]
    if a1 and (floor_neg or mat_pos or "226 keys" in g2):
        print(f"RESULT: CONFIRMED D23-FIX-10 wording overstates: {mat_pos} positive fixtures lack complete materialized name "
              f"histories, {floor_neg} non-exempt negatives violate the MTP floor((b-a)/6) spacing CHANGELOG.md:77 says is enforced, "
              f"and block MTPs are harmonized only within (not across) snapshots")
        return 0
    print("RESULT: NOT-CONFIRMED claims hold as worded")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
