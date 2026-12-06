#!/usr/bin/env python3
"""Re-check of draft.21 M-12 (slice D, clean-room): lineage records vs txs[] materialization and precedence.

draft.21 M-12: "1,538 of 1,539 REFUSE fixtures are not materialized in txs; 68 reference lineage outputs their tx lacks.
No precedence rule between lineage records and txs (RUNNERS:115 says outputs is authoritative)."
draft.22 text: vectors/RUNNERS.md:117 "For Namecoin name-history lookups, `names[name].updates[]` and
`name_registrations[name][].updates[]` records are authoritative for name-output history (even in minimal negative
`REFUSE` snapshots that omit non-essential `txs[]` materialization)."
CONFIRMED (exit 0) only if the M-12 defect persists: a present tx contradicts / lacks its lineage output, OR the
precedence sentence is absent. Otherwise NOT-CONFIRMED (exit 1) with the re-measured counts."""
from __future__ import annotations

import collections
import json
import pathlib
import sys


def main() -> int:
    r117 = pathlib.Path("vectors/RUNNERS.md").read_text(encoding="utf-8").splitlines()[116]
    prec = "records are authoritative for name-output history" in r117
    sec = json.loads(pathlib.Path("vectors/security-conformance.json").read_bytes())
    tab = collections.Counter()
    upd = collections.Counter()
    bad = []
    for c in sec["cases"]:
        ch = (c.get("inputs") or {}).get("chain")
        if not isinstance(ch, dict):
            continue
        txs = ch.get("txs") or {}
        lins = list((ch.get("names") or {}).values()) + [l for ls in (ch.get("name_registrations") or {}).values() for l in ls or []]
        st = collections.Counter()
        for l in lins:
            for u in l.get("updates") or []:
                tx = txs.get(u.get("txid"))
                if tx is None:
                    st["tx_absent"] += 1
                else:
                    o = (tx.get("outputs") or {}).get(str(u.get("vout")))
                    k = "output_missing" if o is None else ("script_mismatch" if o.get("script_pubkey_hex") != u.get("output_script_hex") else "ok")
                    st[k] += 1
                    if k != "ok":
                        bad.append((c["id"], u.get("txid", "")[:12], k))
        if not st:
            continue
        v = "ADMIT*" if c["expected_verdict"].startswith("ADMIT") else c["expected_verdict"]
        cls = "materialized" if set(st) == {"ok"} else ("present_tx_contradicts_lineage" if st["output_missing"] or st["script_mismatch"] else "lineage_txs_omitted")
        tab[(v, cls)] += 1
        for k, n in st.items():
            upd[(v, k)] += n
    for k, n in sorted(tab.items()):
        print(f"  cases {k}: {n}")
    for k, n in sorted(upd.items()):
        print(f"  lineage updates {k}: {n}")
    print(f"RUNNERS.md:117 lineage-authority sentence present: {prec}")
    if bad or not prec:
        print(f"RESULT: CONFIRMED M-12 persists: {len(bad)} present txs contradict their lineage output; precedence defined={prec}")
        return 0
    omitted = sum(n for (v, cls), n in tab.items() if cls == "lineage_txs_omitted")
    print(f"RESULT: NOT-CONFIRMED 0 present txs contradict lineage outputs (was 68) and RUNNERS.md:117 now makes lineage records "
          f"authoritative; {omitted} case chains still omit lineage txs (permitted by that sentence)")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
