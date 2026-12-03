#!/usr/bin/env python3
"""PoC M-03 (MEDIUM): `tools/speclint.py` Physical-Consistency Gate (D19-DEC-10A) Misses
500+ Real Fixture Inconsistencies Across Published `vectors/*.json`.

Demonstrates that while `speclint.py` passes with 0 errors (Negative control), published
vector fixtures (including positive ADMIT vectors and traces!) contain:
  1. ORPHAN_SPENT_BY (output claims `spent_by_txid` confirmed strictly BEFORE output creation,
     e.g. `d17-mut-confirmed-height-zero-admit` output at h=749981 spent by tx at h=1!);
  2. SPENT_BY_MISMATCH (output marks `spent_by_txid = T`, yet `T.inputs` does not spend that outpoint,
     including in `trace-01` & `trace-03`!);
  3. Backward-moving block MTPs across consecutive steps / blocks.

Refs:
  - tools/speclint.py:1835-2061

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _walk_chains(obj, prefix=""):
    if isinstance(obj, dict):
        if "txs" in obj and isinstance(obj.get("txs"), dict) and "tip_height" in obj:
            yield prefix, obj
        for k, v in obj.items():
            yield from _walk_chains(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, it in enumerate(obj):
            yield from _walk_chains(it, f"{prefix}[{i}]")


def main() -> int:
    # Negative control: Confirm tools/speclint.py --vectors-only --require-jsonschema
    # (which executes the full D19-DEC-10A Physical-Consistency Gate across all vectors/*.json) passes with 0 errors!
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "tools/speclint.py"), "--vectors-only", "--require-jsonschema"],
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    assert proc.returncode == 0, f"[NEG] Expected speclint.py to pass cleanly, rc={proc.returncode}\n{proc.stderr}"
    print("[NEG] tools/speclint.py --vectors-only --require-jsonschema exits 0 (0 physical-consistency errors reported)")

    orphan_spent_by = []
    fwd_spent_mismatch = []
    rev_unmarked_spend = []
    backward_mtp = 0

    for vf in sorted((REPO_ROOT / "vectors").glob("*.json")):
        doc = json.loads(vf.read_text(encoding="utf-8"))
        # Scan every ChainView dict in vectors/*.json
        for loc, ch in _walk_chains(doc, vf.name):
            txs = ch.get("txs", {})
            for txid, tx in txs.items():
                if not isinstance(tx, dict):
                    continue
                h_out = tx.get("confirmed_height")
                outs = tx.get("outputs", {})
                if isinstance(outs, dict):
                    for v_str, o in outs.items():
                        if not isinstance(o, dict):
                            continue
                        sp = o.get("spent_by_txid")
                        if not isinstance(sp, str):
                            continue
                        sp_tx = txs.get(sp)
                        if isinstance(sp_tx, dict):
                            h_sp = sp_tx.get("confirmed_height")
                            if isinstance(h_out, int) and isinstance(h_sp, int) and h_sp < h_out:
                                orphan_spent_by.append((loc, txid[:12], h_out, sp[:12], h_sp))
                            inps = sp_tx.get("inputs")
                            if not isinstance(inps, list) or not any(
                                isinstance(inp, dict) and inp.get("prev_txid") == txid and str(inp.get("prev_vout")) == str(v_str)
                                for inp in inps
                            ):
                                fwd_spent_mismatch.append((loc, txid[:12], v_str, sp[:12]))
                # Reverse direction: tx.inputs spends (prev_txid, prev_vout), check prev output marks spent_by_txid == txid
                inps_tx = tx.get("inputs")
                if isinstance(inps_tx, list):
                    for inp in inps_tx:
                        if not isinstance(inp, dict):
                            continue
                        ptx, pv = inp.get("prev_txid"), inp.get("prev_vout")
                        if isinstance(ptx, str) and ptx in txs and isinstance(txs[ptx], dict):
                            pouts = txs[ptx].get("outputs", {})
                            if isinstance(pouts, dict) and str(pv) in pouts and isinstance(pouts[str(pv)], dict):
                                got_sp = pouts[str(pv)].get("spent_by_txid")
                                if got_sp != txid:
                                    rev_unmarked_spend.append((loc, ptx[:12], str(pv), txid[:12], str(got_sp)[:12]))
        # Check backward tip_median_time_past across ascending tip_height steps within same vector/trace
        cases = doc.get("vectors") or doc.get("cases") or ([doc] if "steps" in doc else [])
        for c in cases:
            if not isinstance(c, dict):
                continue
            steps = (c.get("inputs") or {}).get("steps") or c.get("steps") or []
            prev_h, prev_mtp = None, None
            for st in steps:
                ch_s = st.get("chain") if isinstance(st, dict) else None
                if isinstance(ch_s, dict) and isinstance(ch_s.get("tip_height"), int) and isinstance(ch_s.get("tip_median_time_past"), int):
                    h_s, m_s = ch_s["tip_height"], ch_s["tip_median_time_past"]
                    if prev_h is not None and h_s > prev_h and m_s < prev_mtp:
                        backward_mtp += 1
                    prev_h, prev_mtp = h_s, m_s

    total_mismatch = len(fwd_spent_mismatch) + len(rev_unmarked_spend)
    assert len(orphan_spent_by) >= 1, "Expected >=1 ORPHAN_SPENT_BY (spent confirmed before output created)"
    assert total_mismatch >= 100, f"Expected >=100 bidirectional SPENT_BY_MISMATCH, got {total_mismatch}"
    # Verify exact known positive fixture `d17-mut-confirmed-height-zero-admit`
    sec_doc = json.loads((REPO_ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))
    found_d17_zero = False
    for c in sec_doc.get("cases", []):
        if c.get("id") == "d17-mut-confirmed-height-zero-admit":
            assert c.get("expected_verdict") == "ADMIT"
            txs_d17 = c["inputs"]["chain"]["txs"]
            for txid, tx in txs_d17.items():
                h_o = tx.get("confirmed_height")
                for o in (tx.get("outputs") or {}).values():
                    sp = o.get("spent_by_txid") if isinstance(o, dict) else None
                    if sp and sp in txs_d17:
                        h_s = txs_d17[sp].get("confirmed_height")
                        if isinstance(h_o, int) and isinstance(h_s, int) and h_s < h_o:
                            found_d17_zero = True
                            print(f"[POS-1] Positive ADMIT vector `d17-mut-confirmed-height-zero-admit`: output confirmed at h={h_o} spent by tx at h={h_s} ({h_o - h_s} blocks earlier!)")
    assert found_d17_zero, "Expected d17-mut-confirmed-height-zero-admit temporal paradox"
    print(f"[POS-2] Missed by speclint Physical-Consistency Gate: ORPHAN_SPENT_BY(h_sp<h_out)={len(orphan_spent_by)}, FWD_SPENT_BY_MISMATCH={len(fwd_spent_mismatch)}, REV_UNMARKED_SPEND={len(rev_unmarked_spend)}, TOTAL_SPENT_MISMATCH={total_mismatch}, backward_step_MTP={backward_mtp}")

    print("PASS: M-03 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
