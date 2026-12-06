#!/usr/bin/env python3
# draft.23 regression re-run of the draft.22 slice-D PoC (copied unchanged except this line; imports this directory's draft.23 cvload/pc_prims/physical_checker).
"""PoC D-03 (slice D, clean-room): two normative "authority" rules for ChainViewTx disagree, and a canonical REFUSE row
(`d14-b12-0x14-opreturn-at-vout1-refuse`) is only reproducible under one of them, on a fixture that describes vout 0/1
twice with different scripts (a vout collision the D22-FIX-18 claim says cannot exist in non-exempt fixtures).

Anchors:
  vectors/RUNNERS.md:117  "`txs[txid].outputs` (keyed by string decimal vout ...) is authoritative for ALL monetary value ...
                           and transaction `script_pubkey_hex` extraction."
  spec/SPEC-02-ledger-and-names.md:68  "`OP_RETURN` extraction precedence on `ChainViewTx` is strictly `opreturns[] > 6a
                           outputs{} > deprecated opreturn_hex` (positive fixtures and adapters use indexed `outputs[]` as
                           authoritative)."   conformance/schemas/chainview.schema.json:220 (same precedence), :233
  spec/SPEC-05-contracts-and-credentials.md:172  "`vout 0`: ALWAYS zero-value `SLNK 0x14 LOG_CHECKPOINT` `OP_RETURN`"
Prints one RESULT line; exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
from __future__ import annotations

import json
import pathlib
import sys

CID = "d14-b12-0x14-opreturn-at-vout1-refuse"


def frame_vouts_outputs_first(tx):
    return sorted(int(k) for k, o in (tx.get("outputs") or {}).items() if o.get("script_pubkey_hex", "").startswith("6a05534c4e4b14"))


def frame_vouts_opreturns_first(tx):
    if tx.get("opreturns"):
        return sorted(r["vout"] for r in tx["opreturns"] if r.get("script_pubkey_hex", "").startswith("6a05534c4e4b14"))
    return frame_vouts_outputs_first(tx)


def main() -> int:
    r = pathlib.Path("vectors/RUNNERS.md").read_text(encoding="utf-8").splitlines()
    s2 = pathlib.Path("spec/SPEC-02-ledger-and-names.md").read_text(encoding="utf-8").splitlines()
    s5 = pathlib.Path("spec/SPEC-05-contracts-and-credentials.md").read_text(encoding="utf-8").splitlines()
    a1 = "is authoritative for ALL monetary value" in r[116] and "script_pubkey_hex` extraction" in r[116]
    a2 = "strictly `opreturns[] > 6a outputs{} > deprecated opreturn_hex`" in s2[67]
    a3 = "`vout 0`: ALWAYS zero-value `SLNK 0x14 LOG_CHECKPOINT`" in s5[171]
    print(f"anchors RUNNERS.md:117={a1} SPEC-02:68={a2} SPEC-05:172={a3}")
    sec = json.loads(pathlib.Path("vectors/security-conformance.json").read_bytes())
    case = next(c for c in sec["cases"] if c["id"] == CID)
    print(f"case {CID}: runner={case['runner']} expected={case['expected_verdict']}/{case['expected_refusal']}")
    ch = case["inputs"]["chain"]
    hits = []
    for t, tx in ch["txs"].items():
        if tx.get("opreturns"):
            of = frame_vouts_outputs_first(tx)
            rf = frame_vouts_opreturns_first(tx)
            outs = {k: o["script_pubkey_hex"][:24] for k, o in tx["outputs"].items()}
            print(f"  tx {t[:16]} outputs{{}}={outs}")
            print(f"     opreturns[]={[(x['vout'], x['script_pubkey_hex'][:24]) for x in tx['opreturns']]}")
            print(f"     0x14 frame vout under RUNNERS:117 (outputs authoritative) = {of};  under SPEC-02:68 (opreturns[] first) = {rf}")
            coll = [x["vout"] for x in tx["opreturns"] if str(x["vout"]) in tx["outputs"] and tx["outputs"][str(x["vout"])]["script_pubkey_hex"] != x["script_pubkey_hex"]]
            if of != rf and coll:
                hits.append((t, of, rf, coll))
    if a1 and a2 and a3 and hits and case["expected_refusal"] == "CHAIN_FRAME_INVALID":
        t, of, rf, coll = hits[0]
        print(f"RESULT: CONFIRMED {CID} expects CHAIN_FRAME_INVALID only if opreturns[] (frame at vout {rf}) overrides outputs{{}} "
              f"(frame at vout {of}, as SPEC-05:172 requires); vout {coll} is described with two different scripts")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
