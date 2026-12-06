#!/usr/bin/env python3
"""Slice D (draft.23, clean-room): how much each claimed invariant was actually exercised (non-exempt snapshots only)."""
import collections, pathlib, sys
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cvload
from physical_checker import lineage_records, _confirmed
docs = cvload.load(pathlib.Path("."))
c = collections.Counter()
for s in cvload.iter_snapshots(docs):
    if s["scope"] in ("exempt", "schema_negative"):
        continue
    c["snapshots"] += 1
    ch = s["chain"]; txs = ch.get("txs") or {}
    c["txs"] += len(txs)
    c["blocks_entries"] += len(ch.get("blocks") or {})
    for t, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        c["confirmed_txs"] += _confirmed(tx)
        c["tx_inputs(spend edges)"] += len(tx.get("inputs") or [])
        for o in (tx.get("outputs") or {}).values():
            c["outputs"] += 1
            c["spent_by_txid markers"] += bool(isinstance(o, dict) and o.get("spent_by_txid"))
            c["OP_RETURN outputs"] += bool(isinstance(o, dict) and str(o.get("script_pubkey_hex", "")).startswith("6a"))
        c["txs with opreturn_hex"] += "opreturn_hex" in tx
        c["txs with opreturns[]"] += "opreturns" in tx
    for label, nm, rec in lineage_records(ch):
        ups = [u for u in rec.get("updates") or [] if isinstance(u, dict)]
        c["lineage records"] += 1
        c["lineage updates (name-history prevout edges)"] += len(ups)
        c["lineage prev_input"] += sum(1 for u in ups if isinstance(u.get("prev_input"), dict))
    c["observation brackets"] += isinstance(ch.get("observation_bracket"), dict)
for k, v in c.items():
    print(f"{v:8d}  {k}")
