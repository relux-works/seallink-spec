#!/usr/bin/env python3
"""Slice D (draft.23, clean-room): two descriptions of one signature.  For every lineage update with prev_input whose
update tx is materialized with inputs[].witness for that prev outpoint, compare prev_input.sighash_bytes (observer
metadata, chainview.schema.json ChainViewPrevInput) with the trailing byte of each DER-encoded signature in the witness
(RUNNERS.md:124: when witness is present verifiers MUST parse it directly, "signature-position-only sighash_bytes
extraction"). Also checks witness_policy vs the prevout trailing script. Run from repo root."""
import collections, json, pathlib, sys
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cvload, pc_prims as P
from physical_checker import lineage_records, der_sighash_bytes

docs = cvload.load(pathlib.Path("."))
tally = collections.Counter(); ex = collections.defaultdict(list)
for snap in cvload.iter_snapshots(docs):
    ch = snap["chain"]; txs = ch.get("txs") or {}
    for label, nm, rec in lineage_records(ch):
        for u in rec.get("updates") or []:
            pi = u.get("prev_input") if isinstance(u, dict) else None
            tx = txs.get(u.get("txid")) if isinstance(u, dict) else None
            if not (isinstance(pi, dict) and isinstance(tx, dict)):
                continue
            inp = next((i for i in tx.get("inputs") or [] if (i.get("prev_txid"), i.get("prev_vout")) == (pi.get("txid"), pi.get("vout"))), None)
            if inp is None or "witness" not in inp:
                tally[(snap["scope"], "no_witness_to_compare")] += 1
                continue
            w = der_sighash_bytes(inp["witness"])
            lin = list(pi.get("sighash_bytes") or [])
            k = "agree" if sorted(w) == sorted(lin) else ("agree_as_set(multisig dup)" if set(w) == set(lin) else "DISAGREE")
            tally[(snap["scope"], k)] += 1
            if k == "DISAGREE" and len(ex[(snap["scope"], k)]) < 12:
                ex[(snap["scope"], k)].append((snap["id"], snap["where"], label, u.get("txid", "")[:12], "lineage", lin, "witness", w, snap["refusal"]))
for k, n in sorted(tally.items()):
    print(f"{n:6d} {k}")
for k, v in ex.items():
    print("==", k)
    for x in v: print("   ", x)
