#!/usr/bin/env python3
"""Slice D (draft.23, clean-room) survey: for every 0x13 VOLUNTARY_REBIND frame in every ChainView, is b2_reg
(the committed registration outpoint) present in names[]/name_registrations[] as a lineage registration, and what does
the materialized b2_reg tx (if any) show? Supports the D23-FIX-02 coverage note (SPEC-04:244 (iii) "When b2_reg is
missing from names[] ..."). Run from repo root."""
import collections, json, pathlib, sys
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cvload, pc_prims as P

def frames13(ch):
    for t, tx in (ch.get("txs") or {}).items():
        for vk, o in (tx.get("outputs") or {}).items():
            spk = (o or {}).get("script_pubkey_hex", "")
            if spk.startswith("6a05534c4e4b13"):
                b = bytes.fromhex(spk)
                ln = b[7]; p = b[8:8 + ln]
                if len(p) >= 74:
                    yield t, p[33:65].hex(), int.from_bytes(p[65:69], "little")

docs = cvload.load(pathlib.Path("."))
tally = collections.Counter(); examples = collections.defaultdict(list)
for snap in cvload.iter_snapshots(docs):
    ch = snap["chain"]
    regs = {}
    for label, nm, rec in __import__("physical_checker").lineage_records(ch):
        r = rec.get("registration") or {}
        regs[(r.get("txid"), r.get("vout"))] = (nm, rec)
    for t13, b2, v in frames13(ch):
        inn = (b2, v) in regs
        tx = (ch.get("txs") or {}).get(b2)
        kind = "absent"
        if isinstance(tx, dict):
            o = (tx.get("outputs") or {}).get(str(v))
            pn = P.parse_name_script((o or {}).get("script_pubkey_hex", "")) if o else None
            kind = f"tx:{pn['op']}" if pn else "tx:non-name"
        absent = b2 in (ch.get("absent_txids") or [])
        key = (snap["scope"], "b2_in_names" if inn else "b2_NOT_in_names", kind, "absent_txids" if absent else "-")
        tally[key] += 1
        if len(examples[key]) < 6:
            examples[key].append(snap["id"])
for k, n in sorted(tally.items()):
    print(f"{n:5d} {k}  e.g. {examples[k]}")
