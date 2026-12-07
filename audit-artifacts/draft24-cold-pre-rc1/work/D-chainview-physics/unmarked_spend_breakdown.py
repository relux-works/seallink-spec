#!/usr/bin/env python3
"""Breakdown of confirmed spends whose materialized prevout output carries no spent_by_txid (reverse pointer)."""
import sys, os, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_load as L, d_prims as P
snaps, meta = L.load_all(os.getcwd())
c = collections.Counter(); ex = []
for s in snaps:
    if s.scope == "schema-negative": continue
    ch = s.chain; txs = ch.get("txs") or {}
    edges = []
    for txid, tx in txs.items():
        if isinstance(tx.get("confirmed_height"), int):
            for i in tx.get("inputs") or []:
                edges.append(((i.get("prev_txid"), i.get("prev_vout")), txid, "txs.inputs"))
    for n, lin in (ch.get("names") or {}).items():
        for u in lin.get("updates") or []:
            pi = u.get("prev_input")
            if isinstance(pi, dict) and isinstance(u.get("confirmed_height"), int):
                edges.append(((pi.get("txid"), pi.get("vout")), u.get("txid"), "lineage.prev_input"))
    seen = set()
    for op, sp, src in edges:
        if (op, sp) in seen: continue
        seen.add((op, sp))
        pt = txs.get(op[0])
        if not isinstance(pt, dict) or not isinstance(pt.get("outputs"), dict): continue
        o = pt["outputs"].get(str(op[1]))
        if not isinstance(o, dict): continue
        if "spent_by_txid" not in o:
            spk = bytes.fromhex(o.get("script_pubkey_hex", ""))
            kind = "name" if P.parse_cnamescript(spk) else ("p2wpkh" if P.is_p2wpkh(spk) else ("p2wsh" if P.is_p2wsh(spk) else "other"))
            sp_in_txs = sp in txs and any((i.get("prev_txid"), i.get("prev_vout")) == op for i in txs[sp].get("inputs") or [])
            key = ("exempt" if s.exempt else s.scope, src if not sp_in_txs else "materialized_input", kind)
            c[key] += 1
            if sp_in_txs and len(ex) < 400: ex.append((s.case_id, s.locator, s.scope, s.exempt, op[0][:12], op[1], sp[:12], kind))
for k, v in sorted(c.items()): print(v, k)
mi = [e for e in ex]
print("materialized-input unmarked examples (first 20 of %d):" % len(mi))
for e in mi[:20]: print("  ", e)
print("distinct snapshots with materialized-input unmarked:", len(set((e[0], e[1]) for e in mi)))
