#!/usr/bin/env python3
"""D24-FIX-09 arithmetic: every ChainViewOutput with absent_from_utxo set; creation height, spender (if any), tip distance.
SPEC-02:68: adapters emit absent_from_utxo=true when both gettxout modes return null AND either the bounded cold scan
(<=256 blocks) finds no spender OR an unhinted simple revocable seal was spent >256 blocks after creation."""
import sys, os, json, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_load as L
snaps, meta = L.load_all(os.getcwd())
rows = collections.Counter(); ex = []
for s in snaps:
    if s.scope == "schema-negative": continue
    txs = s.chain.get("txs") or {}; tip = s.chain.get("tip_height")
    for txid, t in txs.items():
        for vk, o in (t.get("outputs") or {}).items():
            if "absent_from_utxo" not in o: continue
            h0 = t.get("confirmed_height")
            sp = o.get("spent_by_txid"); sh = (txs.get(sp) or {}).get("confirmed_height") if sp else None
            if sp is None:
                for t2id, t2 in txs.items():
                    if any((i.get("prev_txid"), i.get("prev_vout")) == (txid, int(vk)) for i in t2.get("inputs") or []):
                        sp, sh = t2id, t2.get("confirmed_height")
            gap = (sh - h0) if (isinstance(sh, int) and isinstance(h0, int)) else None
            age = (tip - h0) if isinstance(h0, int) and isinstance(tip, int) else None
            key = (o["absent_from_utxo"], "spender_materialized" if sh is not None else ("spender_listed_unmaterialized" if sp else "no_spender"),
                   ">256" if (gap is not None and gap > 256) else ("<=256" if gap is not None else "-"),
                   "exempt" if s.exempt else s.scope)
            rows[key] += 1
            if gap is not None and gap > 256 or (age is not None and age > 256 and sh is None):
                ex.append((s.case_id, s.locator, s.scope, s.refusal, txid[:10], vk, h0, sh, gap, age))
for k, v in sorted(rows.items(), key=str): print(v, k)
print("examples (gap>256 or unspent-by-materialized with age>256):", len(ex))
for e in ex[:25]: print("  ", e)
