#!/usr/bin/env python3
"""Slice D (draft.23, clean-room): cross-snapshot ("global") physics over ALL ChainView snapshots of all 9 suites.
A block hash commits to its header (hence its height via prev-hash links, and its MTP(11), a deterministic function of the
11 ancestor timestamps); a txid commits to the transaction's inputs and outputs. Therefore, across ANY two snapshots:
  G1 the same block hash must map to the same height        (blocks{} / tx.block_hash+confirmed_height / lineage)
  G2 the same block hash must carry the same MTP             (tx.block_time / lineage block_time / block_times[h] of it)
  G3 the same (txid, vout) must carry the same scriptPubKey  (txs outputs / lineage output_script_hex)
  G4 the same txid must spend the same inputs                (txs inputs prev outpoints, when both list inputs)
  G5 the same tip_hash must carry the same tip_header_time  (header field)
Cross-case differences cannot change a vector outcome (each case is evaluated alone) -> reported as cosmetic hygiene,
except within one step-array/trace timeline (see timeline_checker.py). Run from repo root."""
import collections, json, pathlib, sys
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cvload
from physical_checker import lineage_records, _confirmed

docs = cvload.load(pathlib.Path("."))
bh_h = collections.defaultdict(lambda: collections.defaultdict(set))
bh_m = collections.defaultdict(lambda: collections.defaultdict(set))
op_spk = collections.defaultdict(lambda: collections.defaultdict(set))
tx_ins = collections.defaultdict(lambda: collections.defaultdict(set))
tip_ht = collections.defaultdict(lambda: collections.defaultdict(set))
nsnap = 0
for snap in cvload.iter_snapshots(docs):
    if snap["scope"] in ("exempt", "schema_negative"):
        continue
    nsnap += 1
    ch = snap["chain"]; sid = (snap["suite"][:12], snap["id"], snap["where"])
    bt = ch.get("block_times") or {}
    for bh, h in (ch.get("blocks") or {}).items():
        bh_h[bh][h].add(sid)
        if str(h) in bt:
            bh_m[bh][bt[str(h)]].add(sid)
    if ch.get("tip_hash"):
        tip_ht[ch["tip_hash"]][ch.get("tip_header_time")].add(sid)
    for t, tx in (ch.get("txs") or {}).items():
        if not isinstance(tx, dict):
            continue
        if _confirmed(tx) and tx.get("block_hash"):
            bh_h[tx["block_hash"]][tx["confirmed_height"]].add(sid)
            if "block_time" in tx:
                bh_m[tx["block_hash"]][tx["block_time"]].add(sid)
        for vk, o in (tx.get("outputs") or {}).items():
            if isinstance(o, dict) and "script_pubkey_hex" in o:
                op_spk[(t, str(vk))][o["script_pubkey_hex"]].add(sid)
        if tx.get("inputs"):
            tx_ins[t][tuple(sorted((i.get("prev_txid"), i.get("prev_vout")) for i in tx["inputs"] if isinstance(i, dict)))].add(sid)
    for label, nm, rec in lineage_records(ch):
        for u in rec.get("updates") or []:
            if isinstance(u, dict):
                if u.get("block_hash") and "confirmed_height" in u:
                    bh_h[u["block_hash"]][u["confirmed_height"]].add(sid)
                    if "block_time" in u:
                        bh_m[u["block_hash"]][u["block_time"]].add(sid)
                if "output_script_hex" in u:
                    op_spk[(u.get("txid"), str(u.get("vout")))][u["output_script_hex"]].add(sid)
def report(name, d, show=4):
    bad = {k: v for k, v in d.items() if len(v) > 1}
    snaps = set()
    for v in bad.values():
        for s in v.values():
            snaps |= s
    ids = {(s[0], s[1]) for s in snaps}
    print(f"{name}: {len(bad)} keys with >1 value across non-exempt snapshots; {len(snaps)} snapshots / {len(ids)} fixtures involved")
    for k, v in list(bad.items())[:show]:
        print(f"   {str(k)[:70]} -> " + "; ".join(f"{str(val)[:28]} x{len(s)} (e.g. {sorted(s)[0][1]})" for val, s in list(v.items())[:4]))
print(f"non-exempt snapshots scanned: {nsnap}")
report("G1 block hash -> height", bh_h)
report("G2 block hash -> MTP", bh_m)
report("G3 (txid,vout) -> scriptPubKey", op_spk)
report("G4 txid -> input set", tx_ins)
report("G5 tip_hash -> tip_header_time", tip_ht)
