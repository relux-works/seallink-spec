#!/usr/bin/env python3
"""Detail every S3 (witness not bound to prevout) hit: is the tx an SLNK anchoring tx (Witness Profile W, SPEC-02 §5.1)
or referenced as a seal/anchor/linkage tx by the case inputs?"""
import sys, os, json, gzip, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_load as L, d_prims as P
res = json.load(gzip.open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "check_chainview_physics_results.json.gz"), "rt"))
want = {}
for r in res["results"]:
    for i, k, d in r["supp"]:
        if i == "S3" and k.endswith("not_bound_to_prevout"):
            want.setdefault((r["case_id"], r["locator"]), []).append(d)
snaps, meta = L.load_all(os.getcwd(), {"security-conformance.json"})
W_ACTIONS = {0x01,0x02,0x04,0x05,0x07,0x08,0x09,0x0a,0x0c,0x0d,0x0e,0x0f,0x11,0x12,0x13,0x14}
def refs(o, out, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "chain": continue
            if isinstance(v, str) and len(v) == 64:
                out.setdefault(v, []).append(path + "/" + k)
            refs(v, out, path + "/" + k)
    elif isinstance(o, list):
        for i, v in enumerate(o): refs(v, out, path + "[%d]" % i)
for s in snaps:
    key = (s.case_id, s.locator)
    if key not in want: continue
    txs = s.chain.get("txs") or {}
    r = {}; refs(s.ctx, r)
    if s.case_ctx is not s.ctx: refs(s.case_ctx, r)
    print("==", s.case_id, s.locator, s.scope, s.verdict, s.refusal, "runner", s.runner)
    for d in want[key]:
        t = txs[d["txid"]]
        acts = []
        for vk, o in (t.get("outputs") or {}).items():
            spk = bytes.fromhex(o.get("script_pubkey_hex", ""))
            if P.is_slnk(spk) and len(spk) > 6: acts.append("0x%02x" % spk[6])
        for o in t.get("opreturns") or []:
            spk = bytes.fromhex(o.get("script_pubkey_hex", ""))
            if P.is_slnk(spk) and len(spk) > 6: acts.append("0x%02x" % spk[6])
        inp = t["inputs"][d["input"]]
        pspk = None
        pt = txs.get(inp["prev_txid"])
        if pt: 
            o = (pt.get("outputs") or {}).get(str(inp["prev_vout"]))
            if o: pspk = o.get("script_pubkey_hex")
        if pspk is None: pspk = inp.get("prevout_script_pubkey_hex")
        w = inp.get("witness") or []
        tr = P.trailing_spk(bytes.fromhex(pspk))
        detail = ""
        if P.is_p2wpkh(tr) and len(w) == 2:
            detail = "hash160(w[1])=%s spk_hash=%s" % (P.hash160(bytes.fromhex(w[1])).hex()[:12], tr[2:22].hex()[:12])
        elif P.is_p2wpkh(tr):
            detail = "p2wpkh witness len %d" % len(w)
        elif P.is_p2wsh(tr) and w:
            detail = "sha256(ws)=%s spk=%s" % (P.sha256(bytes.fromhex(w[-1])).hex()[:12], tr[2:34].hex()[:12])
        wact = sorted(set(a for a in acts if int(a, 16) in W_ACTIONS))
        print("   tx %s h=%s SLNK=%s W-anchor=%s input#%d prev=%s:%d prevspk=%s.. %s | case refs tx: %s | refs prevout tx: %s" % (
            d["txid"][:12], t.get("confirmed_height"), acts, bool(wact), d["input"], inp["prev_txid"][:12], inp["prev_vout"], pspk[:16], detail,
            r.get(d["txid"], [])[:3], r.get(inp["prev_txid"], [])[:3]))
    print("   note:", (s.case_ctx and "") or "", )
