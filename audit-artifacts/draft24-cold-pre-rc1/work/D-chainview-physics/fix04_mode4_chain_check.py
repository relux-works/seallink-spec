#!/usr/bin/env python3
"""D24-FIX-04 Mode 4 fixtures: recompute on-chain bindings from fixture data only:
cp_prev_txid 0x14 commitment == content_addr(cp_prev); cp_next tx spends (cp_prev_txid, 1|handover_next_vout);
cp_next tx 0x14 commitment == SHA256(cp_next_raw_hex bytes) (raw) or content_addr(cp_next) (structured); vout-1 script of cp_prev."""
import sys, os, json, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_prims as P
def jcs(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
for line in open(sys.argv[1]):
    c = json.loads(line)
    if not c["id"].startswith("d24-fix04"): continue
    inp = c["inputs"]; ch = inp["chain"]; txs = ch["txs"]
    fr = inp["fraud"]; fp = fr.get("payload", fr)
    print("==", c["id"], c["expected_verdict"], c["expected_refusal"], "| mode", fp.get("fraud_mode"))
    def com_of(txid):
        t = txs.get(txid) or {}
        for o in (t.get("outputs") or {}).values():
            d = P.slnk_decode_outer(bytes.fromhex(o.get("script_pubkey_hex", "")))
            if d and d[0] == 0x14: return d[1][1:33].hex()
        return None
    cpp = fp.get("cp_prev"); cpt = fp.get("cp_prev_txid")
    if cpp:
        print("   cp_prev seq=%s terminal=%s log=%s ho_vout=%s  commit_ok=%s" % (cpp["payload"].get("seq"), cpp["payload"].get("terminal"), cpp["payload"].get("log_id", "")[:10],
              cpp["payload"].get("handover_next_vout"), com_of(cpt) == hashlib.sha256(jcs(cpp)).hexdigest()))
        v1 = ((txs.get(cpt) or {}).get("outputs") or {}).get("1")
        print("   cp_prev vout1 spk=%s spent_by=%s" % ((v1 or {}).get("script_pubkey_hex", "")[:20], (v1 or {}).get("spent_by_txid", "")[:10]))
    nt = fp.get("cp_next_txid")
    t = txs.get(nt) or {}
    ins = [(i["prev_txid"][:10], i["prev_vout"]) for i in t.get("inputs") or []]
    if fp.get("cp_next_raw_hex") is not None:
        want = hashlib.sha256(bytes.fromhex(fp["cp_next_raw_hex"])).hexdigest(); kind = "raw"
    elif fp.get("cp_next"):
        want = hashlib.sha256(jcs(fp["cp_next"])).hexdigest(); kind = "structured"
    else:
        want = None; kind = "?"
    print("   cp_next(%s) tx=%s h=%s ins=%s commit_ok=%s spends_prev_vout=%s" % (kind, (nt or "")[:10], t.get("confirmed_height"), ins, com_of(nt) == want,
          [v for (tx, v) in ins if cpt and tx == cpt[:10]]))
