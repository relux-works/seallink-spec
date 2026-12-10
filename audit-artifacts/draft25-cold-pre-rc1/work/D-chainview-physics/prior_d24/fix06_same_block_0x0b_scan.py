#!/usr/bin/env python3
"""D24-FIX-06 coverage: SPEC-05 §6 item 4 (iii) 'a same-block (inclusion_height == h_intro) ... 0x0b(role) break MUST NEVER
convict an honest log'. Recompute, for every log_fraud fixture, h_intro (confirmed height of the 0x14 tx committing
rec_b_inclusion.checkpoint) and every 0x0b frame height on any lineage; report equality / adjacency."""
import sys, os, json, hashlib, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_prims as P
def jcs(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
d = json.load(open("vectors/security-conformance.json"))
n = 0; eq = []; near = []
for c in d["cases"]:
    if c["runner"] != "log_fraud": continue
    inp = c["inputs"]; ch = inp.get("chain") or {}; txs = ch.get("txs") or {}
    fr = inp.get("fraud") or {}; fp = fr.get("payload", fr)
    rbi = fp.get("rec_b_inclusion")
    if not isinstance(rbi, dict): continue
    cp = rbi.get("checkpoint")
    if not isinstance(cp, dict): continue
    ca = hashlib.sha256(jcs(cp)).hexdigest()
    h_intro = None
    for txid, t in txs.items():
        for o in (t.get("outputs") or {}).values():
            dd = P.slnk_decode_outer(bytes.fromhex(o.get("script_pubkey_hex", "")))
            if dd and dd[0] == 0x14 and dd[1][1:33].hex() == ca:
                h_intro = t.get("confirmed_height")
    zb = []
    for nm, lin in (ch.get("names") or {}).items():
        for u in lin.get("updates") or []:
            t = txs.get(u.get("txid")) or {}
            frames = [o.get("script_pubkey_hex") for o in (t.get("outputs") or {}).values()] + [x.get("script_pubkey_hex") for x in (u.get("opreturns") or [])] + ([u["opreturn_hex"]] if u.get("opreturn_hex") else [])
            for f in frames:
                dd = P.slnk_decode_outer(bytes.fromhex(f or ""))
                if dd and dd[0] == 0x0b and len(dd[1]) == 42:
                    zb.append(u.get("confirmed_height"))
    n += 1
    if h_intro is not None and h_intro in zb: eq.append((c["id"], c["expected_verdict"], c["expected_refusal"], h_intro, sorted(set(zb))))
    elif h_intro is not None and any(abs((z or 0) - h_intro) <= 1 for z in zb): near.append((c["id"], c["expected_verdict"], c["expected_refusal"], h_intro, sorted(set(zb))))
print("log_fraud fixtures with rec_b_inclusion:", n)
print("0x0b confirmed exactly at h_intro (same-block guard exercised):", len(eq))
for e in eq: print("   ", e)
print("0x0b at h_intro +/- 1:", len(near))
for e in near: print("   ", e)

# ---- extension: fixtures WITHOUT rec_b_inclusion (candidate window [h_a, h_b], SPEC-05 §6 item 4 (iii))
print("\n-- fixtures without rec_b_inclusion: 0x0b heights vs candidate window [h_a, h_b] --")
m = 0; inwin = []
for c in d["cases"]:
    if c["runner"] != "log_fraud": continue
    inp = c["inputs"]; ch = inp.get("chain") or {}; txs = ch.get("txs") or {}
    fr = inp.get("fraud") or {}; fp = fr.get("payload", fr)
    if isinstance(fp.get("rec_b_inclusion"), dict): continue
    def h_of(txid):
        t = txs.get(txid) or {}
        return t.get("confirmed_height")
    ha = h_of(fp.get("cp_a_txid")) if fp.get("cp_a_txid") else None
    hb = h_of(fp.get("cp_b_txid")) if fp.get("cp_b_txid") else None
    if hb is None: continue
    zb = []
    for nm, lin in (ch.get("names") or {}).items():
        for u in lin.get("updates") or []:
            t = txs.get(u.get("txid")) or {}
            frames = [o.get("script_pubkey_hex") for o in (t.get("outputs") or {}).values()] + [x.get("script_pubkey_hex") for x in (u.get("opreturns") or [])] + ([u["opreturn_hex"]] if u.get("opreturn_hex") else [])
            for f in frames:
                dd = P.slnk_decode_outer(bytes.fromhex(f or ""))
                if dd and dd[0] == 0x0b and len(dd[1]) == 42:
                    zb.append(u.get("confirmed_height"))
    m += 1
    lo = ha if ha is not None else None
    hit = [z for z in zb if z is not None and ((lo is not None and lo <= z <= hb) or (lo is None and z == hb))]
    if hit: inwin.append((c["id"], c["expected_verdict"], c["expected_refusal"], ha, hb, sorted(set(zb))))
print("fixtures:", m, " with a 0x0b inside [h_a, h_b] (or == h_b at genesis):", len(inwin))
for e in inwin: print("   ", e)
