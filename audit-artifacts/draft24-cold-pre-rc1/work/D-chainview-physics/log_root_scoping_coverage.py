#!/usr/bin/env python3
"""Does ANY vector discriminate the post-custody-break 0x0b(log_seal) log_root_height >= h_seg scoping
(SPEC-05:110, D23-FIX-07b/D24-FIX-07)?  A discriminating fixture needs: a custody break at h_seg (non-owner-authored
owner_policy change), an owner-authored 0x0b AFTER it (h_c), a 0x14 checkpoint of the issuer's log with
h_cp >= h_c (so an UNSCOPED verifier closes it, SPEC-05:110(a)), and the log root h_cp1 < h_seg (so a SCOPED verifier exempts it).
Recomputed from fixture data only (lineage policies + prev_input sighash + witness binding; 0x14 spends of genesis seals)."""
import sys, os, json, struct, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_prims as P
d = json.load(open("vectors/security-conformance.json"))
rows = []
for c in d["cases"]:
    for loc, ch in [("inputs.chain", c["inputs"].get("chain"))] + [("steps[%d]" % i, s.get("chain")) for i, s in enumerate(c["inputs"].get("steps") or []) if isinstance(s, dict)]:
        if not isinstance(ch, dict): continue
        txs = ch.get("txs") or {}
        cp_heights = [t.get("confirmed_height") for t in txs.values() for o in (t.get("outputs") or {}).values()
                      if (lambda dd: dd and dd[0] == 0x14)(P.slnk_decode_outer(bytes.fromhex(o.get("script_pubkey_hex", "")))) and isinstance(t.get("confirmed_height"), int)]
        if not cp_heights: continue
        for n, lin in (ch.get("names") or {}).items():
            ups = lin.get("updates") or []
            breaks = []; zb = []
            for i, u in enumerate(ups):
                if i >= 1:
                    a = P.compile_policy(ups[i - 1].get("owner_policy")); b = P.compile_policy(u.get("owner_policy"))
                    pi = u.get("prev_input") or {}
                    oa = pi.get("sighash_bytes") is not None and set(pi["sighash_bytes"]) == {1} and P.compile_policy(pi.get("witness_policy")) == a
                    if a != b and not oa: breaks.append(u.get("confirmed_height"))
                frames = [x.get("script_pubkey_hex") for x in (u.get("opreturns") or [])] + ([u["opreturn_hex"]] if u.get("opreturn_hex") else [])
                t = txs.get(u.get("txid")) or {}
                frames += [o.get("script_pubkey_hex") for o in (t.get("outputs") or {}).values()]
                for f in frames:
                    dd = P.slnk_decode_outer(bytes.fromhex(f or ""))
                    if dd and dd[0] == 0x0b and len(dd[1]) == 42:
                        zb.append((u.get("confirmed_height"), struct.unpack("<Q", dd[1][33:41])[0]))
            if not breaks or not zb: continue
            h_seg1 = min(breaks)
            for (hconf, hc) in set(zb):
                if hconf is None or hconf < h_seg1: continue
                segs = [b for b in breaks if b <= hconf]; cur = max(segs)
                h_cp1 = min(cp_heights); h_head = max(cp_heights)
                disc = h_head >= hc and h_cp1 < cur
                rows.append((c["id"], loc, c["expected_verdict"], c["expected_refusal"], n, breaks, hconf, hc, h_cp1, h_head, disc))
seen = set()
for r in rows:
    if r[:2] in seen: continue
    seen.add(r[:2])
    print("%-62s %-9s %-16s %-22s breaks=%s 0x0b@%s h_c=%s h_cp1=%s h_head=%s DISCRIMINATING=%s" % (r[0], r[1], r[2], r[3], r[5], r[6], r[7], r[8], r[9], r[10]))
print("fixtures with post-break 0x0b and a 0x14 log:", len(seen), " discriminating:", sum(1 for r in rows if r[10]))
