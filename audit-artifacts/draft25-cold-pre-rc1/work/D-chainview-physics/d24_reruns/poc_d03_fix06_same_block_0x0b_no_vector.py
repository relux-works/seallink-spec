#!/usr/bin/env python3
"""D-03: D24-FIX-06 changed the Mode 2c/3 0x0b(role) back-date guard from 'inclusion_height <= h_intro' (draft.23) to
'inclusion_height < h_intro' + 'A same-block (inclusion_height == h_intro) ... MUST NEVER convict' (draft.24, SPEC-05 §6
item 4 (iii)), but no log_fraud vector places a 0x0b at the boundary, so the draft.23 rule and the draft.24 rule produce
identical outcomes on every vector. Heights are recomputed from fixture data: h_intro = confirmed height of the 0x14 tx
committing rec_b_inclusion.checkpoint (content_addr), h_b/h_a = heights of cp_b/cp_a txs, 0x0b heights from lineages."""
import os, sys, struct, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poc_common import *  # noqa

def frames0b(ch):
    out = []
    txs = ch.get("txs") or {}
    for nm, lin in (ch.get("names") or {}).items():
        for u in lin.get("updates") or []:
            t = txs.get(u.get("txid")) or {}
            fr = [o.get("script_pubkey_hex") for o in (t.get("outputs") or {}).values()] + [x.get("script_pubkey_hex") for x in (u.get("opreturns") or [])] + ([u["opreturn_hex"]] if u.get("opreturn_hex") else [])
            for f in fr:
                d = P.slnk_decode_outer(bytes.fromhex(f or ""))
                if d and d[0] == 0x0b and len(d[1]) == 42:
                    out.append(u.get("confirmed_height"))
    return sorted(set(h for h in out if isinstance(h, int)))

def main():
    old = subprocess.run(["git", "show", "945e99c:spec/SPEC-05-contracts-and-credentials.md"], capture_output=True, text=True, check=True).stdout
    new = open("spec/SPEC-05-contracts-and-credentials.md", encoding="utf-8").read()
    old_le = "inclusion_height <= h_intro" in old
    new_lt = "inclusion_height < h_intro" in new and "same-block (`inclusion_height == h_intro`)" in new
    print("draft.23 SPEC-05 has 'inclusion_height <= h_intro':", old_le, "| draft.24 has '< h_intro' + same-block MUST NEVER convict:", new_lt)
    cases = [c for c in security_cases() if c["runner"] == "log_fraud"]
    boundary = []; differ = []; n_rbi = n_win = 0
    for c in cases:
        ch = c["inputs"].get("chain") or {}; txs = ch.get("txs") or {}
        fp = c["inputs"].get("fraud") or {}; fp = fp.get("payload", fp)
        zb = frames0b(ch)
        h_of = lambda t: (txs.get(t) or {}).get("confirmed_height") if t else None
        rbi = fp.get("rec_b_inclusion")
        if isinstance(rbi, dict) and isinstance(rbi.get("checkpoint"), dict):
            n_rbi += 1
            ca = content_addr(rbi["checkpoint"]); h_intro = None
            for txid, t in txs.items():
                for o in (t.get("outputs") or {}).values():
                    d = P.slnk_decode_outer(bytes.fromhex(o.get("script_pubkey_hex", "")))
                    if d and d[0] == 0x14 and d[1][1:33].hex() == ca: h_intro = t.get("confirmed_height")
            cands = [h_intro] if h_intro is not None else []
        else:
            ha, hb = h_of(fp.get("cp_a_txid")), h_of(fp.get("cp_b_txid"))
            if hb is None: continue
            n_win += 1
            cands = list(range(ha, hb + 1)) if ha is not None else [hb]
        for z in zb:
            for hc in cands:
                if z == hc: boundary.append((c["id"], z, hc))
                if (z <= hc) != (z < hc): differ.append(c["id"])
    print("log_fraud fixtures: with rec_b_inclusion=%d, candidate-window=%d" % (n_rbi, n_win))
    print("0x0b confirmed exactly at an introduction/candidate height:", boundary)
    print("fixtures where '<=' (draft.23) and '<' (draft.24) disagree:", sorted(set(differ)))
    print("anchor SPEC-05 line:", line_of("spec/SPEC-05-contracts-and-credentials.md", "same-block (`inclusion_height == h_intro`)"))
    finish(old_le and new_lt and not boundary and not differ,
           "draft.24 flipped the 0x0b back-date guard to strict '<' (same-block never convicts) but 0 of %d log_fraud vectors place a 0x0b at "
           "h_intro / a candidate height, so the draft.23 '<=' rule passes every vector unchanged" % (n_rbi + n_win))

guard(main)
