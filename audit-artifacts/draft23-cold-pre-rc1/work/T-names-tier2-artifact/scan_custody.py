#!/usr/bin/env python3
"""Corpus-wide scan of every ChainView name lineage in vectors/*.json (clean-room: vectors only).

For each lineage (any dict with `registration` + `updates[]`) it derives, from SPEC-02 §3.3:
  - custody breaks: an owner_policy change (trailing spk change) whose prev_input is not all
    SIGHASH_ALL (sighash_bytes != [1,...]) or whose previous owner_policy is unsupported_script;
  - owner-authored 0x0b frames (self-update, all SIGHASH_ALL) and their h_c;
and reports (a) lineages with >= 2 custody breaks (multi-break h_seg definition),
(b) post-break owner-authored 0x0b frames by h_c class: < reg_h, [reg_h, h_seg_first), [h_seg_first, h_seg_latest), >= h_seg_latest.
Writes scan_custody.json and prints a summary.  Exit 0.
"""
import json, os, sys, glob, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import t2lib as L

W = os.path.dirname(os.path.abspath(__file__))

def tail_of(spk_hex):
    try:
        b = bytes.fromhex(spk_hex)
    except (ValueError, TypeError):
        return "<nonhex>"
    p = L.spec_cnamescript(b)
    return None if p is None else p["tail"].hex()

def frames_of(u, txs):
    hx = []
    if u.get("opreturn_hex"): hx.append(u["opreturn_hex"])
    for o in (u.get("opreturns") or []):
        if isinstance(o, dict):
            hx.append(o.get("script_hex") or o.get("hex") or "")
        elif isinstance(o, str): hx.append(o)
    t = txs.get(u.get("txid")) if isinstance(txs, dict) else None
    if t and isinstance(t.get("outputs"), dict):
        for _, o in sorted(t["outputs"].items(), key=lambda kv: int(kv[0])):
            s = o.get("script_pubkey_hex", "")
            if s.startswith("6a05534c4e4b"): hx.append(s)
    out = []
    for h in hx:
        try:
            b = bytes.fromhex(h) if h else b""
        except (ValueError, TypeError):
            continue
        if len(b) == 50 and b[:7] == bytes.fromhex("6a05534c4e4b0b") and b[7] == 0x2a:
            out.append(("0x0b", int.from_bytes(b[8+33:8+41], "little")))
    return sorted(set(out))

def walk(o, path, sink, txs_ctx):
    if isinstance(o, dict):
        txs = o.get("txs", txs_ctx) if isinstance(o.get("txs"), dict) else txs_ctx
        if isinstance(o.get("names"), dict):
            for nm, lin in o["names"].items():
                if isinstance(lin, dict) and isinstance(lin.get("updates"), list) and lin["updates"]:
                    sink.append((path + "/names/" + nm, nm, lin, txs or {}))
        for k, v in o.items():
            if k != "names": walk(v, path + "/" + k, sink, txs)
    elif isinstance(o, list):
        for i, v in enumerate(o): walk(v, path + "/%d" % i, sink, txs_ctx)

def analyse(nm, lin, txs):
    ups = lin["updates"]
    try:
        reg_h = ups[0]["confirmed_height"]
    except Exception:
        return None
    breaks = []; frames = []; prev_tail = None; prev_unsupported = False
    for i, u in enumerate(ups):
        t = tail_of(u.get("output_script_hex", "")) if u.get("output_script_hex") else None
        op = u.get("owner_policy") or {}
        if i == 0:
            prev_tail = t; prev_unsupported = (op.get("kind") == "unsupported_script"); continue
        sh = (u.get("prev_input") or {}).get("sighash_bytes")
        shall = bool(sh) and all(x == 1 for x in sh)
        rotated = (t != prev_tail)
        if prev_unsupported or (rotated and not shall):
            breaks.append(u["confirmed_height"])
        oa = (not rotated) and shall and not prev_unsupported
        if oa:
            for f in frames_of(u, txs):
                frames.append((u["confirmed_height"], f[1], len(breaks)))
        prev_tail = t; prev_unsupported = (op.get("kind") == "unsupported_script")
    return {"reg_h": reg_h, "breaks": breaks, "frames": frames}

def main():
    stats = collections.Counter(); rows = []
    for vf in sorted(glob.glob("vectors/*.json")):
        d = json.load(open(vf))
        cases = d.get("cases") if isinstance(d, dict) else None
        units = [(c.get("id"), c) for c in cases] if isinstance(cases, list) else [(os.path.basename(vf), d)]
        for cid, c in units:
            sink = []; walk(c, "", sink, None)
            for path, nm, lin, txs in sink:
                a = analyse(nm, lin, txs)
                if a is None: continue
                stats["lineages"] += 1
                nb = len(a["breaks"])
                if nb: stats["lineages_with_break"] += 1
                if nb >= 2: stats["lineages_with_2plus_breaks"] += 1; rows.append({"case": cid, "file": vf, "name": nm, "kind": "multi-break", **a})
                for (fh, hc, nb_before) in a["frames"]:
                    if nb_before == 0: stats["frames_pre_break"] += 1; continue
                    first = a["breaks"][0]; latest = a["breaks"][nb_before - 1]
                    if hc < a["reg_h"]: cls = "post_break_hc_lt_regh"
                    elif hc < first: cls = "post_break_regh_le_hc_lt_first_break"
                    elif hc < latest: cls = "post_break_between_breaks"
                    else: cls = "post_break_hc_ge_hseg"
                    stats[cls] += 1
                    rows.append({"case": cid, "file": vf, "name": nm, "kind": cls, "frame_h": fh, "h_c": hc, **a})
    json.dump({"stats": stats, "rows": rows}, open(os.path.join(W, "scan_custody.json"), "w"), indent=1)
    for k in sorted(stats): print("%-45s %d" % (k, stats[k]))
    seen = set()
    for r in rows:
        key = (r["case"], r["kind"])
        if key in seen: continue
        seen.add(key)
        print(r["kind"], r["case"], r["name"], "reg_h", r["reg_h"], "breaks", r["breaks"], "frame", r.get("frame_h"), "h_c", r.get("h_c"))

if __name__ == "__main__":
    main()
