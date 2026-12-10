#!/usr/bin/env python3
"""D-04: D24-FIX-07 vectors do not discriminate the post-break 0x0b(log_seal) scoping 'log_root_height >= h_seg' with
log_root_height = h_cp1 (SPEC-05:110), and the F-11 vector's 'h_seg locks to earliest break' rule (CHANGELOG + vector note)
is absent from - and contrary to - the normative streaming h_seg (SPEC-02 §3.3 item 5; PROFILE-artifact-v1 §3).
Recomputed from fixture data: h_cp1 (0x14 tx spending the genesis seal), custody breaks (non-owner-authored owner_policy
change: prev_input sighash != {1} or witness_policy != previous policy), 0x0b (h_c LE64, confirmed height), checkpoint height.
Model (SPEC-05:110): closure iff 0x0b applies to the log AND h_cp >= h_c; scoped rule: applies iff h_cp1 >= h_seg."""
import os, sys, struct, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poc_common import *  # noqa

def analyse(c):
    inp = c["inputs"]; ch = inp["chain"]; txs = ch["txs"]
    gs = inp.get("genesis_seal") or inp["checkpoint"]["payload"].get("genesis_seal_outpoint")
    h_cp1 = next(t["confirmed_height"] for t in txs.values() if any((i["prev_txid"], i["prev_vout"]) == (gs["txid"], gs["vout"]) for i in t.get("inputs") or []))
    h_cp = txs[inp["checkpoint_txid"]]["confirmed_height"]
    iss = inp["checkpoint"]["payload"]["issuer"]["name"]
    ups = ch["names"][iss]["updates"]; breaks = []; zb = []
    for i, u in enumerate(ups):
        if i:
            a, b = P.compile_policy(ups[i - 1]["owner_policy"]), P.compile_policy(u["owner_policy"]); pi = u.get("prev_input") or {}
            oa = set(pi.get("sighash_bytes") or []) == {1} and P.compile_policy(pi.get("witness_policy")) == a
            if a != b and not oa: breaks.append(u["confirmed_height"])
        for o in (txs.get(u["txid"], {}).get("outputs") or {}).values():
            d = P.slnk_decode_outer(bytes.fromhex(o.get("script_pubkey_hex", "")))
            if d and d[0] == 0x0b and len(d[1]) == 42: zb.append((u["confirmed_height"], struct.unpack("<Q", d[1][33:41])[0]))
    return h_cp1, h_cp, breaks, zb

def verdict(h_cp1, h_cp, breaks, zb, mode):
    for (hconf, hc) in zb:
        seg = [b for b in breaks if b <= hconf]
        if mode == "unscoped" or not seg: applies = True
        else:
            h_seg = min(seg) if mode == "earliest" else max(seg)
            if hc < h_seg: continue          # SPEC-02 §3.3 item 5: h_c < current_h_seg is inert
            applies = h_cp1 >= h_seg
        if applies and h_cp >= hc: return "CRED_ISSUER_CLOSED"
    return "ADMIT"

def main():
    cs = [c for c in security_cases() if (c["id"].startswith("d24-fix07-") or c["id"].startswith("d23-fix07b-post-theft")) and "checkpoint" in c["inputs"]]
    vacuous = []; disc = []
    for c in cs:
        a = analyse(c)
        res = {m: verdict(*a, m) for m in ("unscoped", "earliest", "streaming")}
        exp = "ADMIT" if c["expected_verdict"] == "ADMIT" else c["expected_refusal"]
        d = len(set(res.values())) > 1
        print("%-66s h_cp1=%s h_cp=%s breaks=%s 0x0b=%s expected=%s %s%s" % (c["id"], a[0], a[1], a[2], a[3], exp, res, "  DISCRIMINATING" if d else ""))
        if c["id"].startswith("d24-fix07") and not c["id"].startswith("d24-fix07-f13"):
            (disc if (res["unscoped"] != res["streaming"]) else vacuous).append(c["id"])
    # F-11 window [749200, 749220): earliest vs streaming diverge for a log rooted inside it, frozen by the segment-3 0x0b
    f11 = next(c for c in cs if "f11" in c["id"]); h_cp1, h_cp, br, zb = analyse(f11)
    w = (749210, 749260, br, zb)
    print("F-11 window probe (h_cp1=749210, h_cp=749260): earliest=%s streaming=%s" % (verdict(*w, "earliest"), verdict(*w, "streaming")))
    corpus = "".join(open(p, encoding="utf-8").read() for p in ["spec/SPEC-02-ledger-and-names.md", "spec/SPEC-05-contracts-and-credentials.md", "profiles/PROFILE-artifact-v1.md", "vectors/RUNNERS.md"])
    has_earliest = bool(re.search(r"earliest (custody )?break", corpus))
    streaming = "update `current_h_seg = u_i.confirmed_height`" in corpus and "advances **`h_seg = block_height`**" in corpus
    cl = "locked `h_seg` to the earliest custody break" in open("CHANGELOG.md", encoding="utf-8").read()
    print("normative corpus mentions an 'earliest break' h_seg rule:", has_earliest, "| streaming h_seg text present:", streaming, "| CHANGELOG claims earliest lock:", cl)
    print("D24-FIX-07 vectors non-discriminating for log_root_height scoping:", vacuous, "| discriminating:", disc)
    ok = len(vacuous) == 4 and not disc and (not has_earliest) and streaming and cl and verdict(*w, "earliest") != verdict(*w, "streaming")
    finish(ok, "all 4 D24-FIX-07 scoping vectors give the same outcome with or without log_root_height scoping (only draft.23 cold "
               "d23-fix07b discriminates; TEA/warm propagation untested), and F-11's 'earliest h_seg' rule exists only in CHANGELOG/vector "
               "note, contradicting the streaming h_seg text, with no vector in the divergent window")

guard(main)
