#!/usr/bin/env python3
"""Slice D (draft.23, clean-room): how were the draft.22 slice-D violating fixtures 'repaired'?
Diffs each fixture's ChainView between draft.22 (git show 20750ef:vectors/...) and draft.23 (working tree = 945e99c),
summarising tx additions/removals and per-tx input/output/lineage changes, plus verdict/refusal/flag changes.
Usage (repo root): <py> -P -s diff_repaired_fixtures.py <ids-file-or-comma-list>"""
import json, subprocess, sys, pathlib

def load(rev, name):
    if rev == "WT":
        return json.loads(pathlib.Path("vectors/" + name).read_bytes())
    return json.loads(subprocess.run(["git", "show", f"{rev}:vectors/{name}"], capture_output=True, check=True).stdout)

def index(doc, key):
    return {c[key]: c for c in doc["cases"]}

def lin(ch):
    out = {}
    for nm, rec in (ch.get("names") or {}).items():
        out[nm] = [(u.get("op"), u.get("txid"), u.get("vout"), u.get("confirmed_height"), u.get("firstupdate_self_funded"),
                    (u.get("prev_input") or {}).get("txid"), (u.get("prev_input") or {}).get("vout")) for u in rec.get("updates") or []]
    return out

def summarize(a, b):
    out = []
    ta, tb = a.get("txs") or {}, b.get("txs") or {}
    for t in sorted(set(ta) - set(tb)):
        out.append(f"  - tx removed {t[:12]}")
    for t in sorted(set(tb) - set(ta)):
        out.append(f"  + tx added   {t[:12]} h={tb[t].get('confirmed_height')} ins={[(i.get('prev_txid','')[:12], i.get('prev_vout')) for i in tb[t].get('inputs') or []]}")
    for t in sorted(set(ta) & set(tb)):
        x, y = ta[t], tb[t]
        if x == y:
            continue
        diffs = [k for k in sorted(set(x) | set(y)) if x.get(k) != y.get(k)]
        det = []
        for k in diffs:
            if k == "inputs":
                det.append(f"inputs {[(i.get('prev_txid','')[:12], i.get('prev_vout')) for i in x.get('inputs') or []]} -> {[(i.get('prev_txid','')[:12], i.get('prev_vout')) for i in y.get('inputs') or []]}")
            elif k == "outputs":
                ox, oy = x.get("outputs") or {}, y.get("outputs") or {}
                for vk in sorted(set(ox) | set(oy)):
                    if ox.get(vk) != oy.get(vk):
                        det.append(f"out[{vk}] {json.dumps(ox.get(vk))[:90]} -> {json.dumps(oy.get(vk))[:90]}")
            else:
                det.append(f"{k}: {json.dumps(x.get(k))[:60]} -> {json.dumps(y.get(k))[:60]}")
        out.append(f"  ~ tx {t[:12]}: " + " | ".join(det))
    la, lb = lin(a), lin(b)
    for nm in sorted(set(la) | set(lb)):
        if la.get(nm) != lb.get(nm):
            out.append(f"  ~ lineage {nm}: {la.get(nm)} -> {lb.get(nm)}")
    for k in sorted(set(a) | set(b)):
        if k not in ("txs", "names", "blocks", "block_times") and a.get(k) != b.get(k):
            out.append(f"  ~ chain.{k}: {json.dumps(a.get(k))[:80]} -> {json.dumps(b.get(k))[:80]}")
    ba, bb = a.get("blocks") or {}, b.get("blocks") or {}
    if ba != bb:
        out.append(f"  ~ blocks: -{len(set(ba)-set(bb))} +{len(set(bb)-set(ba))} changed={sum(1 for h in set(ba)&set(bb) if ba[h]!=bb[h])}")
    if (a.get("block_times") or {}) != (b.get("block_times") or {}):
        out.append(f"  ~ block_times changed")
    return out

def main():
    arg = sys.argv[1]
    ids = [x.strip() for x in (pathlib.Path(arg).read_text().split() if ("," not in arg and pathlib.Path(arg).is_file()) else arg.split(",")) if x.strip()]
    s22 = index(load("20750ef", "security-conformance.json"), "id")
    s23 = index(load("WT", "security-conformance.json"), "id")
    m22 = index(load("20750ef", "refusal-coverage-matrix.json"), "code")
    m23 = index(load("WT", "refusal-coverage-matrix.json"), "code")
    for i in ids:
        A, B = (s22.get(i), s23.get(i)) if i in s22 or i in s23 else (m22.get(i), m23.get(i))
        print(f"### {i}")
        if A is None or B is None:
            print("  case missing in", "draft.22" if A is None else "draft.23")
            continue
        for k in ("expected_verdict", "expected_refusal", "allow_malformed_chain", "runner"):
            if A.get(k) != B.get(k):
                print(f"  ! {k}: {A.get(k)} -> {B.get(k)}")
        ca, cb = (A.get("inputs") or {}).get("chain"), (B.get("inputs") or {}).get("chain")
        if isinstance(ca, dict) and isinstance(cb, dict):
            s = summarize(ca, cb)
            print("\n".join(s) if s else "  (chain unchanged)")
        ia = {k: v for k, v in (A.get("inputs") or {}).items() if k != "chain"}
        ib = {k: v for k, v in (B.get("inputs") or {}).items() if k != "chain"}
        if ia != ib:
            print("  ~ non-chain inputs changed:", sorted(k for k in set(ia) | set(ib) if ia.get(k) != ib.get(k)))

main()
