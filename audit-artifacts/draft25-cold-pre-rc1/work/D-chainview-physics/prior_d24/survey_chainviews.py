#!/usr/bin/env python3
"""Survey: locate every ChainView-shaped object in the 9 vectors/*.json files (clean-room, no tools/ imports)."""
import json, sys, collections, os
ROOT = os.getcwd()
FILES = ["wire-jcs-and-hashes.json","ledger-scripts-and-opreturn.json","constraints-and-schemas.json",
         "trace-01-mail-offline-revoke.json","trace-02-guardian-succession-assent.json",
         "trace-03-delegation-pool-single-use.json","trace-04-agent-guardian-intake.json",
         "refusal-coverage-matrix.json","security-conformance.json"]
CV_KEYS = {"tip_height","tip_hash","blocks","txs","names"}
def is_cv(o):
    return isinstance(o, dict) and len(CV_KEYS & set(o)) >= 3
def norm(path):
    # collapse list indices and case ids
    out=[]
    for p in path:
        out.append("[]" if isinstance(p,int) else p)
    return "/".join(out)
tot = collections.Counter()
for fn in FILES:
    d = json.load(open(os.path.join(ROOT,"vectors",fn)))
    print("==", fn, "top keys:", list(d)[:20] if isinstance(d,dict) else type(d))
    c = collections.Counter(); partial = collections.Counter()
    def walk(o, path):
        if isinstance(o, dict):
            if is_cv(o):
                c[norm(path)] += 1
                return  # do not descend into chainviews (nested chainviews? check below)
            if any(k in o for k in ("tip_height","txs","names","blocks")) and not is_cv(o):
                ks = tuple(sorted(k for k in o if k in ("tip_height","tip_hash","txs","names","blocks","headers")))
                partial[(norm(path), ks)] += 1
            for k, v in o.items():
                walk(v, path+[k])
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, path+[i])
    walk(d, [])
    for k, v in sorted(c.items()):
        print("   CV  %6d  %s" % (v, k)); tot[fn]+=v
    for (k, ks), v in sorted(partial.items())[:40]:
        print("   partial %6d  %s keys=%s" % (v, k, ks))
print("TOTAL", sum(tot.values()), dict(tot))
