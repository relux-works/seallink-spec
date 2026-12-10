#!/usr/bin/env python3
"""Task 2: exact byte size of every vectors/*.json suite vs the 45 MiB (47,185,920 B) shard ceiling, case counts per
shard vs CHANGELOG draft.25 (1,272 / 1,158 / 877) and vs each shard's own total_cases, duplicate ids across shards,
sorted-key compactness of case lines, and the MiB figures quoted in CHANGELOG. Usage: <py> -P -s <this> [CHECKOUT]"""
import json, os, re, sys, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d25_common as C
root = C.root_from_argv()
LIMIT = 45 * 1024 * 1024
CL = {"security-conformance-01-wire-identity-origin.json": (1272, "34.50"),
      "security-conformance-02-logs-contracts-spv.json": (1158, "38.08"),
      "security-conformance-03-grants-sessions-modules.json": (877, "31.93")}
vec = os.path.join(root, "vectors")
ok = True; ids = {}; tot = 0
files = sorted(f for f in os.listdir(vec) if f.endswith(".json"))
print("suites:", len(files))
for fn in files:
    p = os.path.join(vec, fn); raw = open(p, "rb").read(); n = len(raw)
    line = "%-56s %11d B  %8.3f MiB  headroom %11d B  sha256 %s" % (fn, n, n / 1048576, LIMIT - n, hashlib.sha256(raw).hexdigest()[:16])
    if n > LIMIT:
        ok = False; line += "  OVER 45 MiB"
    print(line)
    if fn in CL:
        d = json.loads(raw)
        cases = d["cases"]; tc = d.get("total_cases")
        want, mib = CL[fn]
        nc = 0; noncompact = 0
        for ln, l in enumerate(raw.decode().split("\n"), 1):
            s = l.strip()
            if s.startswith('{"'):
                s2 = s[:-1] if s.endswith(",") else s
                c = json.loads(s2); nc += 1
                if json.dumps(c, sort_keys=True, separators=(",", ":"), ensure_ascii=False) != s2:
                    noncompact += 1
                if c["id"] in ids:
                    print("   DUPLICATE id across/within shards:", c["id"], ids[c["id"]], fn); ok = False
                ids[c["id"]] = fn
        tot += len(cases)
        print("   cases=%d total_cases=%s CHANGELOG=%d one-case-lines=%d non-compact-lines=%d  MiB(2dp)=%.2f CHANGELOG=%s %s" % (
            len(cases), tc, want, nc, noncompact, n / 1048576, mib, "OK" if (len(cases) == tc == want == nc and "%.2f" % (n / 1048576) == mib) else "MISMATCH"))
        if not (len(cases) == tc == want == nc):
            ok = False
print("security cases total:", tot, "(CHANGELOG 1,272+1,158+877 = %d)" % (1272 + 1158 + 877))
print("RESULT: %s every suite <= 45 MiB and shard case counts match CHANGELOG (%d)" % ("VERIFIED" if ok else "MISMATCH", tot))
