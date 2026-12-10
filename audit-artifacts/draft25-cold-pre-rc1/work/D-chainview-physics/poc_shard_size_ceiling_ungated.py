#!/usr/bin/env python3
"""D-06: the draft.25 release property "every file <= 45 MiB" (CHANGELOG.md:7/D25-FIX-15, README.md:88, RUNNERS.md:24-26
"Domain shard i/3 (<= 45 MiB)") holds today but is enforced nowhere: no check in tools/speclint.py, tools/verify_rc1_gate.py,
tools/mutation_audit.py, tools/gen_vectors.py (only a comment) or .github/workflows/*. A regenerated shard can silently exceed
the ceiling (shard 02 headroom is 7,255,882 B = 15.4 %). Usage: <py> -P -s <this> [CHECKOUT]"""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d25_common as C
root = C.root_from_argv()
LIMIT = 45 * 1024 * 1024
for sh in C.SHARDS:
    n = os.path.getsize(os.path.join(root, "vectors", sh))
    print("%-56s %d B  (%.3f MiB, headroom %d B = %.1f %%)" % (sh, n, n / 1048576, LIMIT - n, 100.0 * (LIMIT - n) / LIMIT))
pat = re.compile(r"(47185920|47_185_920|45\s*\*\s*1024\s*\*\s*1024|45\s*\*\s*1_?048_?576|getsize\(|\.st_size|len\(text\.encode)")
files = [os.path.join(root, "tools", f) for f in ("speclint.py", "verify_rc1_gate.py", "mutation_audit.py", "gen_vectors.py")]
wf = os.path.join(root, ".github", "workflows")
files += [os.path.join(wf, f) for f in sorted(os.listdir(wf))] if os.path.isdir(wf) else []
gates = []
for p in files:
    for i, l in enumerate(open(p, encoding="utf-8"), 1):
        if pat.search(l) or ("45 MiB" in l and ("assert" in l or "raise" in l or "exit" in l or "error" in l.lower())):
            gates.append("%s:%d: %s" % (os.path.relpath(p, root), i, l.strip()[:140]))
print("candidate size-enforcement lines:")
for g in gates:
    print("  ", g)
real = [g for g in gates if "security-conformance" in g or "LIMIT" in g or "MiB" in g and ("raise" in g or "error" in g.lower())]
C.result(not real, "no tool or workflow enforces the 45 MiB per-shard ceiling (%d candidate lines, none a shard-size gate)" % len(gates))
