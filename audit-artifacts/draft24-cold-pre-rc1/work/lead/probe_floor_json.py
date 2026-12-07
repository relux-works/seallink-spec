#!/usr/bin/env python3
"""Lead probe: do tools/mutation_audit.py and tools/speclint.py fail closed on malformed conformance/floor.json?

Runs against a scratch worktree (argv[1]) of the tag; rewrites ONLY conformance/floor.json there,
restores the original bytes afterwards. mutation_audit is driven via `--list-sites` (the floor schema is
validated before site listing); speclint is driven with --strict --require-jsonschema --vectors-only
(only for the variants named in SPECLINT_VARIANTS, since each run takes ~1.5 min).

Prints one line per variant: tool | variant | exit code | first error line | verdict.
RESULT: CONFIRMED if any variant fails OPEN (exit 0) in either tool; NOT-CONFIRMED if all fail closed.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

wt = Path(sys.argv[1]).resolve()
py = sys.argv[2]
floor = wt / "conformance" / "floor.json"
orig = floor.read_bytes()
base = json.loads(orig)

def variant(name):
    d = json.loads(orig)
    if name == "root-array-empty":
        return b"[]\n"
    if name == "root-array-of-floor":
        return (json.dumps([d], indent=2) + "\n").encode()
    if name == "root-null":
        return b"null\n"
    if name == "root-string":
        return b'"x"\n'
    if name == "root-empty-object":
        return b"{}\n"
    if name == "unknown-top-key":
        d["min_foo"] = 1
    elif name == "unknown-nested-sites-target":
        d["mutation_min_sites"]["bogus"] = {"logic": 1}
    elif name == "unknown-nested-sites-op":
        d["mutation_min_sites"]["verifier"]["bogus-op"] = 1
    elif name == "unknown-killpct-bucket":
        d["mutation_min_kill_pct"]["bogus"] = {}
    elif name == "unknown-vo-mode":
        d["mutation_min_kill_pct"]["vectors_only"]["verifier"]["bogus"] = 1.0
    elif name == "missing-top-key":
        del d["min_exec_checks"]
    elif name == "bool-site-floor":
        d["mutation_min_sites"]["verifier"]["logic"] = True
    elif name == "string-site-floor":
        d["mutation_min_sites"]["verifier"]["logic"] = "1127"
    elif name == "negative-site-floor":
        d["mutation_min_sites"]["verifier"]["logic"] = -1
    elif name == "float-site-floor":
        d["mutation_min_sites"]["verifier"]["logic"] = 1127.0
    elif name == "killpct-over-100":
        d["mutation_min_kill_pct"]["full"]["verifier"] = 100.5
    elif name == "killpct-nan-string":
        d["mutation_min_kill_pct"]["full"]["verifier"] = "NaN"
    elif name == "duplicate-key-lowering":
        # same object, but a duplicate 'mutation_min_sites' later in the text with all-zero floors.
        txt = orig.decode().rstrip().rstrip("}")
        zero = {t: {m: 0 for m in ops} for t, ops in d["mutation_min_sites"].items()}
        return (txt + ',\n  "mutation_min_sites": ' + json.dumps(zero) + "\n}\n").encode()
    elif name == "valid-unchanged":
        return orig
    else:
        raise SystemExit(name)
    return (json.dumps(d, indent=2) + "\n").encode()

VARIANTS = ["valid-unchanged", "root-array-empty", "root-array-of-floor", "root-null", "root-string", "root-empty-object",
            "unknown-top-key", "unknown-nested-sites-target", "unknown-nested-sites-op", "unknown-killpct-bucket",
            "unknown-vo-mode", "missing-top-key", "bool-site-floor", "string-site-floor", "negative-site-floor",
            "float-site-floor", "killpct-over-100", "killpct-nan-string", "duplicate-key-lowering"]
SPECLINT_VARIANTS = ["root-array-empty", "unknown-top-key", "duplicate-key-lowering"]

def run(cmd):
    p = subprocess.run(cmd, cwd=wt, capture_output=True, text=True, timeout=1800)
    err = [l for l in (p.stderr + "\n" + p.stdout).splitlines() if "floor" in l.lower() or "error" in l.lower()]
    return p.returncode, (err[0] if err else (p.stdout.strip().splitlines() or [""])[-1])[:220]

fail_open = []
try:
    for v in VARIANTS:
        floor.write_bytes(variant(v))
        rc, msg = run([py, "-I", "tools/mutation_audit.py", "--target", "all", "--mode", "all", "--strict-semantic", "--list-sites"])
        expect_ok = v == "valid-unchanged"
        verdict = ("OK(pass expected)" if rc == 0 else "UNEXPECTED-FAIL") if expect_ok else ("FAIL-CLOSED" if rc != 0 else "FAIL-OPEN")
        if verdict == "FAIL-OPEN":
            fail_open.append(("mutation_audit", v))
        print(f"mutation_audit | {v:28s} | rc={rc} | {msg} | {verdict}", flush=True)
    for v in SPECLINT_VARIANTS:
        floor.write_bytes(variant(v))
        rc, msg = run([py, "-P", "-s", "tools/speclint.py", "--strict", "--require-jsonschema", "--vectors-only"])
        verdict = "FAIL-CLOSED" if rc != 0 else "FAIL-OPEN"
        if verdict == "FAIL-OPEN":
            fail_open.append(("speclint", v))
        print(f"speclint       | {v:28s} | rc={rc} | {msg} | {verdict}", flush=True)
finally:
    floor.write_bytes(orig)

if fail_open:
    print(f"RESULT: CONFIRMED fail-open variants: {fail_open}")
    sys.exit(0)
print("RESULT: NOT-CONFIRMED all malformed floor.json variants fail closed in both tools")
sys.exit(1)
