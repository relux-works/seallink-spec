#!/usr/bin/env python3
"""Lead probe (draft.24 session 7a6ae2d2, extended for draft.25 by session 1fd89b): do tools/mutation_audit.py and tools/speclint.py fail closed on malformed conformance/floor.json?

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
    elif name == "dup-nested-vo-verifier-all":
        txt = orig.decode()
        i = txt.index('"all": 83.8')
        return (txt[:i] + '"all": 0.0,\n        ' + txt[i:]).encode()
    elif name == "dup-nested-vo-verifier-all-after":
        txt = orig.decode()
        i = txt.index('"all": 83.8,') + len('"all": 83.8,')
        return (txt[:i] + '\n        "all": 0.0,' + txt[i:]).encode()
    elif name == "dup-top-same-value":
        txt = orig.decode().rstrip().rstrip("}")
        return (txt + ',\n  "min_schemas": ' + json.dumps(d["min_schemas"]) + "\n}\n").encode()
    elif name == "dup-in-sites-verifier":
        txt = orig.decode()
        i = txt.index('"refusal-return": 1553')
        return (txt[:i] + '"logic": 0,\n      ' + txt[i:]).encode()
    elif name == "sites-is-array":
        d["mutation_min_sites"] = []
    elif name == "vo-verifier-is-array":
        d["mutation_min_kill_pct"]["vectors_only"]["verifier"] = []
    elif name == "sites-verifier-is-array":
        d["mutation_min_sites"]["verifier"] = []
    elif name == "suites-empty-list":
        d["required_vector_suites"] = []
    elif name == "suites-bogus-name":
        d["required_vector_suites"].append("bogus.json")
    elif name == "suites-duplicate":
        d["required_vector_suites"].append(d["required_vector_suites"][0])
    elif name == "nan-literal-killpct":
        return orig.decode().replace('"verifier": 100.0', '"verifier": NaN', 1).encode()
    elif name == "infinity-literal-killpct":
        return orig.decode().replace('"verifier": 100.0', '"verifier": Infinity', 1).encode()
    elif name == "utf8-bom-prefix":
        return b"\xef\xbb\xbf" + orig
    elif name == "trailing-garbage":
        return orig + b"{}\n"
    elif name == "unknown-full-target":
        d["mutation_min_kill_pct"]["full"]["bogus"] = 100.0
    elif name == "unknown-vo-target":
        d["mutation_min_kill_pct"]["vectors_only"]["bogus"] = {}
    elif name == "valid-unchanged":
        return orig
    else:
        raise SystemExit(name)
    return (json.dumps(d, indent=2) + "\n").encode()

VARIANTS = ["valid-unchanged", "root-array-empty", "root-array-of-floor", "root-null", "root-string", "root-empty-object",
            "unknown-top-key", "unknown-nested-sites-target", "unknown-nested-sites-op", "unknown-killpct-bucket",
            "unknown-vo-mode", "missing-top-key", "bool-site-floor", "string-site-floor", "negative-site-floor",
            "float-site-floor", "killpct-over-100", "killpct-nan-string", "duplicate-key-lowering",
            "dup-nested-vo-verifier-all", "dup-nested-vo-verifier-all-after", "dup-top-same-value", "dup-in-sites-verifier",
            "sites-is-array", "vo-verifier-is-array", "sites-verifier-is-array", "suites-empty-list", "suites-bogus-name",
            "suites-duplicate", "nan-literal-killpct", "infinity-literal-killpct", "utf8-bom-prefix", "trailing-garbage",
            "unknown-full-target", "unknown-vo-target"]
SPECLINT_VARIANTS = ["valid-unchanged", "root-array-empty", "unknown-top-key", "unknown-nested-sites-op", "unknown-vo-mode", "duplicate-key-lowering",
                     "dup-nested-vo-verifier-all", "dup-in-sites-verifier", "sites-is-array", "vo-verifier-is-array", "suites-bogus-name", "nan-literal-killpct"]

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
        expect_ok = v == "valid-unchanged"
        verdict = ("OK(pass expected)" if rc == 0 else "UNEXPECTED-FAIL") if expect_ok else ("FAIL-CLOSED" if rc != 0 else "FAIL-OPEN")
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
