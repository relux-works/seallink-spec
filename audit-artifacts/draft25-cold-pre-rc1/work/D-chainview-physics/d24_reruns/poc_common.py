#!/usr/bin/env python3
"""draft.25 re-run shim for the draft.24 slice-D PoCs (clean-room; no tools/ imports).
Checkout = argv[1] or the slice-D default; the shim chdirs there so the unchanged draft.24 PoC bodies (repo-relative
paths) run against draft.25. security_cases() concatenates the 3 shards (D25-FIX-15) in shard order."""
import json, os, sys, hashlib, re
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import d_prims as P  # noqa: E402

ROOT = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else "/home/agent/seallink-spec-d25-cold-1fd89b-d"
os.chdir(ROOT)
SHARDS = ["vectors/security-conformance-01-wire-identity-origin.json",
          "vectors/security-conformance-02-logs-contracts-spv.json",
          "vectors/security-conformance-03-grants-sessions-modules.json"]
_CACHE = []

def security_cases():
    if not _CACHE:
        for p in SHARDS:
            with open(p, "rb") as f:
                _CACHE.extend(json.load(f)["cases"])
    return _CACHE

def by_id(cases, *ids):
    m = {c["id"]: c for c in cases}
    return [m[i] for i in ids]

def jcs(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def content_addr(o):
    return hashlib.sha256(jcs(o)).hexdigest()

def line_of(path, needle):
    if path == "vectors/security-conformance.json":
        for p in SHARDS:
            n = line_of(p, needle)
            if n is not None:
                return "%s:%d" % (os.path.basename(p)[:23], n)
        return None
    with open(path, encoding="utf-8") as f:
        for i, l in enumerate(f, 1):
            if needle in l:
                return i
    return None

def finish(confirmed, reason):
    print("RESULT: %s %s" % ("CONFIRMED" if confirmed else "NOT-CONFIRMED", reason))
    sys.exit(0 if confirmed else 1)

def guard(fn):
    try:
        fn()
    except SystemExit:
        raise
    except Exception as e:  # deterministic error path
        print("RESULT: NOT-CONFIRMED error: %r" % (e,))
        sys.exit(2)
