#!/usr/bin/env python3
"""Shared helpers for slice-D PoCs (clean-room; no tools/ imports). Run PoCs from the repo root."""
import json, os, sys, hashlib, re
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import d_prims as P  # noqa: E402

def security_cases():
    with open("vectors/security-conformance.json", "rb") as f:
        return json.load(f)["cases"]

def by_id(cases, *ids):
    m = {c["id"]: c for c in cases}
    return [m[i] for i in ids]

def jcs(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def content_addr(o):
    return hashlib.sha256(jcs(o)).hexdigest()

def line_of(path, needle):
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
