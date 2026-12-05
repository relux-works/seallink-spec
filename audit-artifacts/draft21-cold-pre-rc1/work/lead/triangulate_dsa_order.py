#!/usr/bin/env python3
"""Triangulation for BLOCKER A-01.
Takes the canonical NDJSON (sha256 a785619c…), re-orders ONLY the five `device_signature_algorithms#*` rows into the
sorted member order mandated by vectors/RUNNERS.md:266/:385, and hashes the result. Independent clean-room Go and Rust
audits of the same tag (branches audit/draft21-cleanroom-go @2b5a5c0, audit/draft21-cleanroom-rust @37eddc0) both report
the hypothetical "all expectations satisfied per published row definitions" digest as 610942f9…; equality proves that
A-01 alone separates the documented contract from the required gate digest.
Usage: triangulate_dsa_order.py <canonical.ndjson>   RESULT: CONFIRMED iff the re-ordered digest equals 610942f9…"""
import hashlib, json, sys
PEER = "610942f9fe6dc4ca0295410b286f332cd81fe8c82fbe955f78270594a7af99a0"
raw = open(sys.argv[1], "rb").read()
rows = raw.split(b"\n")[:-1]
idx = [i for i, r in enumerate(rows) if json.loads(r)["id"].startswith("device_signature_algorithms#")]
srt = sorted((rows[i] for i in idx), key=lambda r: json.loads(r)["id"])
new = list(rows)
for i, r in zip(idx, srt):
    new[i] = r
h_ref = hashlib.sha256(raw).hexdigest()
h_new = hashlib.sha256(b"\n".join(new) + b"\n").hexdigest()
print("canonical            ", h_ref)
print("DSA sorted (RUNNERS) ", h_new)
print("peer Go/Rust digest  ", PEER)
ok = h_new == PEER
print(f"RESULT: {'CONFIRMED' if ok else 'NOT-CONFIRMED'} (sorted-DSA digest {'==' if ok else '!='} independent Go/Rust hypothetical digest)")
sys.exit(0 if ok else 1)
