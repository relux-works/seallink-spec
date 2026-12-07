#!/usr/bin/env python3
"""Task 3: security-conformance.json size vs 96 MiB and compactness (whitespace overhead vs fully compact JSON)."""
import json, os, hashlib
p = "vectors/security-conformance.json"
raw = open(p, "rb").read()
LIMIT = 96 * 1024 * 1024
d = json.loads(raw)
compact = json.dumps(d, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
# per-case line compactness: each case line must equal its compact serialization (sorted keys?)
lines = raw.split(b"\n")
case_lines = [l for l in lines if l.lstrip().startswith(b"{\"expected_refusal\"") or l.lstrip().startswith(b"{\"allow_malformed_chain\"")]
noncompact_case_lines = 0
for l in case_lines:
    body = l.strip().rstrip(b",")
    obj = json.loads(body)
    if json.dumps(obj, separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode() != body:
        noncompact_case_lines += 1
ws_outside = len(raw) - len(compact)
print("size_bytes=%d  limit_96MiB=%d  under_limit=%s  MiB=%.4f" % (len(raw), LIMIT, len(raw) < LIMIT, len(raw) / 1048576))
print("lines=%d  case_lines=%d  cases=%d  single_line_file=%s" % (raw.count(b"\n"), len(case_lines), len(d["cases"]), raw.count(b"\n") <= 1))
print("fully_compact_size=%d  whitespace_overhead_bytes=%d (%.4f%%)" % (len(compact), ws_outside, 100.0 * ws_outside / len(raw)))
print("case lines not byte-equal to sorted-key compact JSON: %d" % noncompact_case_lines)
print("sha256=%s" % hashlib.sha256(raw).hexdigest())
