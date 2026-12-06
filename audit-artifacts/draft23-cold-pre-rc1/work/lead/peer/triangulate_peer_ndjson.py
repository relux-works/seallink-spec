#!/usr/bin/env python3
"""Diff the two independent draft.23 clean-room transcripts (origin/audit/draft23-cleanroom-{go,rust}) against the
canonical reference NDJSON, row by row (suite, id order + values), and print their attestation digests.
Usage (repo root of the delivery clone, with the peer refs fetched):
    python triangulate_peer_ndjson.py <canonical.ndjson>
"""
import hashlib, json, subprocess, sys
can_path = sys.argv[1]
can_raw = open(can_path, "rb").read()
can = [json.loads(l) for l in can_raw.splitlines()]
print(f"canonical: {hashlib.sha256(can_raw).hexdigest()} rows={len(can)}")
for b in ("go", "rust"):
    ref = f"origin/audit/draft23-cleanroom-{b}"
    head = subprocess.run(["git", "rev-parse", "--short", ref], capture_output=True, text=True).stdout.strip()
    raw = subprocess.run(["git", "show", f"{ref}:audit-artifacts/draft23-cleanroom-{b}/out.ndjson"], capture_output=True).stdout
    att = json.loads(subprocess.run(["git", "show", f"{ref}:audit-artifacts/draft23-cleanroom-{b}/attestation-metadata.json"], capture_output=True).stdout)
    rows = [json.loads(l) for l in raw.splitlines()]
    same_order = [(r["suite"], r["id"]) for r in rows] == [(r["suite"], r["id"]) for r in can]
    diffs = [(i + 1, c, p) for i, (c, p) in enumerate(zip(can, rows)) if c != p]
    print(f"\n{b} @ {head}: sha256={hashlib.sha256(raw).hexdigest()} rows={len(rows)} same (suite,id) order={same_order} differing rows={len(diffs)}")
    for k in ("status", "toolchain", "normative_tree_sha256", "normative_content_sha256", "vectors_tree_sha256", "live_traces_sha256", "canonical_ndjson_sha256", "total_cases"):
        print(f"  {k}: {att.get(k)}")
    for i, c, p in diffs:
        print(f"  NDJSON line {i}: {c['suite']} {c['id']}: canonical {c['verdict']} {c['refusal_code'] or '-'} | {b} {p['verdict']} {p['refusal_code'] or '-'} ok={p['ok']}")
