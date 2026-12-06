#!/usr/bin/env python3
"""Triangulate the canonical NDJSON (d4f6c325…) against the two independent draft.22 clean-room transcripts published on
the remote: audit/draft22-cleanroom-go (out.ndjson, 979809292c8e…) and audit/draft22-cleanroom-rust (out.ndjson, 227b16ea…).
Reads the peer files with `git show origin/<branch>:<path>` (run `git fetch origin audit/draft22-cleanroom-go
audit/draft22-cleanroom-rust` first) and the canonical file from work/lead/runs/canonical_full_seed1.ndjson.gz.
Prints: digests, (suite,id) order parity, and every differing row.
Usage: triangulate_peer_ndjson.py <repo_root>
RESULT CONFIRMED = neither independent implementation reproduces the canonical digest (rows differ)."""
import gzip
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
HERE = Path(__file__).resolve().parent
can_b = gzip.decompress((HERE.parent / "runs/canonical_full_seed1.ndjson.gz").read_bytes())
can = [json.loads(x) for x in can_b.decode("utf-8").splitlines()]
print(f"canonical: sha256={hashlib.sha256(can_b).hexdigest()} rows={len(can)}")
peers = {
    "go": ("origin/audit/draft22-cleanroom-go", "audit-artifacts/draft22-cleanroom-go/out.ndjson"),
    "rust": ("origin/audit/draft22-cleanroom-rust", "audit-artifacts/draft22-cleanroom-rust/out.ndjson"),
}
diff_ids: dict[str, set] = {}
for nm, (ref, path) in peers.items():
    b = subprocess.run(["git", "-C", str(ROOT), "show", f"{ref}:{path}"], capture_output=True, check=True).stdout
    rows = [json.loads(x) for x in b.decode("utf-8").splitlines()]
    order_ok = len(rows) == len(can) and all((a["suite"], a["id"]) == (c["suite"], c["id"]) for a, c in zip(rows, can))
    diffs = [(i + 1, a, c) for i, (a, c) in enumerate(zip(rows, can)) if a != c]
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", ref], capture_output=True, text=True).stdout.strip()
    print(f"{nm}: branch {ref}@{commit[:7]} sha256={hashlib.sha256(b).hexdigest()} rows={len(rows)} "
          f"(suite,id)-order identical={order_ok} differing rows={len(diffs)}")
    for ln, a, c in diffs:
        print(f"   line {ln:5d} {a['id']:66s} peer {a['verdict']} {a['refusal_code'] or '-':24s} | canonical {c['verdict']} {c['refusal_code'] or '-'}")
    diff_ids[nm] = {a["id"] for _, a, _ in diffs}
both = diff_ids["go"] & diff_ids["rust"]
union = diff_ids["go"] | diff_ids["rust"]
print(f"rows disputed by both teams: {sorted(both)}")
print(f"rows disputed by at least one team: {len(union)}")
conf = bool(diff_ids["go"]) and bool(diff_ids["rust"])
print(f"RESULT: {'CONFIRMED' if conf else 'NOT-CONFIRMED'} neither independent clean-room implementation reproduces the canonical NDJSON "
      f"(go {len(diff_ids['go'])} rows, rust {len(diff_ids['rust'])} rows, {len(both)} in common)")
sys.exit(0 if conf else 1)
