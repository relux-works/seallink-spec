#!/usr/bin/env python3
"""Three-way row diff: reference NDJSON vs draft.26 Go and Rust clean-room runners (pins relaxed to draft.27 inputs).
Usage: peer_triangulation_d27.py <ref.ndjson> <go.ndjson> <rust.ndjson>
Peers: origin/audit/draft26-cleanroom-go@fa94aef, origin/audit/draft26-cleanroom-rust@56393ad; patches in this dir."""
import json, sys
def load(p): 
    out = {}
    for l in open(p):
        r = json.loads(l); out[(r["suite"], r["id"])] = r
    return out
ref, go, ru = (load(p) for p in sys.argv[1:4])
assert set(ref) == set(go) == set(ru)
print(f"rows={len(ref)} go_match={sum(ref[k]==go[k] for k in ref)} rust_match={sum(ref[k]==ru[k] for k in ref)}")
for k in ref:
    a, b, c = ref[k], go[k], ru[k]
    if a != b or a != c:
        print(f"{k[1][:64]:64s} REF={a['verdict']}/{a['refusal_code'] or '-'} GO={b['verdict']}/{b['refusal_code'] or '-'}(ok={b['ok']}) RUST={c['verdict']}/{c['refusal_code'] or '-'}(ok={c['ok']})")
