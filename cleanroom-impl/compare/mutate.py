#!/usr/bin/env python3
"""Deterministic mutation generator for cross-implementation differential testing.

Usage: mutate.py <spec-root> <out-root> <operator>

Builds <out-root> as a SealLink spec root (symlinks to the normative inputs) whose
vectors/security-conformance.json has every case replaced by ONE deterministic mutant
of itself (case ids get a '#<op>' suffix). Expected verdicts are left untouched: the
mutants have no ground truth; only the two implementations' actual (verdict, refusal)
outcomes are compared.

Operators (each picks the first eligible site in a deterministic key-sorted walk of
case.inputs, skipping the chain's tx/name maps' keys themselves):
  sig      flip the last hex digit of the first `sig` string
  hplus    +1 on the first integer member whose key ends with height/_h (not 'tip_height')
  hminus   -1 on the same site (floor 0)
  tplus    +1 on the first integer member named now/expires_at/issued_at/not_after_unix/not_before_unix/block_time
  tminus   -1 on the same site
  dropopt  delete the first member whose key is in a fixed optional-key list
"""
import json, os, sys, hashlib

OPTIONAL = ["recent_block", "rp_id", "presence", "nonce", "block_hash", "spent_by_txid",
            "first_error_height", "history_truncated", "witness_policy", "sighash_bytes"]
TIMES = {"now", "expires_at", "issued_at", "not_after_unix", "not_before_unix", "block_time"}

def walk(v, path=()):
    if isinstance(v, dict):
        for k in sorted(v):
            yield v, k, path + (k,)
            yield from walk(v[k], path + (k,))
    elif isinstance(v, list):
        for i, e in enumerate(v):
            yield from walk(e, path + (i,))

def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)

def mutate(inputs, op):
    for parent, k, path in walk(inputs):
        x = parent[k]
        if op == "sig" and k == "sig" and isinstance(x, str) and len(x) >= 2:
            c = x[-1]
            parent[k] = x[:-1] + ("0" if c != "0" else "1")
            return "/".join(map(str, path))
        if op in ("hplus", "hminus") and is_int(x) and (k.endswith("height") or k.endswith("_h")) and k != "tip_height":
            parent[k] = x + 1 if op == "hplus" else max(0, x - 1)
            return "/".join(map(str, path))
        if op in ("tplus", "tminus") and is_int(x) and k in TIMES:
            parent[k] = x + 1 if op == "tplus" else max(0, x - 1)
            return "/".join(map(str, path))
        if op == "dropopt" and k in OPTIONAL:
            del parent[k]
            return "/".join(map(str, path))
    return None

def main():
    root, out, op = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(os.path.join(out, "vectors"), exist_ok=True)
    for name in ["spec", "schemas", "registry", "profiles", "conformance", "CONFORMANCE.md"]:
        dst = os.path.join(out, name)
        if not os.path.lexists(dst):
            os.symlink(os.path.join(root, name), dst)
    for f in os.listdir(os.path.join(root, "vectors")):
        if f == "security-conformance.json":
            continue
        dst = os.path.join(out, "vectors", f)
        if not os.path.lexists(dst):
            os.symlink(os.path.join(root, "vectors", f), dst)
    d = json.load(open(os.path.join(root, "vectors", "security-conformance.json")))
    sites = {}
    for c in d["cases"]:
        site = mutate(c["inputs"], op)
        c["id"] = c["id"] + "#" + op
        sites[c["id"]] = site
    json.dump(d, open(os.path.join(out, "vectors", "security-conformance.json"), "w"))
    json.dump(sites, open(os.path.join(out, "mutation-sites.json"), "w"), indent=0)
    n = sum(1 for s in sites.values() if s)
    print(f"{op}: mutated {n}/{len(sites)} cases -> {out}")

if __name__ == "__main__":
    main()
