#!/usr/bin/env python3
"""poc_logfraud_predecessor_chain_cap — the "predecessor_chain <= 64" that seallink-log-fraud/1 must support does not fit
its 262144 B registry cap once the log's role policy is larger than ~7 keys (and only ~16 hops fit at 32-of-32).

Prose / schema / registry inputs (all printed below with line numbers):
  * SPEC-05 §6: the fraud proof is "supporting `predecessor_chain <= 64` above `TrustedEpochAnchor`"; cold verifiers
    authenticate every predecessor log "via cold `predecessor_chain` `maxItems: 64`".
  * schemas/log.schema.json: predecessor_chain items are PredecessorTerminalCheckpoint {checkpoint: LogCheckpoint (a full
    signed envelope), checkpoint_txid, ...}, maxItems 64.
  * registry/object-types.json: seallink-log-fraud/1 max_bytes 262144; seallink-log-checkpoint/1 (roles notary/release/cred)
    16384 B; D20-DEC-9 sized the same log roles' revocation/reinstatement records for "full 32-of-32 BIP-340" envelopes.

The PoC builds Mode-4 (invalid_checkpoint_chain, the smallest mode) fraud proofs with REAL reference-signed terminal
checkpoints (network "main", short issuer name, single-key owner — i.e. the *smallest* checkpoint for a given role policy),
validates them against the closed schema, measures canonical bytes and runs the reference SPEC-01 §7 pipeline.

Usage: python3 -B poc_logfraud_predecessor_chain_cap.py [--repo PATH]
"""
import sys

sys.dont_write_bytecode = True
import os  # noqa: E402
import re  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import *  # noqa: E402,F401,F403


def grep(path, pat, maxlen=260):
    out = []
    with open(os.path.join(REPO, path), encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            m = re.search(pat, line)
            if m:
                s = max(0, m.start() - 60)
                out.append(f"  {path}:{i}: ...{line[s:s + maxlen].strip()}...")
    return out


def small_checkpoint(n, tag, m=None):
    """Smallest realistic signed terminal checkpoint for an m-of-n role policy (m defaults to n)."""
    iss, sks = issuer_pin(n, name="id/notary-college", owner_n=1, tag=tag)
    m = m or n
    iss["role_policy"]["m"] = m
    p = {"type": "seallink-log-checkpoint/1", "network": "main", "genesis": H("g"), "role": "notary", "issuer": iss,
         "log_id": H(tag + "l"), "genesis_seal_outpoint": outpoint(tag + "gs", 0), "seq": 4096, "prev_checkpoint_id": H(tag + "pc"),
         "prev_log_outpoint": outpoint(tag + "plo", 1), "batch_count": 1, "cumulative_entries_count": 4096,
         "batch_root": H("br"), "denials_root": H("dr"), "checkpoints_root": H("cr"),
         "terminal": True, "handover_next_vout": 1, "handover_next_policy": {"kind": "key", "pk": comp(tag + "hn")}}
    return sl.sign_envelope(p, sks[:m], policy_pks=iss["role_policy"]["pks"], m=m)


def fraud(n, k, cache={}, m=None):
    key = (m or n, n)
    if key not in cache:
        cache[key] = small_checkpoint(n, f"pc{n}", m=m)
    cp = cache[key]
    return {"type": "seallink-log-fraud/1", "network": "main", "genesis": H("g"), "role": "notary", "log_id": H("L"),
            "genesis_seal_outpoint": outpoint("Lgs", 0), "fraud_mode": "invalid_checkpoint_chain",
            "cp_prev": cp, "cp_prev_txid": H("cpp"), "cp_next": cp, "cp_next_txid": H("cpn"),
            "predecessor_log_id": H("Lp"),
            "predecessor_chain": [{"checkpoint": cp, "checkpoint_txid": H(f"t{i}")} for i in range(k)]}


def main():
    print(f"repo: {REPO}")
    print("Normative inputs:")
    for path, pat in (("spec/SPEC-05-contracts-and-credentials.md", r"supporting `predecessor_chain <= 64`"),
                      ("spec/SPEC-05-contracts-and-credentials.md", r"via cold `predecessor_chain` `maxItems: 64`"),
                      ("registry/object-types.json", r'"max_bytes": 262144'),
                      ("registry/object-types.json", r"16384 B cap accommodates full 32-of-32"),
                      ("schemas/log.schema.json", r'"predecessor_chain": \{')):
        for line in grep(path, pat)[:2]:
            print(line)
    t = "seallink-log-fraud/1"
    c = cap(t)
    print(f"\nregistry cap({t}) = {c} B; global pre-parse ceiling = 1048576 B")
    print("\nSmallest signed terminal checkpoint per role policy, and Mode-4 fraud proof with 64 predecessor hops:")
    worst = None
    for m, n in ((1, 1), (3, 3), (3, 5), (5, 5), (7, 7), (8, 8), (9, 16), (16, 16), (17, 32), (32, 32)):
        cp = small_checkpoint(n, f"pc{n}", m=m)
        f64 = fraud(n, 64, m=m)
        s64 = size(f64)
        # largest k that fits the cap
        kmax = 0
        for k in range(64, -1, -1):
            if size(fraud(n, k, m=m)) <= c:
                kmax = k
                break
        se = schema_err(f64)
        w = wire(f64)
        print(f"  {m:2d}-of-{n:<2d} checkpoint {size(cp):6d} B | 64-hop proof {s64:8d} B (schema={'ok' if se is None else se}, "
              f"wire={w}) | max hops that fit 262144 B: {kmax}")
        if (m, n) == (32, 32):
            worst = (s64, kmax, w, se)
    # boundary demonstration at 32-of-32
    s64, kmax, w, se = worst
    fk = fraud(32, kmax)
    fk1 = fraud(32, kmax + 1)
    print(f"\n32-of-32: {kmax} hops -> {size(fk)} B wire={wire(fk)};  {kmax + 1} hops -> {size(fk1)} B wire={wire(fk1)}")
    if se is None and w == "WIRE_SIZE" and kmax < 64:
        print(f"CONFIRMED: a schema-valid seallink-log-fraud/1 with the 64 predecessor hops SPEC-05 says it supports is {s64} B at 32-of-32 "
              f"(> {c} B cap) and is refused WIRE_SIZE; only {kmax} hops fit at 32-of-32, and 64 hops fit only for role policies of <= ~7 signers")
        return 0
    print("NOT REPRODUCED: 64 predecessor hops fit the cap")
    return 1


if __name__ == "__main__":
    sys.exit(main())
