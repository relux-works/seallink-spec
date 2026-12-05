#!/usr/bin/env python3
"""PoC (slice B): seallink-log-fraud/1 at protocol maxima vs the 1,048,576 B cap.

Claim under test (SPEC-05 §6 item 4, spec/SPEC-05-contracts-and-credentials.md:205):
  "seallink-log-fraud/1 (<= 1048576 B [1 MiB], accommodating 64 x 32-of-32 predecessor hops)"
and ADR-035:16/36 ("maximum legal predecessor_chain comfortably fits ... even with ... full
SMT/RFC-9162 proofs"; "guaranteed portability of fraud proofs within 1 MiB").

Method: build schema-valid (closed Draft 2020-12, Registry over all schemas/*.schema.json)
LogFraudProof instances in every mode, with 64 predecessor hops whose terminal checkpoints are
32-of-32 BIP-340 signed, and every other field at the largest value an honest prover may be
forced to carry.  Serialize as Restricted JCS and count bytes.  Signature/key/hash hex values are
dummy but length-exact (sizes do not depend on the hex content).

Every size-driving field is chosen by the log operator (the party a fraud proof polices):
issuer name (<=255, NameStr), owner_policy (OwnerScriptPolicy, up to 15-of-15), link.<role>
(ThresholdPolicy, up to 32-of-32), next/handover seal policy (ScriptPolicy, up to 15-of-15),
handover count (cold walk <= 64 hops), SMT path shape (<= 256 non-default siblings), and the bytes
of any malformed committed record (rec_b_raw_hex / cp_next_raw_hex, <= 131072 hex).
Honest RFC 9162 bounds for seq <= 4096: inclusion <= 12 hashes, consistency <= 13, peaks <= 12;
BatchMerkleProof <= 16 steps (batch_count <= 65536).

RESULT: CONFIRMED iff a schema-valid, minimal-required (cold verifier, no optional catch-up
proofs) 64-hop 32-of-32 fraud proof whose remaining content is fixed by the operator's legal
choices exceeds 1,048,576 B.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import (Prof, schema_errors, size, json_depth, fraud_common, log_checkpoint, log_revocation,
                     log_reinstatement, smt_proof, batch_proof, inclusion_proof, predecessor_chain,
                     state_record_inclusion, hex64, hexn, write_json, result, OBJECT_TYPES, WORKDIR)

CAP = OBJECT_TYPES["seallink-log-fraud/1"]["max_bytes"]
assert CAP == 1048576, CAP

NARROW = Prof(name_len=11, owner="key", role_n=32, seal="key", smt_siblings=32)   # literal "64 x 32-of-32"
MAXH = Prof()                                                                      # operator max, honest bounds
MAXH_SMT40 = Prof(smt_siblings=40)                                                 # operator max but realistic SMT
TYPICAL = Prof(name_len=11, owner="key", role_n=1, seal="key", smt_siblings=32)   # 1-of-1 baseline
MS2OF3 = Prof(name_len=11, owner="key", role_n=3, seal="key", smt_siblings=32)    # ADR-035 "2-of-3" wording


def mode2(p, hops, variant="2a", hop_extras="none"):
    f = fraud_common(p)
    f.update({
        "fraud_mode": "revocation_omission",
        "cp_a": log_checkpoint(p, "cp_a", log_tag="L0", predecessor=False),
        "cp_a_txid": hex64("cp_a_txid"),
        "cp_b": log_checkpoint(p, "cp_b", log_tag="L64"),
        "cp_b_txid": hex64("cp_b_txid"),
        "revocation": log_revocation(p, "rev", state_seq=266240),
        "batch_proof": batch_proof(p, "rev"),
        "checkpoints_proof": inclusion_proof(p, "a-in-term"),
    })
    if variant == "2a":
        f["smt_proof"] = smt_proof(p, "b", state="absent")
    elif variant == "2c-structured":
        f["smt_proof"] = smt_proof(p, "b", state="included")
        f["rec_b"] = log_reinstatement(p, "recb", state_seq=266241)
        f["rec_b_inclusion"] = state_record_inclusion(p, "recb")
    elif variant == "2c-raw":
        f["smt_proof"] = smt_proof(p, "b", state="included")
        f["rec_b_raw_hex"] = hexn("recb-raw", 131072)
        f["rec_b_inclusion"] = state_record_inclusion(p, "recb")
    else:
        raise ValueError(variant)
    if hops:
        f["predecessor_chain"] = predecessor_chain(p, hops, hop_extras)
    return f


def mode3(p, hops, minimal=False):
    f = fraud_common(p)
    f.update({
        "fraud_mode": "illegal_reversion",
        "cp_a": log_checkpoint(p, "cp_a", log_tag="L0", predecessor=False),
        "cp_a_txid": hex64("cp_a_txid"),
        "cp_b": log_checkpoint(p, "cp_b", log_tag="L64"),
        "cp_b_txid": hex64("cp_b_txid"),
        "checkpoints_proof": inclusion_proof(p, "a-in-term"),
        "smt_proof_a": smt_proof(p, "a", state="included"),
        "rec_a": log_reinstatement(p, "reca", state_seq=266240),
        "smt_proof_b": smt_proof(p, "b", state="included"),
        "rec_b": log_reinstatement(p, "recb", state_seq=266241),
        "rec_b_inclusion": state_record_inclusion(p, "recb"),
    })
    if minimal:  # ancestry via on-chain seal-chain descent instead of RFC 9162 inclusion proofs (SPEC-05:207)
        del f["checkpoints_proof"]
        del f["rec_b_inclusion"]["checkpoints_proof"]
    if hops:
        f["predecessor_chain"] = predecessor_chain(p, hops)
    return f


def mode2_one_catchup(p, hops):
    """Warm verifier: walk stops at the first persisted log_heads entry (SPEC-05:159 item 4), so at most ONE hop
    (the one whose persisted head is advanced) carries head_inclusion_proof + head_consistency_proof."""
    f = mode2(p, hops, "2a")
    if hops:
        from wirelib import predecessor_hop
        f["predecessor_chain"][-1] = predecessor_hop(p, 0, "catchup")
    return f


def mode4(p, hops, raw):
    f = fraud_common(p)
    f.update({
        "fraud_mode": "invalid_checkpoint_chain",
        "cp_next_txid": hex64("cp_next_txid"),
        "cp_prev": log_checkpoint(p, "cp_prev", log_tag="L64"),
        "cp_prev_txid": hex64("cp_prev_txid"),
        "peaks": [hex64("peak", i) for i in range(12)],
    })
    if raw:
        f["cp_next_raw_hex"] = hexn("cpnext-raw", 131072)
    else:
        f["cp_next"] = log_checkpoint(p, "cp_next", log_tag="L64")
    if hops:
        f["predecessor_chain"] = predecessor_chain(p, hops)
    return f


def max_fitting_hops(builder):
    lo, hi = 0, 64
    if size(builder(0)) > CAP:
        return -1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if size(builder(mid)) <= CAP:
            lo = mid
        else:
            hi = mid - 1
    return lo


def breakdown(f):
    rows = {}
    for k, v in f.items():
        if k == "predecessor_chain":
            continue
        rows[k] = size({k: v}) - 2  # '"k":value'
    if "predecessor_chain" in f:
        pc = f["predecessor_chain"]
        rows["predecessor_chain (total)"] = size({"predecessor_chain": pc}) - 2
        rows["predecessor_chain per hop (max)"] = max(size(h) for h in pc)
        rows["  hop.checkpoint.signatures (32-of-32 SignatureSet)"] = size(pc[0]["checkpoint"]["signatures"])
        rows["  hop.checkpoint.payload"] = size(pc[0]["checkpoint"]["payload"])
        rows["  hop.checkpoint.payload.issuer (RoleIssuerPin)"] = size(pc[0]["checkpoint"]["payload"]["issuer"])
    return rows


def main():
    scen = [
        ("A narrow-literal: 64x32-of-32, short name, key policies, SMT 32, Mode 2a (cold)", NARROW,
         lambda h: mode2(NARROW, h, "2a")),
        ("B operator-max: 64x32-of-32, name 255, 15-of-15 owner+seal, SMT 256, Mode 2a (cold)", MAXH,
         lambda h: mode2(MAXH, h, "2a")),
        ("C operator-max but SMT 40 siblings, Mode 2a (cold)", MAXH_SMT40,
         lambda h: mode2(MAXH_SMT40, h, "2a")),
        ("D operator-max, Mode 2c structured rec_b + rec_b_inclusion (cold)", MAXH,
         lambda h: mode2(MAXH, h, "2c-structured")),
        ("E operator-max, Mode 2c rec_b_raw_hex 131072 hex + rec_b_inclusion (cold)", MAXH,
         lambda h: mode2(MAXH, h, "2c-raw")),
        ("F operator-max, Mode 2a + catch-up proofs on ALL hops (not reachable: walk stops at 1st persisted head)", MAXH,
         lambda h: mode2(MAXH, h, "2a", hop_extras="catchup")),
        ("F1 operator-max, Mode 2a + catch-up proofs on the single hop where a warm walk stops", MAXH,
         lambda h: mode2_one_catchup(MAXH, h)),
        ("G operator-max, Mode 3 included-slot (rec_a, rec_b, rec_b_inclusion) (cold)", MAXH,
         lambda h: mode3(MAXH, h)),
        ("G-min operator-max, Mode 3d forward-dated-key conviction, strictly required fields only (cold)", MAXH,
         lambda h: mode3(MAXH, h, minimal=True)),
        ("H operator-max, Mode 4 cp_next_raw_hex 131072 hex + peaks 12 (cold)", MAXH,
         lambda h: mode4(MAXH, h, raw=True)),
        ("I operator-max, Mode 4 structured cp_next + peaks 12 (cold)", MAXH,
         lambda h: mode4(MAXH, h, raw=False)),
        ("J narrow-literal, Mode 2c structured rec_b + rec_b_inclusion (cold)", NARROW,
         lambda h: mode2(NARROW, h, "2c-structured")),
        ("K narrow-literal, Mode 2a + per-hop stateful catch-up proofs", NARROW,
         lambda h: mode2(NARROW, h, "2a", hop_extras="catchup")),
        ("L ADR-035 wording: 2-of-3 role policy, Mode 2a + catch-up proofs", MS2OF3,
         lambda h: mode2(MS2OF3, h, "2a", hop_extras="catchup")),
        ("M baseline 1-of-1, Mode 2a + catch-up proofs", TYPICAL,
         lambda h: mode2(TYPICAL, h, "2a", hop_extras="catchup")),
        ("Z schema-max padding per hop (64-hash proofs + reorg_prev_checkpoint) -- attacker padding, irrelevant", MAXH,
         lambda h: mode2(MAXH, h, "2a", hop_extras="schemamax")),
    ]
    out = {"cap_bytes": CAP, "profiles": {"NARROW": NARROW.describe(), "MAXH": MAXH.describe(),
                                          "MAXH_SMT40": MAXH_SMT40.describe(), "TYPICAL": TYPICAL.describe(),
                                          "MS2OF3": MS2OF3.describe()},
           "scenarios": []}
    print(f"seallink-log-fraud/1 max_bytes = {CAP}")
    print(f"{'scenario':100s} {'bytes@64':>10s} {'fits':>5s} {'max hops':>8s} schema")
    for label, p, build in scen:
        f64 = build(64)
        errs = schema_errors(f64, "seallink-log-fraud/1")
        n = size(f64)
        mh = max_fitting_hops(build)
        row = {"scenario": label, "bytes_at_64_hops": n, "fits_1MiB": n <= CAP, "over_by": max(0, n - CAP),
               "max_hops_that_fit": mh, "schema_valid": not errs, "schema_errors": errs[:5],
               "json_depth": json_depth(f64), "breakdown": breakdown(f64)}
        out["scenarios"].append(row)
        print(f"{label[:100]:100s} {n:10d} {str(n <= CAP):>5s} {mh:8d} {'valid' if not errs else 'INVALID ' + errs[0]}")
    write_json(os.path.join(WORKDIR, "measurements_logfraud.json"), out)

    s = {r["scenario"].split()[0]: r for r in out["scenarios"]}
    for k in ("A", "B", "D", "E", "G-min"):
        print(f"\nBreakdown {s[k]['scenario']}:")
        for kk, vv in s[k]["breakdown"].items():
            print(f"   {kk:60s} {vv:9d}")
    all_valid = all(r["schema_valid"] for r in out["scenarios"])
    if not all_valid:
        print("ERROR: some instance not schema-valid")
        sys.exit(2)
    a, b = s["A"], s["B"]
    over = [k for k in ("B", "C", "D", "E", "F1", "G", "G-min", "H", "I") if not s[k]["fits_1MiB"]]
    print(f"\nnarrow-literal 64x32-of-32 (A): {a['bytes_at_64_hops']} B (fits={a['fits_1MiB']}); "
          f"operator-max scenarios over 1 MiB: {over}")
    confirmed = bool(over)
    result(confirmed,
           f"64x32-of-32 Mode-2a cold proof: narrow {a['bytes_at_64_hops']} B, operator-max {b['bytes_at_64_hops']} B; "
           f"{len(over)} honest-required operator-max variants exceed {CAP} B ({', '.join(over)})"
           if confirmed else f"all honest-required variants fit {CAP} B")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:  # pragma: no cover
        print("ERROR:", repr(e))
        print("RESULT: NOT-CONFIRMED -- error")
        sys.exit(2)
