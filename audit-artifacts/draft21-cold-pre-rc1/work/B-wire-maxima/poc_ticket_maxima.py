#!/usr/bin/env python3
"""PoC (slice B): seallink-ticket/1 at protocol maxima vs the 1,048,576 B cap.

Anchors: profiles/PROFILE-artifact-v1.md:23 (ticket <= 1 MiB, notarizations[0..32]),
:27 (hardened mode = 100% coverage of ALL n trusted notaries, quorum_m), :35/:38 (predecessor_chain
<= 64, mandatory 5-site catch-up), schemas/profile-artifact.schema.json (ArtifactTicket,
NotarizationTicketEntry, AbsentNotaryProof, GatekeeperPolicy trusted_notaries<=32, quorum_m<=32),
spec/SPEC-05 §6 (cold walk <= 64 handover hops without TrustedEpochAnchor).

Builds schema-valid tickets for honest configurations and measures Restricted-JCS bytes.
RESULT: CONFIRMED iff at least one configuration that the normative text admits (legal
GatekeeperPolicy + legal issuer/notary configuration, honest proof lengths, no optional padding)
yields a ticket that cannot fit 1,048,576 B.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import (Prof, schema_errors, size, json_depth, log_checkpoint, smt_proof, batch_proof,
                     inclusion_proof, consistency_proof, predecessor_chain, issuer_pin, signature_set,
                     hex64, write_json, result, OBJECT_TYPES, WORKDIR)

CAP = OBJECT_TYPES["seallink-ticket/1"]["max_bytes"]
assert CAP == 1048576

MAXH = Prof(smt_siblings=40)                       # operator-max structural fields, realistic SMT path
MAXH256 = Prof()                                   # + operator-inflated SMT path (256)
NARROW = Prof(name_len=11, owner="key", role_n=32, seal="key", smt_siblings=32)
TYP = Prof(name_len=11, owner="key", role_n=1, seal="key", smt_siblings=32)
MS23 = Prof(name_len=11, owner="key", role_n=3, seal="key", smt_siblings=32)

TARGET = hex64("target")
AI = {"scheme": "sha256", "digest": hex64("artifact-digest")}


def notary_act(p, tag):
    pl = {"type": "seallink-notary/1", "network": p.network, "genesis": hex64("genesis"),
          "act_kind": "artifact-notarization", "notary": issuer_pin(p, "notary-" + tag),
          "lifecycle": "log_tracked", "log_id": hex64("log", tag), "target_sha256": TARGET,
          "details": {"kind": "artifact-notarization", "artifact_identity": AI,
                      "claims": [{"claim_id": "sec/malware-scan", "verdict": "pass"}]},
          "tip_height": 1234567, "tip_hash": hex64("tip"), "attested_at": 4102444800}
    return {"payload": pl, "signatures": signature_set("notary-role-" + tag, p.role_n)}


def release_record(p):
    pl = {"type": "seallink-release/1", "network": p.network, "genesis": hex64("genesis"),
          "issuer": issuer_pin(p, "rel-issuer"), "product_id": "acme/app", "version_str": "1.0.0",
          "release_seq": 1, "artifact_identity": AI, "target_sha256": TARGET, "lifecycle": "log_tracked",
          "log_id": hex64("log", "rel"), "released_at": 4102444800}
    return {"payload": pl, "signatures": signature_set("rel-role", p.role_n)}


def smt(p, tag, kind):
    s = smt_proof(p, tag, state="absent")
    s["key_str"] = ("act:" if kind == "act" else "target:") + hex64("k", tag) + "|*"
    return s


def notarization(p, tag, hops=0, separate_head=True, catchup=False):
    e = {"notary_act": notary_act(p, tag),
         "checkpoint": log_checkpoint(p, "nb-" + tag, log_tag=tag, predecessor=hops > 0),
         "checkpoint_txid": hex64("nbtx", tag),
         "batch_proof": batch_proof(p, "nb-" + tag),
         "act_smt_proof": smt(p, "act-" + tag, "act"),
         "target_smt_proof": smt(p, "tgt-" + tag, "target")}
    if separate_head:
        e["head_checkpoint"] = log_checkpoint(p, "nh-" + tag, log_tag=tag, predecessor=hops > 0)
        e["head_checkpoint_txid"] = hex64("nhtx", tag)
        e["checkpoints_proof"] = inclusion_proof(p, "nb-in-head-" + tag)
    if catchup:
        e["head_inclusion_proof"] = inclusion_proof(p, "hip-" + tag)
        e["head_consistency_proof"] = consistency_proof(p, "hcp-" + tag, 13)
    if hops:
        e["predecessor_chain"] = predecessor_chain(p, hops)
    return e


def absent_proof(p, tag, hops=0):
    e = {"log_id": hex64("log", tag),
         "head_checkpoint": log_checkpoint(p, "ah-" + tag, log_tag=tag, predecessor=hops > 0),
         "head_checkpoint_txid": hex64("ahtx", tag),
         "target_smt_proof": smt(p, "atgt-" + tag, "target")}
    if hops:
        e["predecessor_chain"] = predecessor_chain(p, hops)
    return e


def ticket(p, notarizations=(), absents=(), release_hops=None):
    t = {"type": "seallink-ticket/1", "network": p.network, "genesis": hex64("genesis"),
         "artifact_identity": AI, "target_sha256": TARGET, "notarizations": list(notarizations)}
    if absents:
        t["absent_notary_proofs"] = list(absents)
    if release_hops is not None:
        t.update({"release": release_record(p),
                  "release_checkpoint": log_checkpoint(p, "rb", log_tag="rel", predecessor=release_hops > 0),
                  "release_checkpoint_txid": hex64("rbtx"),
                  "release_batch_proof": batch_proof(p, "rb"),
                  "release_head_checkpoint": log_checkpoint(p, "rh", log_tag="rel", predecessor=release_hops > 0),
                  "release_head_checkpoint_txid": hex64("rhtx"),
                  "release_checkpoints_proof": inclusion_proof(p, "rb-in-rh"),
                  "release_smt_proof": smt(p, "rel", "act")})
        t["release_smt_proof"]["key_str"] = "rel:" + hex64("k", "rel") + "|*"
        if release_hops:
            t["release_predecessor_chain"] = predecessor_chain(p, release_hops)
    return t


def max_n(build, hi):
    lo = 0
    if size(build(0)) > CAP:
        return -1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if size(build(mid)) <= CAP:
            lo = mid
        else:
            hi = mid - 1
    return lo


def main():
    scen = [
        # label, builder(n) for sweep, n_at_report, sweep_hi, sweep_var
        ("T1 standard q=1: 1 notarization, notary lineage 64 hops, 32-of-32 operator-max (SMT 40)",
         lambda n: ticket(MAXH, [notarization(MAXH, "N1", hops=n)]), 64, 64, "notary hops"),
        ("T1b same with operator-inflated SMT paths (256)",
         lambda n: ticket(MAXH256, [notarization(MAXH256, "N1", hops=n)]), 64, 64, "notary hops"),
        ("T1c narrow-literal 32-of-32 (short name, key policies), notary lineage 64 hops",
         lambda n: ticket(NARROW, [notarization(NARROW, "N1", hops=n)]), 64, 64, "notary hops"),
        ("T2 require_release: log_tracked release (lineage n hops) + 1 notarization (lineage n hops), 32-of-32",
         lambda n: ticket(MAXH, [notarization(MAXH, "N1", hops=n)], release_hops=n), 64, 64, "hops per lineage"),
        ("T2b same, 2-of-3 policies, short names",
         lambda n: ticket(MS23, [notarization(MS23, "N1", hops=n)], release_hops=n), 64, 64, "hops per lineage"),
        ("T3 hardened q=32: 32 notarizations (separate head), 0 handovers, 32-of-32 operator-max",
         lambda n: ticket(MAXH, [notarization(MAXH, f"N{i}") for i in range(n)]), 32, 32, "notarizations"),
        ("T3b hardened q=32: 32 notarizations, act anchored in head (no separate head), 32-of-32 narrow",
         lambda n: ticket(NARROW, [notarization(NARROW, f"N{i}", separate_head=False) for i in range(n)]), 32, 32,
         "notarizations"),
        ("T4 hardened n=32 q=1: 1 notarization + 31 absent proofs, 0 handovers, 32-of-32 operator-max",
         lambda n: ticket(MAXH, [notarization(MAXH, "N0")], [absent_proof(MAXH, f"A{i}") for i in range(n)]),
         31, 31, "absent proofs"),
        ("T5 hardened n=32 q=1, every notary lineage h hops (sweep h), 2-of-3 policies, short names",
         lambda n: ticket(MS23, [notarization(MS23, "N0", hops=n)], [absent_proof(MS23, f"A{i}", hops=n) for i in range(31)]),
         64, 64, "hops per notary lineage"),
        ("T6 hardened n=32 q=1, every notary lineage h hops (sweep h), 1-of-1 policies",
         lambda n: ticket(TYP, [notarization(TYP, "N0", hops=n)], [absent_proof(TYP, f"A{i}", hops=n) for i in range(31)]),
         64, 64, "hops per notary lineage"),
        ("T7 baseline: 1-of-1, standard q=1, notary lineage 64 hops",
         lambda n: ticket(TYP, [notarization(TYP, "N1", hops=n)]), 64, 64, "notary hops"),
    ]
    out = {"cap_bytes": CAP, "scenarios": []}
    print(f"seallink-ticket/1 max_bytes = {CAP}")
    print(f"{'scenario':104s} {'bytes':>9s} {'fits':>5s} {'max n':>6s} sweep-var")
    for label, build, nrep, hi, var in scen:
        t = build(nrep)
        errs = schema_errors(t, "seallink-ticket/1")
        n = size(t)
        mx = max_n(build, hi)
        out["scenarios"].append({"scenario": label, "n": nrep, "bytes": n, "fits_1MiB": n <= CAP,
                                 "over_by": max(0, n - CAP), "max_n_that_fits": mx, "sweep_variable": var,
                                 "schema_valid": not errs, "schema_errors": errs[:5], "json_depth": json_depth(t)})
        print(f"{label[:104]:104s} {n:9d} {str(n <= CAP):>5s} {mx:6d} {var}{'' if not errs else ' INVALID ' + errs[0]}")
    # per-element sizes
    el = {"notary_act_32of32_opmax": size(notary_act(MAXH, "x")),
          "log_checkpoint_32of32_opmax": size(log_checkpoint(MAXH, "x")),
          "predecessor_hop_32of32_opmax": size(predecessor_chain(MAXH, 1)[0]),
          "absent_proof_32of32_opmax_0hops": size(absent_proof(MAXH, "x")),
          "notarization_32of32_opmax_0hops_separate_head": size(notarization(MAXH, "x")),
          "notarization_32of32_narrow_0hops_head_eq_checkpoint": size(notarization(NARROW, "x", separate_head=False)),
          "predecessor_hop_2of3_short": size(predecessor_chain(MS23, 1)[0]),
          "predecessor_hop_1of1_short": size(predecessor_chain(TYP, 1)[0])}
    out["elements"] = el
    print("\nElement sizes (bytes):")
    for k, v in el.items():
        print(f"   {k:58s} {v:8d}")
    write_json(os.path.join(WORKDIR, "measurements_ticket.json"), out)
    if not all(r["schema_valid"] for r in out["scenarios"]):
        print("ERROR: invalid instance")
        sys.exit(2)
    s = {r["scenario"].split()[0]: r for r in out["scenarios"]}
    over = [k for k, r in s.items() if not r["fits_1MiB"]]
    result(bool(over), f"ticket configurations over {CAP} B: {over}; T1 (1 notarization, 64x32-of-32 lineage) = "
                       f"{s['T1']['bytes']} B; T3 (q=32, 32-of-32, 0 hops) = {s['T3']['bytes']} B; "
                       f"T5 (n=32, 2-of-3) fits only up to {s['T5']['max_n_that_fits']} hops/lineage")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print("RESULT: NOT-CONFIRMED -- error")
        sys.exit(2)
