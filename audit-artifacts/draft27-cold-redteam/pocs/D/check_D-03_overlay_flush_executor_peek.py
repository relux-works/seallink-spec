#!/usr/bin/env python3
"""D-03 quick check (Class III) — overlay flush vs executor-target ordering.

Hypothesis: a Step 10c `SEAL_SPENT` (or 7c/8) refusal returns before Step 10d verifies `executor_ref`, so the buffered
closure is discarded and the grant resurrects after mempool eviction; or a foreign-executor grant gets durable writes.

Spec: SPEC-06:157 (Step 9 note: "any buffered Step 10c closure is discarded via ReadOnlyJournalOverlay UNLESS the
grant targets this executor"), SPEC-06:163 (10c closure "committed strictly when the grant targets this executor via
verified concrete executor or verified executor_ref"), SPEC-06:203 (flush on authenticated revocation refusals, ZERO
mutations on foreign-executor requests), SPEC-02:301.  Pinned by published vector
`d26m-s7-grant-eref-spent-auth-fenced-refuse` (authenticated executor_ref grant MUST attempt the closure commit) and
the `d26m-s7-grant-eref-preauth-*-0w` / `d26m-s12c-preauth-wrong-exec-spent-seal-zero-mut` zero-write vectors.
Code: tools/seallink_verifier.py:20629-20656 (_verify_backing_grant_chain: on failure with pending closures, an
out-of-order read-only peek `_grant_targets_this_executor` (19177-19262) decides the closures-only flush).
Exit 1 = defence confirmed (claim NOT reproduced); exit 2 = harness error.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sv, sl = U.sv, U.sl
R = U.Result("D-03")


def eref_fx():
    f = U.base_inv_fx()
    gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    del gp["executor"]
    gp["executor_ref"] = {"label": "work", "provider_of": "id/alice", "service_type": "mail"}
    U.reanchor_grant(f, gp)
    return f


def add_mempool_revoke(f):
    seal = f["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
    rev = U.h32("d03-revoke-tx")
    f["chain"]["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"] = rev
    f["chain"]["txs"][rev] = {"in_mempool": True, "inputs": [U.make_policy_input(seal["txid"], seal["vout"], seal["script_policy"])],
                              "outputs": {"0": {"script_pubkey_hex": U.spk_hex(seal["script_policy"]), "value_sat": 990000}}}


def resign(inputs, sk, label):
    p = copy.deepcopy(inputs["invocation"]["payload"])
    p["nonce"] = U.h32(label)
    out = copy.deepcopy(inputs)
    out["invocation"] = sl.sign_envelope(p, [sk])
    return out


try:
    agent_sk = U.kp("agent-req")["sk"]
    for label, mk in (("executor_ref (trace-01 shape)", eref_fx), ("concrete executor", U.base_inv_fx)):
        f = mk()
        live = U.normalize_inputs(f)
        f_rev = copy.deepcopy(f)
        add_mempool_revoke(f_rev)
        revoked = U.normalize_inputs(f_rev)
        v = U.verifier()
        j = U.journal(v, {"journal_id": U.h32("d03-" + label)})
        r = U.invoke(v, revoked, j)
        R.check(f"[{label}] mempool revocation -> SEAL_SPENT with a DURABLE closure",
                (r.verdict, r.refusal_code, [e["body"].get("cause") for e in j.entries if e["kind"] == "closure"]),
                ("REFUSE", "SEAL_SPENT", ["SEAL_SPENT"]))
        r2 = U.invoke(v, resign(live, agent_sk, "d03-after-evict-" + label), j)
        R.check(f"[{label}] after mempool eviction the grant stays closed (no resurrection)", (r2.verdict, r2.refusal_code), ("REFUSE", "SEAL_SPENT"))
        r3 = U.invoke(v, resign(live, agent_sk, "d03-ctl-" + label), U.journal(v, {"journal_id": U.h32("d03-ctl-" + label)}))
        R.check(f"[{label}] control: same request on a fresh journal without the spend admits", (r3.verdict, r3.refusal_code), ("ADMIT", None))

    # foreign-executor variants: ZERO mutations
    other = U.kp("d03-other-host-rcpt")
    f = U.base_inv_fx()
    gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    gp["executor"] = {"key": other["xonly"], "name": "id/other-host"}
    U.reanchor_grant(f, gp)
    add_mempool_revoke(f)
    inp = U.normalize_inputs(f)
    v = U.verifier()
    j = U.journal(v, {"journal_id": U.h32("d03-foreign-concrete")})
    r = U.invoke(v, inp, j)
    R.check("foreign concrete executor + spent seal -> refused before Step 9 with zero writes", (r.refusal_code, len(j.entries)), ("GRANT_EXECUTOR_MISMATCH", 0))
    f = eref_fx()
    add_mempool_revoke(f)
    inp = U.normalize_inputs(f)
    cfg = copy.deepcopy(inp["executor_cfg"])
    cfg["key"] = other["xonly"]
    p = copy.deepcopy(inp["invocation"]["payload"])
    p["executor"] = {"key": other["xonly"], "name": cfg["name"]}
    inp["invocation"] = sl.sign_envelope(p, [agent_sk])
    inp["executor_cfg"] = cfg
    j = U.journal(v, {"journal_id": U.h32("d03-foreign-eref")})
    r = U.invoke(v, inp, j)
    R.check("executor_ref resolving to ANOTHER executor + spent seal -> SEAL_SPENT with zero writes", (r.refusal_code, len(j.entries)), ("SEAL_SPENT", 0))

    # Step 7c variant: published mempool link.grant rotation vector persists the role closure durably
    c = U.H.case("d10-l1-mempool-role-rotation-refuse")
    v = U.verifier()
    j = U.journal(v, c["inputs"]["journal"])
    r = U.invoke(v, c["inputs"], j)
    R.check("Step 7c mempool rotation (d10-l1) -> NAME_ROLE_CHANGED + durable role closure",
            (r.refusal_code, [e["body"]["subject"]["subject_kind"] for e in j.entries if e["kind"] == "closure"]), ("NAME_ROLE_CHANGED", ["role"]))
    evicted = copy.deepcopy(c["inputs"])
    for rec in evicted["chain"]["names"].values():
        rec.pop("mempool_updates", None)
    r2 = U.invoke(v, resign(evicted, agent_sk, "d03-7c-after-evict"), j)
    R.check("Step 7c: after eviction of the rotation the journal still refuses", (r2.verdict, r2.refusal_code), ("REFUSE", "NAME_ROLE_CHANGED"))
    r3 = U.invoke(v, resign(evicted, agent_sk, "d03-7c-ctl"), U.journal(v, {"journal_id": U.h32("d03-7c-ctl")}))
    R.check("Step 7c control: evicted chain on a fresh journal admits (refusal above is the durable closure)", (r3.verdict, r3.refusal_code), ("ADMIT", None))

    # Pinning vectors
    for vid, want in (("d26m-s7-grant-eref-spent-auth-fenced-refuse", ("REFUSE", "JOURNAL_FENCED")),
                      ("d26m-s12c-preauth-wrong-exec-spent-seal-zero-mut", ("REFUSE", "SEAL_SPENT"))):
        R.check(f"published vector {vid}", U.H.run(U.H.case(vid)), want)
except Exception as exc:  # noqa: BLE001
    print(f"HARNESS ERROR: {type(exc).__name__}: {exc}")
    sys.exit(2)

print("== D-03")
for ln in R.lines:
    print(ln)
if not R.ok:
    print("RESULT D-03: CHECK ERROR (defence assertions failed — investigate)")
    sys.exit(2)
print("RESULT D-03: CLASS III (defended) — NOT REPRODUCED")
sys.exit(1)
