#!/usr/bin/env python3
"""D-09 — R8.5 "exact state-memoized DP" is exponential in |parent.capabilities| (<= 64) even with <= 8 classes.

Claim (Class I): SPEC-06:107 mandates an exact, state-memoized DP with "ZERO heuristic search-node cutoff",
bounded only by "<= 8 distinct multi-candidate equivalence classes". The memo key
(tools/seallink_ref.py:3683-3726) contains every pcap's matched-bit + pool signature, so with
n parent caps that are pairwise distinguishable (distinct quota max) and loose capacities, the number
of memo states at depth i is |{matched subsets of size <= i}| = sum_{k<=i} C(n,k), and each state tries
all n candidates. A NO-instance (delegate.pools max above every pcap max, so the leaf check
_pools_valid_for_mask fails for every assignment) forces exhaustive search; a YES-instance can be
built the same way (only the last candidate of the first class satisfies the leaf check).

Attack model: attacker owns ANY Namecoin name with a link.grant role key (id/mallory here). The
depth-2 path runs Step 9 R8.5 (SPEC-06:157) BEFORE Step 10 issuance/seal checks and Step 11c target
authority, so neither the root nor the child grant needs to exist on chain, no row coins, no seal
UTXOs, and no mailbox at the victim host are required. The refusal writes nothing to the journal
(no nonce burned), so the identical bytes can be re-sent indefinitely. A fully VALID grant variant
(depth-1, admitted) pays the same cost on every invocation, session open and bearer use
(tools/seallink_verifier.py:19886, 21903, 22871, 22881; no cache anywhere).

Negative controls: same request shapes with a sane pool / small n cost milliseconds.
Exit 0 iff the claim reproduces. Bounded runtime (~1 min).
"""
from __future__ import annotations

import copy
import os
import resource
import signal
import sys
import time
import traceback
from math import comb

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl, sv = U.sl, U.sv
R = U.Result("D-09")


# ---------------------------------------------------------------- direct DP instances
def direct_no_instance(n_pcaps: int, n_classes: int = 8) -> tuple[dict, list]:
    tgt = "mailbox:id/x:work"
    q = dict(kind="seallink/count", resource=tgt, unit="calls", window="term")
    pcaps = [{"action": "mail/read", "target": tgt, "quotas": [dict(q, max=str(1000 + j))]} for j in range(n_pcaps)]
    groups = [{"template": {"capabilities": [{"action": "mail/read", "target": tgt, "quotas": [dict(q, max=str(i + 1))]}]},
               "ranges": [{"count": 1}]} for i in range(n_classes)]
    return {"pools": [dict(q, max=str(10**6))], "groups": groups}, pcaps


def dp_calls_model(n: int, depth: int = 8) -> int:
    """Exact _dp call count for direct_no_instance (validated by profiling for n=8 and n=12)."""
    tot = 1
    for i in range(depth):
        states = 1 if i == 0 else sum(comb(n, k) for k in range(1, i + 1))
        tot += states * n
    return tot


# ---------------------------------------------------------------- end-to-end builders
def _ranges(i: int, rowk: dict) -> list:
    return [{"count": 1, "first": i, "script_policy": {"kind": "key", "pk": rowk["comp"]}, "txid": U.h32("d09-rowtx")}]


def depth2_request(n_pcaps: int, pool: int = 10**6) -> dict:
    """Depth-2 request by arbitrary name owner id/mallory; NOTHING but the name exists on chain."""
    fx = U.base_inv_fx()
    host = fx["executor_cfg"]
    m_own, m_gr, m_req = U.kp("d09-mallory-owner"), U.kp("d09-mallory-grant"), U.kp("d09-mallory-req")
    dk, csk, rowk = U.kp("d09-del"), U.kp("d09-cs"), U.kp("d09-row")
    m_pol = {"kind": "key", "pk": m_own["comp"]}
    m_reg = {"txid": U.h32("d09-mallory-reg"), "vout": 0}
    fx["chain"]["names"]["id/mallory"] = sv.make_name_history("id/mallory", m_reg, m_pol, {"link": {"grant": m_gr["xonly"]}})
    tgt = "mailbox:id/victim:work"  # NOT bound at this host: mallory has no target authority here
    q = dict(kind="seallink/count", resource=tgt, unit="calls", window="term")
    base_gp = fx["bundle"]["grants"][0]["payload"]
    root_p = {
        "capabilities": [{"action": "mail/read", "quotas": [dict(q, max=str(1000 + j))], "target": tgt} for j in range(n_pcaps)],
        "delegate": {
            "child_seal_key": csk["comp"],
            "groups": [{"ranges": _ranges(i, rowk),
                        "template": {"capabilities": [{"action": "mail/read", "quotas": [dict(q, max=str(i + 1))], "target": tgt}],
                                     "executor": {"key": host["key"], "name": host["name"]}, "notary_mode": "none",
                                     "recipient_rule": {"key": m_req["xonly"], "mode": "exact_key"}}} for i in range(8)],
            "key": dk["xonly"],
            "pools": [dict(q, max=str(pool))],
        },
        "executor": {"key": host["key"], "name": host["name"]},
        "genesis": base_gp["genesis"], "network": "main",
        "issuer": {"name": "id/mallory", "owner_policy": m_pol, "registration": m_reg, "role_policy": {"m": 1, "pks": [m_gr["xonly"]]}},
        "not_after_height": 760000, "not_before_height": 750000, "recent_block": base_gp["recent_block"],
        "recipient": {"key": m_req["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal",
                       "seal": {"script_policy": m_pol, "txid": U.h32("d09-root-seal-NOT-ON-CHAIN"), "vout": 0}},
        "type": "seallink-grant/1",
    }
    root_env = sl.sign_envelope(root_p, [m_gr["sk"]])
    root_id = sl.object_id(root_p)
    child_p = {
        "capabilities": [{"action": "mail/read", "quotas": [dict(q, max="1")], "target": tgt}],
        "executor": {"key": host["key"], "name": host["name"]},
        "genesis": base_gp["genesis"], "network": "main",
        "not_after_height": 755000, "not_before_height": 750000,
        "parent": {"grant_id": root_id, "ordinal": 1}, "recent_block": base_gp["recent_block"],
        "recipient": {"key": m_req["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal",
                       "seal": {"script_policy": {"kind": "key", "pk": csk["comp"]}, "txid": U.h32("d09-child-seal-NOT-ON-CHAIN"), "vout": 0}},
        "type": "seallink-grant/1",
    }
    child_env = sl.sign_envelope(child_p, [dk["sk"]])
    inv_p = copy.deepcopy(fx["invocation"]["payload"])
    inv_p["target"] = tgt
    inv_p["nonce"] = U.h32("d09-d2-nonce")
    inv_p["proof_path"] = [{"grant_id": root_id, "issuance_txid": U.h32("d09-root-iss-NOT-ON-CHAIN")},
                           {"grant_id": sl.object_id(child_p), "issuance_txid": U.h32("d09-child-iss-NOT-ON-CHAIN")}]
    fx["invocation"] = sl.sign_envelope(inv_p, [m_req["sk"]])
    fx["bundle"] = {"grants": [root_env, child_env], "manifests": fx["bundle"]["manifests"]}
    return U.normalize_inputs(fx)


def depth1_valid_bomb(n_pcaps: int, P: int = 10**6) -> dict:
    """Depth-1 VALID grant (R8.5 YES-instance): admitted, but every use pays the exponential DP."""
    fx = U.base_inv_fx()
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    TX = gp["capabilities"][0]["target"]  # mailbox:id/alice:work (bound at this host)
    T = "mailbox:id/alice:other"
    q = lambda m: {"kind": "seallink/count", "max": str(m), "resource": TX, "unit": "calls", "window": "term"}  # noqa: E731
    caps = [{"action": "mail/read", "quotas": [q(1000 + j)], "target": T} for j in range(n_pcaps - 2)]
    caps += [{"action": "mail/read", "quotas": [q(1000 + n_pcaps)], "target": TX},
             {"action": "mail/read", "quotas": [q(P + 1000)], "target": TX}]  # only pcap whose max covers the pool
    host = fx["executor_cfg"]
    dk, csk, rowk = U.kp("d09-del"), U.kp("d09-cs"), U.kp("d09-row")

    def grp(i: int, tgt: str, m: int) -> dict:
        return {"ranges": _ranges(i, rowk),
                "template": {"capabilities": [{"action": "mail/read", "quotas": [q(m)], "target": tgt}],
                             "executor": {"key": host["key"], "name": host["name"]}, "notary_mode": "none",
                             "recipient_rule": {"key": fx["_keys"]["agent_req"]["xonly"], "mode": "exact_key"}}}

    gp["capabilities"] = caps
    gp["delegate"] = {"child_seal_key": csk["comp"], "groups": [grp(0, TX, 50)] + [grp(i + 1, T, i + 1) for i in range(7)],
                      "key": dk["xonly"], "pools": [q(P)]}
    U.reanchor_grant(fx, gp)
    return U.normalize_inputs(fx)


def timed_invoke(inp: dict, j=None):
    v = U.verifier()
    j = j if j is not None else U.journal(v, inp["journal"])
    t0 = time.process_time()
    r = U.invoke(v, inp, j)
    return r, time.process_time() - t0, j


def main() -> None:
    # 1) Direct DP sweep (NO-instance, 8 classes, n parent caps)
    sweep = {}
    for n in (4, 8, 12, 16):
        d, p = direct_no_instance(n)
        rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        t0 = time.process_time()
        ok, _ = sl.check_whole_parent_budget_r85(d, p)
        sweep[n] = time.process_time() - t0
        rss1 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        R.note(f"direct R8.5 NO-instance n_pcaps={n:2d}: ok={ok} cpu={sweep[n]:.3f}s model_dp_calls={dp_calls_model(n):.3e} peak_rss_growth={(rss1 - rss0) // 1024}MB")
    R.check("direct DP cost grows super-polynomially (cpu(16) >= 30 x cpu(8))", sweep[16] >= 30 * max(sweep[8], 1e-3), True)
    for n in (24, 32, 64):
        R.note(f"extrapolated (model, ~8us/call): n_pcaps={n}: {dp_calls_model(n):.2e} _dp calls ~ {dp_calls_model(n) * 8e-6:.0f}s CPU (NOT run)")

    # 2) End-to-end depth-2 request by an arbitrary name owner, nothing anchored on chain (n=16)
    inp_bad = depth2_request(16)
    r1, c1, j = timed_invoke(inp_bad)
    R.note(f"depth-2 pre-anchor request (n_pcaps=16): {r1.verdict}/{r1.refusal_code} cpu={c1:.2f}s journal_entries={len(j.entries)}")
    R.check("attack request reaches R8.5 and is refused GRANT_CHILD_WIDER", (r1.verdict, r1.refusal_code), ("REFUSE", "GRANT_CHILD_WIDER"))
    R.check("single 2-signature request costs >= 1.0 s CPU", c1 >= 1.0, True)
    R.check("refusal writes NOTHING to the journal (no nonce burned)", len(j.entries), 0)
    r2, c2, j = timed_invoke(inp_bad, j)
    R.note(f"identical bytes re-sent on the same journal: {r2.verdict}/{r2.refusal_code} cpu={c2:.2f}s journal_entries={len(j.entries)}")
    R.check("identical replay pays the full cost again (no cache / no replay guard)", (r2.refusal_code, c2 >= 0.5 * c1), ("GRANT_CHILD_WIDER", True))
    # Negative control: same request with a sane pool (36 == totals) -> R8.5 YES in ms, request proceeds to Step 9 row check
    r0, c0, _ = timed_invoke(depth2_request(16, pool=36))
    R.note(f"control (same request, sane pool=36): {r0.verdict}/{r0.refusal_code} cpu={c0:.3f}s")
    R.check("control passes R8.5 and fails later at the (absent) row coin, proving pre-anchor reachability", r0.refusal_code, "GRANT_ROW_INVALID")
    R.check("attack/control CPU ratio >= 10", c1 >= 10 * c0, True)

    # 3) Depth-1 VALID grant: admitted, every invocation pays the DP (YES-instance)
    ry, cy, jy = timed_invoke(depth1_valid_bomb(18))
    rc, cc, _ = timed_invoke(depth1_valid_bomb(4))
    R.note(f"depth-1 valid bomb grant n_pcaps=18: {ry.verdict}/{ry.refusal_code} cpu={cy:.2f}s writes={U.journal_kinds(jy)}; control n_pcaps=4: {rc.verdict} cpu={cc:.3f}s")
    R.check("valid grant invocation ADMITTED after the expensive DP", (ry.verdict, rc.verdict), ("ADMIT", "ADMIT"))
    R.check("valid-grant invocation costs >= 1.0 s and >= 10x the 4-cap control", (cy >= 1.0, cy >= 10 * cc), (True, True))

    # 4) Schema-maximum probe: 64 parent caps (18 KB grant) — bounded 15 s alarm, must still be inside the DP
    class _TO(Exception):
        pass

    def _alarm(_s, _f):
        raise _TO()

    signal.signal(signal.SIGALRM, _alarm)
    inp64 = depth2_request(64)
    v64 = U.verifier()
    j64 = U.journal(v64, inp64["journal"])
    rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    t0 = time.process_time()
    in_dp = False
    signal.alarm(15)
    try:
        U.invoke(v64, inp64, j64)
        signal.alarm(0)
    except _TO:
        names = [f.name for f in traceback.extract_tb(sys.exc_info()[2])]
        in_dp = "check_whole_parent_budget_r85" in names and "_dp" in names
    signal.alarm(0)
    R.note(f"n_pcaps=64 (grant {len(sl.jcs_encode(inp64['bundle']['grants'][0]))} B): still in R8.5 DP after {time.process_time() - t0:.1f}s CPU, "
           f"peak RSS +{(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - rss0) // 1024}MB, model {dp_calls_model(64):.1e} calls")
    R.check("schema-max (64-cap) request is still inside the R8.5 DP after 15 s (unbounded per-request CPU/memory)", in_dp, True)
    R.note("spec: SPEC-06:107 '<= 8 ... classes ... ZERO heuristic search-node cutoff'; SPEC-06:157 R8.5 before Step 10 anchors/Step 11c target authority")
    R.note("code: tools/seallink_ref.py:3683-3726 (_dp; memo key 3701-3705 = every pcap descriptor incl. mbit/pool_sig; seen_failed 3681), 3619 (only bound: <=8 classes); "
           "callers tools/seallink_verifier.py:20987 (Step 9), 19886 (Step 12 depth-1), 20562 (contract), 21903 (session open), 22871/22881 (every bearer use)")
    R.finish("CLASS I HIGH CONFIRMED")


if __name__ == "__main__":
    main()
