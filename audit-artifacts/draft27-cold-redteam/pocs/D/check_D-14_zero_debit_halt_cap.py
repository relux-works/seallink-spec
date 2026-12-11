#!/usr/bin/env python3
"""D-14 quick check (Class III) — zero-debit `halt` cap semantics.

Spec: SPEC-06:69 and PROFILE-agent-v1.md:107 — halt reserves 0 on count/starts and duration; total zero-debit halts
capped per (account, grant_id, [row_ordinal], resource, window, bucket_id) at max(1, starts_ceiling) (1 when only
duration is declared), counted over reservation AND session-use entries, DECREMENTING on commit_result(outcome =
"refused").  Pinned by vectors d25-fix08-fork4-halt-antiflood-starts-ceiling-refuse and
d26m-s7-zd-halt-refused-settlement-releases-starts-admit.  Code: tools/seallink_verifier.py:19985-20010 (cap),
1885-1898 / 1924-1944 (count / decrement), compute_quota_debit (halt -> 0 only for count/starts and duration).

Sub-claims tested:
 (a) refused settlements decrement the counter, so halts beyond the cap are possible at 2 entries per signed request
     -> reproduces, but it is the explicitly specified D26-FIX-16 behaviour and no different from any other action
        whose refused effect is refunded (each 2 journal entries cost one fresh signed invocation);
 (b) "kill-only" grant (starts max "0") allows exactly one executed halt per bucket -> reproduces, as specified;
 (c) an extra seallink/cost quota on the capability makes halt fail closed -> START fails closed identically
     (AgentSessionArgs has no max_cost), so no session can ever run under such a capability: no stranded run;
 (d) the reference keys the cap per quota line INCLUDING kind/unit (no count/duration collision).
Verdict: behaviour matches the normative text; no security boundary crossed -> Class III (informational).
Exit 1 = claims are not a vulnerability (as above); exit 2 = harness error.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sv = U.sv
R = U.Result("D-14")
T = U.STATION_TARGET


def starts(mx: str) -> dict:
    return {"kind": "seallink/count", "max": mx, "resource": T, "unit": "starts", "window": "term"}


def dur(mx: str) -> dict:
    return {"kind": "seallink/duration", "max": mx, "resource": T, "unit": "seconds", "window": "term"}


try:
    v = U.verifier()

    def phase1(j, fx_s, base, op, lbl):
        i = copy.deepcopy(base)
        i["invocation"] = U.sess_inv(fx_s, op, lbl)
        return v.admit_and_reserve(i["invocation"], i["bundle"], sv.ChainView(i["chain"]), j, i["executor_cfg"])

    # (a) cap = max(1, starts max 1) = 1, but each halt settled "refused" refunds the cap
    fx_a = U.mk_session_fx("d14a", [starts("1")])
    base_a = U.normalize_inputs(fx_a)
    ja = U.journal(v, {"journal_id": U.h32("d14-a")})
    loops = 0
    for n in range(5):
        p1 = phase1(ja, fx_a, base_a, "halt", f"d14a-h{n}")
        if p1.verdict != "ADMIT":
            break
        lines = ja.unsettled_reservations[p1.details["invocation_id"]]["reservations"]
        rc = U.make_receipt(base_a, p1.details, lines, outcome="refused", recorded_at=base_a["chain"]["now"], action="agent/session")
        p2 = v.commit_result(rc, ja, base_a["executor_cfg"], invocation_id=p1.details["invocation_id"], grant_id=p1.details["grant_id"])
        loops += p2.verdict == "ADMIT"
    R.check("(a) refused-halt loop: 5 halts admitted with cap 1 (2 entries each) — spec-mandated decrement", (loops, len(ja.entries)), (5, 10))
    jx = U.journal(v, {"journal_id": U.h32("d14-a2")})
    p1 = phase1(jx, fx_a, base_a, "halt", "d14a-x1")
    lines = jx.unsettled_reservations[p1.details["invocation_id"]]["reservations"]
    v.commit_result(U.make_receipt(base_a, p1.details, lines, outcome="executed", recorded_at=base_a["chain"]["now"], action="agent/session"),
                    jx, base_a["executor_cfg"], invocation_id=p1.details["invocation_id"], grant_id=p1.details["grant_id"])
    p1b = phase1(jx, fx_a, base_a, "halt", "d14a-x2")
    R.check("(a) control: an EXECUTED halt consumes the cap (2nd halt QUOTA_EXCEEDED)", (p1b.verdict, p1b.refusal_code), ("REFUSE", "QUOTA_EXCEEDED"))

    # (b) kill-only grant
    fx_b = U.mk_session_fx("d14b", [starts("0")])
    base_b = U.normalize_inputs(fx_b)
    jb = U.journal(v, {"journal_id": U.h32("d14-b")})
    r1 = phase1(jb, fx_b, base_b, "halt", "d14b-h1")
    r2 = phase1(jb, fx_b, base_b, "halt", "d14b-h2")
    R.check("(b) kill-only grant: 1st halt admitted, 2nd QUOTA_EXCEEDED (cap max(1,0)=1 per bucket, as specified)",
            ((r1.verdict, r1.refusal_code), (r2.verdict, r2.refusal_code)), (("ADMIT", None), ("REFUSE", "QUOTA_EXCEEDED")))

    # (c) capability with an extra seallink/cost quota: start AND halt both fail closed
    fx_c = U.mk_session_fx("d14c", [starts("5"), {"kind": "seallink/cost", "max": "100", "resource": T, "unit": "microusd", "window": "term"}])
    base_c = U.normalize_inputs(fx_c)
    jc = U.journal(v, {"journal_id": U.h32("d14-c")})
    rs = phase1(jc, fx_c, base_c, "start", "d14c-s1")
    rh = phase1(jc, fx_c, base_c, "halt", "d14c-h1")
    R.check("(c) cost-quota capability: start is refused too, so no session can be stranded",
            ((rs.verdict, rs.refusal_code), (rh.verdict, rh.refusal_code)), (("REFUSE", "QUOTA_EXCEEDED"), ("REFUSE", "QUOTA_EXCEEDED")))

    # (d) starts max 2 + duration line: cap follows the starts line only (keys include kind/unit)
    fx_d = U.mk_session_fx("d14d", [starts("2"), dur("86400")])
    base_d = U.normalize_inputs(fx_d)
    jd = U.journal(v, {"journal_id": U.h32("d14-d")})
    got = [phase1(jd, fx_d, base_d, "halt", f"d14d-h{n}").verdict for n in range(3)]
    R.check("(d) starts=2 + duration: exactly 2 halts (per-line keys incl. kind/unit, duration line uncapped)", got, ["ADMIT", "ADMIT", "REFUSE"])
    R.check("(d) counters are per (scope,(kind,resource,unit,window),bucket)", sorted(k[1][0] for k in jd.zero_debit_halt_counts), ["seallink/count", "seallink/duration"])

    for vid in ("d25-fix08-fork4-halt-antiflood-starts-ceiling-refuse", "d26m-s7-zd-halt-refused-settlement-releases-starts-admit"):
        c = U.H.case(vid)
        R.check(f"published vector {vid}", U.H.run(c), (c["expected_verdict"], c.get("expected_refusal")))
except Exception as exc:  # noqa: BLE001
    print(f"HARNESS ERROR: {type(exc).__name__}: {exc}")
    sys.exit(2)

print("== D-14")
for ln in R.lines:
    print(ln)
if not R.ok:
    print("RESULT D-14: CHECK ERROR (assertions failed — investigate)")
    sys.exit(2)
print("RESULT D-14: CLASS III (defended) — NOT REPRODUCED")
sys.exit(1)
