#!/usr/bin/env python3
"""D-19 — Settlement `bucket_id` / `grant_id` derivation is unspecified (Class II).

Spec: SPEC-06:72-74 give the bucket formula only for reservation time (`seconds:<S>` -> `sec:floor(now/S)*S`);
SPEC-06:76-80 reconcile receipt.settlements[] 1-to-1 on the 6-tuple (account, row_ordinal?, kind, resource, unit,
window) — WITHOUT bucket_id — and fix only "settlement.recorded_at = receipt.payload.recorded_at";
schemas/invocation.schema.json Receipt.settlements[] carry no bucket_id/grant_id while JournalSettlementLine REQUIRES
both.  Nothing states that the settlement line inherits the reservation line's bucket_id/grant_id.
No published vector has a seconds:* settlement whose receipt.recorded_at falls in another bucket (checked by scan).

(1) Reference DEFENDS: tools/seallink_verifier.py commit_result copies `bucket_id`/`grant_id` from the durable
    reservation line (sln = {..."bucket_id": rln["bucket_id"], "grant_id": rln["grant_id"]...}) and
    FencedJournal.append (D27-FIX-01(4)) refuses any settlement whose (…, bucket_id) map differs from the reservation
    (WIRE_MEMBER live, JOURNAL_LOST on replay).
(2) A minimal spec-literal ledger that computes the settlement line's bucket with the same `seconds:<S>` formula at
    settlement time (= receipt.recorded_at, the only settlement timestamp the spec defines) lets a grantee whose call
    straddles a bucket edge and is refused get refunded INTO THE NEXT bucket: with signed balances that bucket admits
    max+1 calls; with wrapping uint64 (Go) it is bricked (DoS); hosts diverge on replay.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sv, sl = U.sv, U.sl
R = U.Result("D-19")
S = 60
MAX = 1

fx = U.base_inv_fx()
gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
gp["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": str(MAX), "resource": "mail/read", "unit": "calls", "window": f"seconds:{S}"}]
U.reanchor_grant(fx, gp)
base = U.normalize_inputs(fx)
now = base["chain"]["now"]
b_res = now // S * S
rec_at = b_res + S + 1            # effect completes 1 s into the NEXT bucket
R.note(f"reservation at now={now} -> bucket sec:{b_res}; receipt.recorded_at={rec_at} -> sec:{rec_at // S * S}")

# ---------------- (1) Reference behaviour ----------------
v = U.verifier()
j = U.journal(v, {"journal_id": U.h32("d19-j")})
p1 = v.admit_and_reserve(base["invocation"], base["bundle"], sv.ChainView(base["chain"]), j, base["executor_cfg"],
                         actual_message_meta=base["actual_message_meta"])
R.check("reference: Phase-1 reservation admitted", (p1.verdict, p1.refusal_code), ("ADMIT", None))
res_line = j.unsettled_reservations[p1.details["invocation_id"]]["reservations"][0]
host_sk = U.kp("host-receipt")["sk"]
rcpt_p = {
    "action": "mail/read", "executor_name": base["executor_cfg"]["name"], "genesis": U.GENESIS_MAIN,
    "grant_id": p1.details["grant_id"], "invocation_id": p1.details["invocation_id"], "network": "main",
    "outcome": "refused", "refusal_code": "INVOKE_CONSTRAINT_FAILED", "recorded_at": rec_at,
    "settlements": [{"account": "own", "kind": "seallink/count", "released": "1", "reserved": "1", "resource": "mail/read",
                     "settled": "0", "unit": "calls", "window": f"seconds:{S}"}],
    "tip_hash": base["chain"]["tip_hash"], "tip_height": base["chain"]["tip_height"], "type": "seallink-receipt/1",
}
rcpt = sl.sign_envelope(rcpt_p, [host_sk])
p2 = v.commit_result(rcpt, j, base["executor_cfg"], invocation_id=p1.details["invocation_id"], grant_id=p1.details["grant_id"])
R.check("reference: refused receipt reconciled", (p2.verdict, p2.refusal_code), ("ADMIT", None))
set_line = j.entries[-1]["body"]["settlements"][0]
R.check("REFERENCE DEFENDS: settlement bucket_id copied from the reservation line", set_line["bucket_id"], res_line["bucket_id"])
R.check("reference: refund lands in the reservation's bucket (used back to 0)", j.quotas_used.get((f"own:{p1.details['grant_id']}", ("seallink/count", "mail/read", "calls", f"seconds:{S}"), f"sec:{b_res}")), 0)

# forged settlement with a recorded_at-derived bucket is refused at append (live) and on replay
j2 = U.journal(v, {"journal_id": U.h32("d19-j2")})
p1b = v.admit_and_reserve(base["invocation"], base["bundle"], sv.ChainView(base["chain"]), j2, base["executor_cfg"],
                          actual_message_meta=base["actual_message_meta"])
bad = {"grant_id": p1b.details["grant_id"], "invocation_id": p1b.details["invocation_id"], "outcome": "refused",
       "receipt_sha256": sl.content_addr(rcpt), "recorded_at": rec_at,
       "settlements": [{**set_line, "bucket_id": f"sec:{rec_at // S * S}"}]}
try:
    j2.append("settlement", bad)
    live = "APPENDED"
except ValueError as exc:
    live = str(exc)
R.check("REFERENCE DEFENDS: recorded_at-bucket settlement refused on live append", live, "WIRE_MEMBER")

# ---------------- (2) Minimal spec-literal ledger (bucket recomputed at settlement time) ----------------


class SpecLiteralLedger:
    """SPEC-06 §2.2 as written: reserve debits bucket(now); the settlement line needs a bucket_id the spec never
    defines, so it is computed with the same `seconds:<S>` formula at the settlement's own time (= receipt.recorded_at)."""

    def __init__(self, wrap_u64: bool = False):
        self.used: dict[int, int] = {}
        self.wrap = wrap_u64

    def bucket(self, t: int) -> int:
        return t // S * S

    def admit(self, now_t: int) -> bool:
        b = self.bucket(now_t)
        if self.used.get(b, 0) + 1 > MAX:
            return False
        self.used[b] = self.used.get(b, 0) + 1
        return True

    def settle_refused(self, recorded_at: int) -> None:
        b = self.bucket(recorded_at)
        v_ = self.used.get(b, 0) - 1
        self.used[b] = v_ % (1 << 64) if self.wrap else v_


m = SpecLiteralLedger()
t0 = b_res + S - 1                   # call issued at the last second of bucket B0
R.check("model: call in B0 admitted", m.admit(t0), True)
m.settle_refused(t0 + 2)             # refused effect, receipt recorded 1 s into B1 -> refund credited to B1
admitted_b1 = sum(m.admit(b_res + S + 5 + k) for k in range(MAX + 2))
R.note(f"model: B0 still charged used={m.used.get(b_res)}; B1 admitted {admitted_b1} calls with max={MAX}")
R.check("SPEC-LITERAL MODEL ADMITS: more than max calls inside one seconds window", admitted_b1 > MAX, True)
mw = SpecLiteralLedger(wrap_u64=True)
mw.admit(t0)
mw.settle_refused(t0 + 2)
R.check("model (Go-style wrapping uint64): next bucket bricked instead (DoS / host divergence)", mw.admit(b_res + S + 5), False)

R.finish("CLASS II LOW CONFIRMED")
