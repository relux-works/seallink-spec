#!/usr/bin/env python3
"""
PoC QUOTA-06 (LOW) - Step 12 first-refusal code depends on the ORDER of `capability.quotas[]`:
`QUOTA_EXCEEDED` (ceiling / missing debit argument of an earlier quota) is returned before the
`QUOTA_CLOCK_REGRESSION` check of a later `seconds:*` quota has run.

Normative text
  * SPEC-06 §4 (`SL-GRNT-012`): "MUST evaluate ... in this exact 12-step order, returning the
    **first** failure"; Step 12: "... verify required quota presence with exact `resource == target`
    and seconds-window monotonic clock (`QUOTA_CLOCK_REGRESSION`), and append ONE single atomic
    `reservation` journal entry ... (`QUOTA_EXCEEDED`, then `JOURNAL_FENCED`, then `JOURNAL_LOST`)".
    -> the clock-watermark verification of the batch precedes the reservation's `QUOTA_EXCEEDED`.
  * CONFORMANCE.md §2.1 "Deterministic Refusal Ordering" (exact first refusal code per SPEC-06 §4).

Verifier: tools/seallink_verifier.py `admit_and_reserve` l.9132-9178 - ONE loop over `quotas`
  interleaves, per quota, (clock watermark -> compute_quota_debit -> ceiling); so for
  `quotas = [term-quota (exhausted), seconds-quota (clock regressed)]` the ceiling of quota #1
  returns `QUOTA_EXCEEDED` and the regression of quota #2 is never looked at, while the mirrored
  signed order returns `QUOTA_CLOCK_REGRESSION`.

Both journal pre-states are exactly the ones `vectors/refusal-coverage-matrix.json` uses for the
`QUOTA_EXCEEDED` and `QUOTA_CLOCK_REGRESSION` cases (verifier-local journal input per RUNNERS.md);
the PoC only combines them on one capability.

Impact: no admission (both codes refuse, both `retryable`), but the code is not the one the
normative order prescribes -> cross-implementation divergence on refusal vectors, and the client is
told "over quota" when the real condition is a verifier clock fault.

Run from the repo root:
    .temp/venv/bin/python audit-artifacts/spec3-auth/poc_quota_06_step12_refusal_precedence_order_dependent.py
Exit status: 0 iff the order-dependent first refusal reproduces.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_refusal_matrix as brm  # noqa: E402  (imported as a module only; nothing is rebuilt)

GEN = brm.GENESIS_MAIN
TARGET = "mailbox:id/alice:work"
Q_TERM = {"kind": "seallink/count", "max": "1", "resource": TARGET, "unit": "requests", "window": "term"}
Q_SEC = {"kind": "seallink/count", "max": "5", "resource": TARGET, "unit": "requests", "window": "seconds:3600"}
K_TERM = f"seallink/count|{TARGET}|requests|term"
K_SEC = f"seallink/count|{TARGET}|requests|seconds:3600"


def run(quotas: list[dict[str, Any]], *, exhausted: bool, regressed: bool) -> str:
    f = brm._base_invocation_fixture()
    gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    gp["capabilities"][0]["quotas"] = quotas
    brm._reanchor_grant(f, gp)
    gid = sl.object_id(gp)
    jcfg = dict(f["journal"])
    if exhausted:   # term quota already fully used
        jcfg["quotas_used"] = [{"scope": f"own:{gid}", "quota_key": K_TERM, "bucket_id": "term", "used": 1}]
    if regressed:   # durable per-key watermark is 60 s ahead of the verifier clock
        jcfg["quota_watermarks"] = {K_SEC: f["chain"]["now"] + 60}
    v = sv.Tier1Verifier(  # exact vectors/RUNNERS.md §2 defaults
        pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, allow_window_only=False,
        enforce_schemas=True, require_jsonschema=True,
    )
    journal = sv.FencedJournal.from_dict(jcfg)
    res = v.verify_invocation(
        f["invocation"], f["bundle"], sv.ChainView(f["chain"]), journal, f["executor_cfg"],
        actual_message_meta=f["actual_message_meta"],
    )
    assert res.verdict != "ADMIT" or not journal.entries or journal.entries[-1]["kind"] == "reservation"
    return res.verdict if res.verdict != "REFUSE" else str(res.refusal_code)


def main() -> int:
    rows = [
        ("positive control: clean journal, quotas [term, seconds]", run([Q_TERM, Q_SEC], exhausted=False, regressed=False), "ADMIT"),
        ("control: only the term quota exhausted", run([Q_TERM, Q_SEC], exhausted=True, regressed=False), "QUOTA_EXCEEDED"),
        ("control: only the seconds watermark regressed", run([Q_TERM, Q_SEC], exhausted=False, regressed=True), "QUOTA_CLOCK_REGRESSION"),
        ("BOTH faults, signed order [seconds, term]", run([Q_SEC, Q_TERM], exhausted=True, regressed=True), "QUOTA_CLOCK_REGRESSION"),
        ("BOTH faults, signed order [term, seconds]", run([Q_TERM, Q_SEC], exhausted=True, regressed=True), "QUOTA_CLOCK_REGRESSION"),
    ]
    devs = 0
    for label, got, spec in rows:
        dev = got != spec
        devs += dev
        print(f"  [{'!!' if dev else 'ok'}] {label:<56} -> {got:<24} (spec first refusal: {spec})")
    controls_ok = all(got == spec for _, got, spec in rows[:4])
    ok = controls_ok and rows[4][1] == "QUOTA_EXCEEDED" and devs == 1

    print()
    print("observed     : same two faults, same quota set -> QUOTA_CLOCK_REGRESSION or QUOTA_EXCEEDED depending only on")
    print("               the order of capability.quotas[]")
    print("spec-expected: QUOTA_CLOCK_REGRESSION in both orders (Step 12: clock verification precedes the reservation)")
    print("RESULT:", "DEVIATION REPRODUCED" if ok else "not reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
