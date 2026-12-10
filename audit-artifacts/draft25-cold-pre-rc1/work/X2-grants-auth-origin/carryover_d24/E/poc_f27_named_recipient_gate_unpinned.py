"""E-08: the D24-FIX-12 / F-27 Step 5.5 closure gate (named recipient, spent `sets.auth` seal) is not pinned by any vector.

SPEC-06:146 (Step 5.5, name mode): "strictly after caller signature/key authentication succeeds, verify `entry.seal` is unspent
... (recording durable `SEAL_SPENT` closure only post-auth)"; SPEC-06:204 universal zero-pre-auth journal mutation;
CHANGELOG D24-FIX-12: "deferred Step 5.5/10c closure writes strictly past root-grant & executor auth with non-vacuous
8-entrypoint zero-write vectors (`F-27`, `M-7`)". The reference implements the gate as
`allow_persist_closures=lambda: self._backing_grant_preauth_ok(root_grant, leaf_grant, ...)` (admit_and_reserve;
verify_session_open uses the same callback).

Drive (invocation runner via execute_security_case; the runner itself honours `expect_zero_closures`/`expect_zero_writes`):
  base  d16-q5-name-recipient-spent-auth-seal-refuse  (genuine root grant, spent auth seal) -> SEAL_SPENT, 1 closure.
  copy  = base with ONE field changed: the root grant's `signatures` re-made by an unauthorized key (payload unchanged,
          wire-valid) + the runner's `expect_zero_closures`/`expect_zero_writes` assertions switched on:
          gate intact      -> REFUSE SEAL_SPENT, 0 writes;
          gate neutralized -> the same request now persists a SEAL_SPENT closure (CAS advance) before the forged grant is
                              ever authenticated: what an implementation that passes 100% of the canonical vectors may do.
  scan  no published case combines a named recipient, a spent auth seal and an unauthenticated / foreign-executor grant,
        and none of the named-recipient units carries expect_zero_*; the lead's run (lead/poc_d24_hardening_unpinned_by_vectors
        .individual.log, patch 1) shows the whole portable NDJSON stays byte-identical with the gate neutralized.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e24common import finish, quote, read, ref_modules, run, run_case, security_cases  # noqa: E402

BASE = "d16-q5-name-recipient-spent-auth-seal-refuse"


def counted(case: dict) -> tuple[tuple[str, str | None], list[str]]:
    _, _, _, sv = ref_modules()
    writes: list[str] = []
    orig = sv.FencedJournal.append

    def spy(self, kind, body, **kw):
        out = orig(self, kind, body, **kw)
        if kw.get("check_external_witness", True):
            writes.append(kind + (":" + body.get("subject", {}).get("subject_kind", "") if kind == "closure" else ""))
        return out

    sv.FencedJournal.append = spy
    try:
        return run_case(case), writes
    finally:
        sv.FencedJournal.append = orig


def main() -> None:
    print("Normative text (draft.24 needles, re-checked on draft.25):")
    t1 = quote("spec/SPEC-06-grants-and-delegation.md", "(recording durable `SEAL_SPENT` closure only post-auth -> `SEAL_SPENT` / `SEAL_UNAVAILABLE`)")
    t2 = quote("CHANGELOG.md", "non-vacuous 8-entrypoint zero-write vectors (`F-27`, `M-7`)")
    _, rm, sl, sv = ref_modules()
    cs = security_cases()
    base = cs[BASE]
    v_base, w_base = counted(base)
    print(f"\n  base {BASE}: reference {v_base}, journal appends {w_base}")

    forged = copy.deepcopy(base)
    g0 = forged["inputs"]["bundle"]["grants"][0]
    evil = rm._kp("e08-unauthorized-grant-signer")
    g0["signatures"] = sl.sign_envelope(g0["payload"], [evil["sk"]])["signatures"]
    forged["inputs"]["expect_zero_closures"] = True
    forged["inputs"]["expect_zero_writes"] = True
    v_gate, w_gate = counted(forged)
    orig_gate = sv.Tier1Verifier._backing_grant_preauth_ok
    sv.Tier1Verifier._backing_grant_preauth_ok = lambda self, *a, **k: True  # F-27 gate neutralized
    try:
        v_nogate, w_nogate = counted(forged)
        v_canon_nogate = run_case(base)
    finally:
        sv.Tier1Verifier._backing_grant_preauth_ok = orig_gate
    print(f"  copy (root grant signed by an unauthorized key, expect_zero_*): gate intact -> {v_gate}, appends {w_gate}")
    print(f"  same copy, gate neutralized (_backing_grant_preauth_ok -> True): {v_nogate}, appends {w_nogate}")
    print(f"  base case with the gate neutralized (published expectation {base['expected_verdict']}/{base['expected_refusal']}): {v_canon_nogate}")

    # scan: named-recipient units with spent auth seal AND (unauthenticated root grant OR foreign executor) OR expect_zero_* flags
    shape, flagged = [], []
    for cid, c in cs.items():
        inp = c["inputs"]
        units = [inp] if isinstance(inp.get("bundle"), dict) else []
        units += [s for s in inp.get("steps", []) or [] if isinstance(s, dict) and isinstance(s.get("bundle"), dict)]
        for u in units:
            b = u["bundle"]
            if not b.get("grants") or b.get("recipient_auth_proof") is None:
                continue
            leaf = b["grants"][-1]["payload"]
            if leaf.get("recipient", {}).get("mode") != "name":
                continue
            if u.get("expect_zero_closures") or u.get("expect_zero_writes") or inp.get("expect_zero_closures") or inp.get("expect_zero_writes"):
                flagged.append(cid)
            root = b["grants"][0]
            rp = root["payload"].get("issuer", {}).get("role_policy")
            sig_pol = root.get("signatures", {}).get("policy")
            exec_cfg = u.get("executor_cfg") or inp.get("executor_cfg") or {}
            foreign = isinstance(leaf.get("executor"), dict) and (leaf["executor"].get("key") != exec_cfg.get("key") or leaf["executor"].get("name") != exec_cfg.get("name"))
            if (isinstance(rp, dict) and isinstance(sig_pol, dict) and sig_pol.get("pks") != rp.get("pks")) or foreign:
                shape.append(cid)
    print(f"  published named-recipient units with an unauthenticated/foreign-executor grant: {sorted(set(shape))}")
    print(f"  published named-recipient units asserting expect_zero_*: {sorted(set(flagged))}")
    # X2 draft.25 adapter: the draft.24 lead log is replaced by an in-process sweep of every trace / matrix / security-shard
    # row through speclint's own executor with the gate neutralized (carryover_d24/d25sweep.py).
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import d25sweep  # noqa: E402
    sv.Tier1Verifier._backing_grant_preauth_ok = lambda self, *a, **k: True
    try:
        rows = d25sweep.portable_exec_rows(os.getcwd())
    finally:
        sv.Tier1Verifier._backing_grant_preauth_ok = orig_gate
    flips = d25sweep.flipped(rows)
    lead_ok = len(rows) > 3000 and not flips
    print(f"  d25 sweep, gate neutralized: {len(rows)} trace/matrix/security rows executed, flipped rows: {flips}")

    ok = (t1 and t2 and v_base == ("REFUSE", "SEAL_SPENT") and w_base == ["closure:seal"]
          and v_gate == ("REFUSE", "SEAL_SPENT") and w_gate == []
          and v_nogate[0] == "REFUSE" and "UNEXPECTED_CLOSURES:1" in str(v_nogate[1]) and w_nogate == ["closure:seal"]
          and v_canon_nogate == ("REFUSE", "SEAL_SPENT") and not set(shape) - {BASE} and not flagged and lead_ok)
    finish(ok, "with the F-27 gate neutralized the forged-grant request persists a SEAL_SPENT closure (CAS advance) before grant "
               "authentication, yet every published vector (incl. the only spent-auth-seal invocation row) still passes: no vector "
               "pins the Step 5.5 zero-pre-auth-write rule claimed by D24-FIX-12" if ok else "not reproduced")


run(main)
