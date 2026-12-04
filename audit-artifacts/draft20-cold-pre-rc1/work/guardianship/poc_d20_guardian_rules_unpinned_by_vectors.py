#!/usr/bin/env python3
"""GUARD-02 PoC: the draft.20 guardianship rules (D20-DEC-7 / D20-FIX-06 / D20-DEC-9) are not pinned by ANY
published vector.  Each mutant below reverts or flips exactly one of those rules in tools/seallink_verifier.py;
the full portable conformance run (`tools/speclint.py --vectors-only --require-jsonschema`, all 9 suites + schemas)
still PASSES with 0 errors, i.e. a third-party implementation omitting the rule is vector-conformant.

Two control mutants on neighbouring guardianship boundaries (m11, m13) ARE killed, proving the harness works.

Read-only w.r.t. the repo: every mutant runs in a private `git clone --shared` of the repo under a temp dir.
Runtime ~70-90 s CPU per mutant (run in parallel, default 3 workers).  Usage:
    poc_d20_guardian_rules_unpinned_by_vectors.py [--repo PATH] [--mutants m2,m1,...] [--jobs 3]
"""
import argparse
import concurrent.futures as cf
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True


def find_repo(start):
    d = os.path.abspath(start)
    while True:
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("NOT REPRODUCED: could not locate repo root")
        d = nd


VF = "tools/seallink_verifier.py"
MUTANTS = {
    # id: (rule, expectation, [(old, new, count)])
    "m2_zero_authority_walk_stops": (
        "D20-DEC-7: after a zero_authority tenure the slot walk MUST continue to lawful successors (SPEC-04:130, table :146-148)",
        "survive",
        [('                elif cur["state"] in ("active", "zero_authority"):\n',
          '                elif cur["state"] in ("active",):\n', 1)]),
    "m3_retain_active_excludes_zero_authority": (
        "D20-DEC-7: zero_authority tenure is carried by 0x0f retain_active like an active slot (reference-only rule)",
        "survive",
        [('                if ps.get("state") in ("active", "zero_authority"):\n',
          '                if ps.get("state") in ("active",):\n', 1)]),
    "m7_control_failed_assent_burns_0x12_slot": (
        "control: failed incoming assent on 0x12 -> zero_authority, not contested_burned (pinned by d19-mc2-ga-bad-genesis)",
        "killed",
        [('                            "state": "active" if assent_ok_12 else "zero_authority",\n',
          '                            "state": "active" if assent_ok_12 else "contested_burned",\n', 1)]),
    "m8_missing_guardian_record_not_burned": (
        "GUARD-03: withheld (off-chain) guardian record for a confirmed 0x12/0x0d -> slot state (ref: contested_burned)",
        "survive",
        [('                        grec = g_by_caddr.get(dec["commitment"])\n                        if not grec:\n                            cur["state"] = "contested_burned"\n                            return cur\n',
          '                        grec = g_by_caddr.get(dec["commitment"])\n                        if not grec:\n                            return {"state": "_incomplete"}\n', 2)]),
    "m12_slot_spend_at_eff_h_moves_to_next_revision": (
        "SPEC-04:161 same-height ordering: a slot spend AT eff_h(R+1) is traced inside revision R ('strictly up to eff_h')",
        "survive",
        [('                    if h_stx > limit_h:\n                        return cur\n',
          '                    if h_stx >= limit_h and max_h is not None or h_stx > limit_h:\n                        return cur\n', 1),
         ('                    if h_stx_p > limit_h:\n                        return cur\n',
          '                    if h_stx_p >= limit_h and max_h is not None or h_stx_p > limit_h:\n                        return cur\n', 1),
         ('                        elif is_hist_cutoff and h_stx_a > limit_h:\n',
          '                        elif is_hist_cutoff and (h_stx_a > limit_h or (max_h is not None and h_stx_a >= limit_h)):\n', 1)]),
    "m14_unconfirmed_unclean_active_spend_halts": (
        "GUARD-06: mempool non-clean spend of an active seal -> ref contested_burned vs prose 'strictly confirmed' (SPEC-04:130)",
        "survive",
        [('                        # Non-clean / burning / invalid-witness spend of active_outpoint -> durable SEAL_SPENT + contested_burned\n',
          '                        if h_stx_a is None:\n                            return {"state": "halted", "prev_active_outpoint": aop}\n                        # Non-clean / burning / invalid-witness spend of active_outpoint -> durable SEAL_SPENT + contested_burned\n', 1)]),
    "m1_slot_issuer_0x0b_cred_not_isolated": (
        "D20-DEC-7: spent slot UTXO isolated from later 0x0b(role=cred) on the issuer (SPEC-04:47, :162)",
        "survive",
        [('                            require_custody_chain=True,\n                            at_time=ref_t_stx,\n                            ignore_role_break=True,\n',
          '                            require_custody_chain=True,\n                            at_time=ref_t_stx,\n                            ignore_role_break=False,\n', 2)]),
    "m5_no_pre_advance_closure_on_confirmed_halt": (
        "D20-FIX-06: persist SEAL_SPENT on (origin_id, active_outpoint) BEFORE advancing to vacant on confirmed halts (SPEC-04:128)",
        "survive",
        [('                        if clean_vacant_spend:\n                            # D20-FIX-06: ALWAYS persist durable SEAL_SPENT closure BEFORE advancing active -> vacant (even when depth >= min_depth)\n                            # so a 1-block reorg dropping the clean halt spend NEVER resurrects the revoked guardian!\n                            if not is_hist_cutoff and journal is not None:\n',
          '                        if clean_vacant_spend:\n                            if not is_hist_cutoff and journal is not None and not (h_stx_a is not None and (chain.tip_height - h_stx_a + 1) >= self.operator_min_depth):\n', 1)]),
    "m6_no_closure_on_absent_from_utxo": (
        "D20-FIX-06: persist SEAL_SPENT closure when active_outpoint is absent_from_utxo (SPEC-04:128, :146)",
        "survive",
        [('                    if aout.get("absent_from_utxo"):\n                        # D20-FIX-06: Persist durable SEAL_SPENT closure on absent_from_utxo!\n                        if not is_hist_cutoff and journal is not None:\n',
          '                    if aout.get("absent_from_utxo"):\n                        # D20-FIX-06: Persist durable SEAL_SPENT closure on absent_from_utxo!\n                        if False and not is_hist_cutoff and journal is not None:\n', 1)]),
    "m9_pin_registration_optional_bare_name_ok": (
        "D20-DEC-9: TrustedOriginIssuerPin MUST carry registration; bare name strings FORBIDDEN (SPEC-04:35, RUNNERS.md:152)",
        "survive",
        [('            for p in trusted_origin_issuer_pins:\n                reg_p = p.get("registration") if isinstance(p, dict) else None\n',
          '            for p in trusted_origin_issuer_pins:\n                if isinstance(p, str) and _NAME_STR_RE.fullmatch(p):\n                    p = {"name": p}\n                reg_p = p.get("registration") if isinstance(p, dict) else None\n', 1),
         ('                    and "registration" in p\n                    and isinstance(p.get("name"), str)\n                    and bool(_NAME_STR_RE.fullmatch(p.get("name", "")))\n                    and isinstance(reg_p, dict)\n                    and set(reg_p.keys()) == {"txid", "vout"}\n                    and isinstance(reg_p.get("txid"), str)\n                    and bool(sl.HEX64_RE.fullmatch(reg_p.get("txid", "")))\n                    and not isinstance(reg_p.get("vout"), bool)\n                    and isinstance(reg_p.get("vout"), int)\n                    and 0 <= reg_p["vout"] <= 0xFFFFFFFF\n',
          '                    and isinstance(p.get("name"), str)\n                    and bool(_NAME_STR_RE.fullmatch(p.get("name", "")))\n                    and ("registration" not in p or (isinstance(reg_p, dict)\n                    and set(reg_p.keys()) == {"txid", "vout"}\n                    and isinstance(reg_p.get("txid"), str)\n                    and bool(sl.HEX64_RE.fullmatch(reg_p.get("txid", "")))\n                    and not isinstance(reg_p.get("vout"), bool)\n                    and isinstance(reg_p.get("vout"), int)\n                    and 0 <= reg_p["vout"] <= 0xFFFFFFFF))\n', 1)]),
    "m15_disclosure_mismatch_not_burned": (
        "GUARD-03: wrong initial-guardian disclosure -> slot state (prose: ORIGIN_UNVERIFIED; ref: contested_burned)",
        "survive",
        [('                        if not disc_ok:\n                            cur["state"] = "contested_burned"\n                            return cur\n',
          '                        if not disc_ok:\n                            return {"state": "_incomplete"}\n', 1)]),
    # controls: neighbouring boundaries that ARE pinned
    "m11_control_roster_eff_boundary_inclusive": (
        "control: roster takes effect at eval_h >= eff_h (bnd-roster-exact-effective-delay-admit)",
        "killed",
        [('            if eval_h < roster_eff_h:\n                break\n', '            if eval_h <= roster_eff_h:\n                break\n', 1)]),
    "m13_control_min_appoint_height_exclusive": (
        "control: 0x0d on new_vacant allowed at h_app == eff_h (d7-bnd-b15-exact-min-appoint-height...)",
        "killed",
        [('                        if cur.get("min_appoint_height") is not None and h_stx < cur["min_appoint_height"]:\n',
          '                        if cur.get("min_appoint_height") is not None and h_stx <= cur["min_appoint_height"]:\n', 1)]),
}


def run_mutant(repo, mid, tmproot):
    rule, expect, patches = MUTANTS[mid]
    clone = os.path.join(tmproot, mid)
    subprocess.run(["git", "clone", "-q", "--shared", repo, clone], check=True)
    head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    subprocess.run(["git", "-C", clone, "checkout", "-q", "--detach", head], check=True)
    vf = os.path.join(clone, VF)
    src = open(vf, encoding="utf-8").read()
    for old, new, cnt in patches:
        n = src.count(old)
        if n != cnt:
            return mid, rule, expect, f"PATCH-ANCHOR-MISMATCH({n}!={cnt})", ""
        src = src.replace(old, new)
    open(vf, "w", encoding="utf-8").write(src)
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    p = subprocess.run(["nice", "-n", "10", sys.executable, "-B", "tools/speclint.py", "--vectors-only", "--require-jsonschema"],
                       cwd=clone, capture_output=True, text=True, env=env)
    out = (p.stdout + p.stderr).strip().splitlines()
    errs = [ln for ln in out if ln.startswith("ERROR")]
    status = "SURVIVED (speclint PASS)" if p.returncode == 0 else f"KILLED rc={p.returncode} ({len(errs)} error lines)"
    detail = errs[0][:220] if errs else (out[-1][:160] if out else "")
    shutil.rmtree(clone, ignore_errors=True)
    return mid, rule, expect, status, detail


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=None)
    ap.add_argument("--mutants", default=",".join(MUTANTS))
    ap.add_argument("--jobs", type=int, default=3)
    a = ap.parse_args()
    repo = os.path.abspath(a.repo) if a.repo else find_repo(os.path.dirname(__file__))
    mids = [m for m in a.mutants.split(",") if m]
    tmproot = tempfile.mkdtemp(prefix="guard02-")
    try:
        with cf.ThreadPoolExecutor(max_workers=a.jobs) as ex:
            res = list(ex.map(lambda m: run_mutant(repo, m, tmproot), mids))
    finally:
        shutil.rmtree(tmproot, ignore_errors=True)
    surv_rule, ctrl_ok = [], True
    for mid, rule, expect, status, detail in res:
        print(f"{mid:<48} {status:<34} | {rule}")
        if detail and not status.startswith("SURVIVED"):
            print(f"{'':<48}   first error: {detail}")
        if expect == "survive" and status.startswith("SURVIVED"):
            surv_rule.append(mid)
        if expect == "killed" and not status.startswith("KILLED"):
            ctrl_ok = False
    n_rule = sum(1 for m in mids if MUTANTS[m][1] == "survive")
    if surv_rule and ctrl_ok:
        print(f"CONFIRMED: {len(surv_rule)}/{n_rule} single-rule mutants of the draft.20 guardianship rules survive the full "
              f"--vectors-only conformance run ({', '.join(surv_rule)}) while the boundary controls are killed.")
        return 0
    print("NOT REPRODUCED: every rule mutant was killed (or a control survived)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
