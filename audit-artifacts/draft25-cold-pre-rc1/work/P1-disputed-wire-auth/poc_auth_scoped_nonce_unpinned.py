#!/usr/bin/env python3
"""P1-03 PoC: durable auth-nonce consumption (SPEC-03:183 "stored nonce exists and unused ... not in `journal.nonces`",
SPEC-03:190 Step 12 appends nonce{scope:"auth"}) is not pinned by any canonical row. The only consumed-nonce rows,
S1:1212/S1:1216 (D25-FIX-16), pin the scope-less LEGACY seed fallback (`nonce in journal.nonces`, bare key), never the scoped
("auth", nonce) key the reference itself writes. Mutants of tools/seallink_verifier.py (in memory) run over every canonical
row that drives verify_auth_challenge/verify_auth_upgrade (3 shards, incl. multi_step_journal) + refusal-matrix auth rows:
  M_tuple : drop `("auth", nonce) in journal.nonces` in BOTH entry points
  M_upg   : M_tuple + drop `rec.get("used")` in verify_auth_upgrade  (upgrade has NO live consumption check left)
  M_bare  : drop the bare `nonce in journal.nonces` fallback in both (control)
and the same mutants against S1:1212/S1:1216 rewritten with the schema-typed seed initial_entries[nonce{scope:"auth"}],
and against S3 d14-b11 auth-upgrade replay row with/without its replay_restart step (after restart the service-issued
auth_nonces store is empty, so the replay is refused as an UNKNOWN nonce, never as a consumed one).
Usage: poc_auth_scoped_nonce_unpinned.py [checkout]. Exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import p1common as P  # noqa: E402

AC_TUPLE = ('''            or rec.get("purpose") != "auth-challenge"
            or ("auth", nonce) in journal.nonces
''', '''            or rec.get("purpose") != "auth-challenge"
''')
AU_TUPLE = ('''            or p["account_id"] != eff_acc_id
            or ("auth", nonce) in journal.nonces
''', '''            or p["account_id"] != eff_acc_id
''')
AU_USED = ('''            or rec.get("used", False)
            or rec.get("purpose") != "auth-upgrade"''', '''            or rec.get("purpose") != "auth-upgrade"''')
AC_BARE = ('''            or ("auth", nonce) in journal.nonces
            or nonce in journal.nonces
            or rec.get("service_id") != service_id''', '''            or ("auth", nonce) in journal.nonces
            or rec.get("service_id") != service_id''')
AU_BARE = ('''            or ("auth", nonce) in journal.nonces
            or nonce in journal.nonces
        ):
            return VerifierResult("REFUSE", "AUTH_CHALLENGE_INVALID")
        if (
            p["auth_alg"] != expected_provisional_auth_alg''', '''            or ("auth", nonce) in journal.nonces
        ):
            return VerifierResult("REFUSE", "AUTH_CHALLENGE_INVALID")
        if (
            p["auth_alg"] != expected_provisional_auth_alg''')
MUTANTS = {"none": [], "M_tuple": [AC_TUPLE, AU_TUPLE], "M_upg": [AC_TUPLE, AU_TUPLE, AU_USED], "M_bare": [AC_BARE, AU_BARE]}


def rewritten(c, kind):
    cc = copy.deepcopy(c)
    j = cc["inputs"]["journal"]
    pl = cc["inputs"][kind]["payload"]
    j.pop("nonces")
    j["initial_entries"] = [{"kind": "nonce", "body": {"scope": "auth", "nonce": pl["nonce"], "invocation_id": "cd" * 32,
                                                       "expires_at": pl["expires_at"]}}]
    return cc


def dump(mut: str) -> None:
    P.load_patched_reference(MUTANTS[mut])
    killed = []
    n = 0
    for tag in ("S1", "S2", "S3"):
        for line, c in P.all_cases(tag):
            s = json.dumps(c.get("inputs", {}))
            if c.get("runner") in ("auth_challenge", "auth_upgrade") or '"auth_upgrade"' in s or '"auth_challenge"' in s:
                n += 1
                r = P.run_case(c)
                if r != (c["expected_verdict"], c["expected_refusal"]):
                    killed.append(f"{tag}:{line} {c['id']} -> {list(r)}")
    import build_refusal_matrix as rm
    mat = json.loads((P.ROOT / "vectors/refusal-coverage-matrix.json").read_text())
    for c in mat["cases"]:
        if c.get("runner") in ("auth_challenge", "auth_upgrade"):
            n += 1
            rc = c if (c.get("module") != "core" or "enabled_modules" in c["inputs"]) else {**c, "inputs": {**c["inputs"], "enabled_modules": ["core"]}}
            got = rm.execute_matrix_case(rc)
            if got != c["expected_refusal"]:
                killed.append(f"matrix:{c['code']} -> {got}")
    fixed = {}
    for line, cid, kind in ((1212, "d25m-d-ac-nonce-in-journal-nonces-refuse", "challenge"), (1216, "d25m-d-au-nonce-in-journal-refuse", "upgrade")):
        c = P.case_at("S1", line, cid)
        fixed[f"S1:{line}"] = list(P.run_case(rewritten(c, kind)))
    # same-process double submit: the published multi-step row minus its replay_restart step
    ms_line = next(l for l, c in P.all_cases("S3") if c["id"] == "d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay")
    ms = P.case_at("S3", ms_line)
    ms_nr = copy.deepcopy(ms)
    ms_nr["inputs"]["steps"] = [st for st in ms_nr["inputs"]["steps"] if st["kind"] != "replay_restart"]
    fixed[f"S3:{ms_line} published (restart between submits)"] = list(P.run_case(ms))
    fixed[f"S3:{ms_line} without replay_restart (same-process replay)"] = list(P.run_case(ms_nr))
    print(json.dumps({"n": n, "killed": killed, "fixed": fixed}))


def main() -> None:
    if "--dump" in sys.argv:
        dump(sys.argv[sys.argv.index("--dump") + 1])
        return
    P.quote("spec/SPEC-03-identity-and-custody.md", "stored nonce exists and unused with exact `purpose`", 80)
    P.quote("spec/SPEC-03-identity-and-custody.md", "append the auth `nonce` entry (`scope: \"auth\"`)", 0)
    n1, _ = P.text_line("tools/seallink_verifier.py", 'self.nonces[(scope_k, body["nonce"])] = body["invocation_id"]')
    n2, _ = P.text_line("tools/seallink_verifier.py", '"scope": "auth",')
    print(f"  reference writes ('auth', nonce) tuples (seallink_verifier.py:{n2} append, :{n1} materialise); seeds are bare keys (:1144-1145)")
    res = {}
    for mut in MUTANTS:
        out = subprocess.run([sys.executable, "-P", "-s", os.path.abspath(__file__), str(P.ROOT), "--dump", mut],
                             capture_output=True, text=True, timeout=1800)
        if out.returncode != 0:
            raise RuntimeError(out.stderr[-3000:])
        res[mut] = json.loads(out.stdout.strip().split("\n")[-1])
        r = res[mut]
        print(f"== {mut:8s}: canonical auth rows run {r['n']}, killed {len(r['killed'])}: {r['killed']}")
        for k, v in r["fixed"].items():
            lab = "rewritten with initial_entries[nonce{scope:'auth'}]" if k.startswith("S1:") else "multi_step_journal"
            print(f"   {k:62s} {lab:52s} -> {v}")
    ok = (not res["none"]["killed"] and not res["M_tuple"]["killed"] and not res["M_upg"]["killed"]
          and len(res["M_bare"]["killed"]) == 2
          and all(v == ["REFUSE", "AUTH_CHALLENGE_INVALID"] for k, v in res["none"]["fixed"].items() if k.startswith("S1:"))
          and all(v == ["ADMIT", None] for k, v in res["M_tuple"]["fixed"].items() if k.startswith("S1:"))
          and all(v == ["ADMIT", None] for k, v in res["none"]["fixed"].items() if k.startswith("S3:"))
          and any(v[0] == "REFUSE" for k, v in res["M_upg"]["fixed"].items() if "same-process" in k))
    P.finish(ok, "dropping the scoped ('auth', nonce) journal check from both auth entry points (and `used` from auth_upgrade) "
                 "kills 0 canonical rows; S1:1212/1216 pin only the scope-less seed fallback; the schema-typed rewrite kills the mutant")


P.guard(main)
