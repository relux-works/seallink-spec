#!/usr/bin/env python3
"""CONTRACTS-04 PoC — verify_credential uses chain-freshness Risk Class 2 (5400 s); the normative text makes it Class 1 (3600 s).

SPEC-02 §4 (spec/SPEC-02-ledger-and-names.md:178): Class 1 covers "... and all entrypoints not explicitly listed as Class 2"
(tip_age <= 3600 s, "default if unstated"); the Class 2 list (:179) is verify_session_open, verify_verdict, standard-mode
verify_artifact_ticket and Class-2 admission actions. vectors/RUNNERS.md:52 repeats it: Class 1 "for ... all other entrypoints".
tools/seallink_verifier.py verify_credential calls check_chain_observation(chain, risk_class=2).
The PoC takes every published ADMIT `credential` vector of vectors/security-conformance.json, ages the observed tip to 4000 s
(between the two cut-offs) and runs the unmodified reference: it still ADMITs, while the Class-1 observation the prose requires
refuses CHAIN_TIP_STALE. (A mutant using risk_class=1 passes the whole security suite: no vector pins the class.)
Usage: python3 -B poc_credential_risk_class.py [--repo PATH]
"""
from __future__ import annotations

import copy
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _c20  # noqa: E402

sl, sv, rm, bss = _c20.import_tools()


def aged(case: dict, age: int) -> dict:
    c = copy.deepcopy(case)
    ch = c["inputs"]["chain"]
    now = ch["now"]
    ch["tip_header_time"] = now - age
    ch["tip_first_sight"] = now - age
    if isinstance(ch.get("tip_median_time_past"), int):
        ch["tip_median_time_past"] = min(ch["tip_median_time_past"], now - age)
    return c


def main() -> int:
    print("Normative text vs reference:")
    print("  " + _c20.quote("spec/SPEC-02-ledger-and-names.md", "all entrypoints not explicitly listed as Class 2"))
    print("  " + _c20.quote("vectors/RUNNERS.md", "for `verify_artifact_ticket(mode=\"hardened\")` and all other entrypoints"))
    n, ln = _c20.line_of("tools/seallink_verifier.py", "    def verify_credential(")
    src = open(os.path.join(_c20.REPO, "tools", "seallink_verifier.py"), encoding="utf-8").read().splitlines()
    rc_line = next(i + 1 for i in range(n, n + 60) if "check_chain_observation(chain, risk_class=" in src[i])
    print(f"  tools/seallink_verifier.py:{rc_line}: {src[rc_line - 1].strip()}   (inside verify_credential, def at :{n})")
    adm = [c for c in _c20.security_cases() if c["runner"] == "credential" and c["expected_verdict"] == "ADMIT"
           and not c["inputs"]["chain"].get("rebracket_tip")]
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    stats: dict[str, list[int]] = {}  # lifecycle -> [n, admit@4000, class1_stale@4000, stale@5500]
    stale_codes_lt: set = set()
    for c in adm:
        lc = c["inputs"]["credential"]["payload"]["lifecycle"]
        s = stats.setdefault(lc, [0, 0, 0, 0])
        c4 = aged(c, 4000)
        r4 = bss.execute_security_case(c4)
        c1 = v.check_chain_observation(sv.ChainView(c4["inputs"]["chain"]), risk_class=1)
        r55 = bss.execute_security_case(aged(c, 5500))
        s[0] += 1
        s[1] += r4 == ("ADMIT", None)
        s[2] += c1 == "CHAIN_TIP_STALE"
        s[3] += r55 == ("REFUSE", "CHAIN_TIP_STALE")
        if lc == "log_tracked":
            stale_codes_lt.add(r4)
        if c is adm[0]:
            print(f"\n  e.g. {c['id']} ({lc}): tip_age=4000 s -> reference {r4}; Class-1 observation -> {c1}; tip_age=5500 s -> reference {r55}")
    print(f"\n  published credential ADMIT vectors (without a rebracket_tip): {len(adm)}")
    for lc, (n_, a4, c1s, s55) in sorted(stats.items()):
        print(f"  {lc:12s} n={n_:2d}: tip_age 4000 s -> reference ADMITs {a4}/{n_} (Class-1 observation refuses {c1s}/{n_}); "
              f"tip_age 5500 s -> reference CHAIN_TIP_STALE {s55}/{n_}")
    print(f"  log_tracked verdicts at 4000 s: {sorted(stale_codes_lt)}  (inner 0x14 checkpoint walk observes at Class 1)")
    sig = [stats.get(k, [0, 0, 0, 0]) for k in ("eternal", "revocable")]
    n_er = sum(x[0] for x in sig)
    er_admit = sum(x[1] for x in sig) == n_er and n_er > 0
    all_c1 = all(x[2] == x[0] for x in stats.values())
    all_55 = all(x[3] == x[0] for x in stats.values())
    lt = stats.get("log_tracked", [0, 0, 0, 0])
    lt_inconsistent = lt[0] > 0 and lt[1] == 0 and stale_codes_lt == {("REFUSE", "CHAIN_TIP_STALE")}
    if er_admit and all_c1 and all_55:
        print("CONFIRMED: verify_credential admits eternal/revocable credentials with a 4000 s-old tip (Risk Class 2, 5400 s) although SPEC-02:178 "
              "and RUNNERS.md:52 make every unlisted entrypoint Class 1 (3600 s)"
              + ("; log_tracked credentials are refused at the same tip age (inner Class-1 walk), so the reference is not even self-consistent" if lt_inconsistent else "")
              + "; no vector pins the class")
        return 0
    print(f"NOT REPRODUCED: stats={stats}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
