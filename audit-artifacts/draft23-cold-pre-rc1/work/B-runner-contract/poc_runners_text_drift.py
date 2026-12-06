#!/usr/bin/env python3
"""PoC B-09: RUNNERS text drift without row impact.
(a) RUNNERS §2.3 gives `expired` as tip >= last_update + D with "D = 36000 on Namecoin" but SPEC-02 §1.2 sets regtest
    D = 30 (lead cross-check #4); measured: regtest ChainView lineages in runner vectors and their ages.
(b) §6.1 still uses the undefined shorthand `jr` (journal=jr).
(c) §2 allowed_fido2_origins: forbidden web entries are "silently ignored/rejected" - two different behaviours.
(d) §3.3 statement row stage (4) omits SPEC-03 §3's "non-FIDO2 expected_policy" device_proof rejection.
Run from repo root with the venv python. Exit 0 = CONFIRMED.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402


def chains(o):
    if isinstance(o, dict):
        if "tip_height" in o and "names" in o and "network" in o:
            yield o
        for v in o.values():
            yield from chains(v)
    elif isinstance(o, list):
        for v in o:
            yield from chains(v)


def main():
    L = B.runners_lines()
    s2 = open("spec/SPEC-02-ledger-and-names.md", encoding="utf-8").read().split("\n")
    s3 = open("spec/SPEC-03-identity-and-custody.md", encoding="utf-8").read()
    la = B.find_line("(`D = 36000` on Namecoin)", L)
    lr = next(i for i, x in enumerate(s2, 1) if "`regtest`: verifier-configured genesis hash, name expiry `D = 30` blocks" in x)
    ages = []
    for path in (B.MAT, B.SEC):
        for c in B.load(path)["cases"]:
            for ch in chains(c["inputs"]):
                if ch.get("network") != "regtest":
                    continue
                for nm, lin in (ch.get("names") or {}).items():
                    hs = [u["confirmed_height"] for u in lin.get("updates", []) if u.get("confirmed_height") is not None]
                    if hs:
                        ages.append((c.get("id") or c.get("code"), nm, ch["tip_height"] - max(hs)))
    band = [a for a in ages if 30 <= a[2] < 36000]
    print("(a) RUNNERS.md:%d '(D = 36000 on Namecoin)' vs SPEC-02:%d regtest D = 30; regtest lineages: %s; in 30<=age<36000 band: %d"
          % (la, lr, ages, len(band)))
    lj = B.find_line("journal=jr", L)
    print("(b) RUNNERS.md:%s uses 'journal=jr' (shorthand defined nowhere)" % lj)
    lf = B.find_line("silently ignored/rejected as non-native", L)
    print("(c) RUNNERS.md:%s 'FORBIDDEN in allowed_fido2_origins and silently ignored/rejected as non-native'" % lf)
    ls = B.find_line("| **`verify_statement` (`SPEC-03 §3`)**", L)
    row = L[ls - 1]
    print("(d) SPEC-03 stage (4) lists 'non-FIDO2 `expected_policy`': %s; RUNNERS.md:%d stage (4) mentions expected_policy device_proof rejection: %s"
          % ("non-FIDO2 `expected_policy`" in s3, ls, "non-FIDO2" in row))
    if la and lr and not band and lj and lf and "non-FIDO2" not in row:
        print("RESULT: CONFIRMED 4 RUNNERS text drifts (regtest D omitted, 'jr', 'ignored/rejected', stage-4 omission); no canonical row depends on them")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
