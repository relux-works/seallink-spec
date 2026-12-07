#!/usr/bin/env python3
"""G-0x PoC (text-level; gate code not read, clean-room): the published claim is that the rcN -> v1.0.0 promotion
gate (verify_rc1_gate --promoted-from) verifies a GUIDE-01 version bump and REJECTS a missing bump (CHANGELOG.md:7,
:28; README.md:5). The normative promotion policy (CONFORMANCE.md:70 §4, SPEC-00:121 §5.1(5)) never mentions
GUIDE-01/guides as a promotion input, enumerates exactly what the gate compares, and says informative-guide edits
MAY land. Exit 0 CONFIRMED / 1 / 2."""
import re, sys
def L(p): return open(p, encoding="utf-8").read().split("\n")
try:
    C, S0, CH, RM = L("CONFORMANCE.md"), L("spec/SPEC-00-architecture.md"), L("CHANGELOG.md"), L("README.md")
    promo = [i for i, l in enumerate(C, 1) if l.startswith("- **`v1.0.0-rcN` -> `v1.0.0` Promotion")][0]
    s0 = [i for i, l in enumerate(S0, 1) if "Release Freeze (`v1.0.0-rc1` -> `v1.0.0`)" in l][0]
    text_mentions = {f"CONFORMANCE.md:{promo}": bool(re.search(r"GUIDE-01|guides/", C[promo - 1])),
                     f"SPEC-00:{s0}": bool(re.search(r"GUIDE-01|guides/", S0[s0 - 1]))}
    may = "Strictly non-normative editorial errata (informative guides, ADRs, CI maintenance outside the 41 normative files and `vectors/`) MAY land before `v1.0.0`" in C[promo - 1]
    compared = re.search(r"mechanically proves zero diff outside (.*?)\(still requiring", C[promo - 1]).group(1)
    norm_any = [f"{p}:{i}" for p in ["CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"] + [f"spec/SPEC-0{k}-{n}.md" for k, n in enumerate(["architecture", "wire-and-crypto", "ledger-and-names", "identity-and-custody", "origin-and-guardianship", "contracts-and-credentials", "grants-and-delegation", "services-and-portability"])]
                for i, l in enumerate(L(p), 1) if "GUIDE-01" in l and re.search(r"promot|bump|rc1|v1\.0\.0", l)]
    claims = [f"CHANGELOG.md:{i}" for i, l in enumerate(CH[:34], 1) if re.search(r"missing `GUIDE-01` bump|verifying `GUIDE-01` bump", l)]
    claims += [f"README.md:{i}" for i, l in enumerate(RM, 1) if re.search(r"dry-run covering .*`GUIDE-01`", l)]
    print(f"Promotion clauses mention GUIDE-01/guides: {text_mentions}")
    print(f"Normative lines tying GUIDE-01 to promotion/bump: {norm_any or 'none'}")
    print(f"CONFORMANCE.md:{promo} 'informative guides ... MAY land' clause present: {may}")
    print(f"CONFORMANCE.md:{promo} gate comparison list: {compared[:400]}")
    print(f"Published claims that the gate verifies / rejects a missing GUIDE-01 bump: {claims}")
    g = L("guides/GUIDE-01-custody-and-signers.md")[2]
    print(f"GUIDE-01 header: {g!r}")
    if not any(text_mentions.values()) and not norm_any and may and claims:
        print(f"RESULT: CONFIRMED the promotion gate is published as failing closed on a missing GUIDE-01 bump ({', '.join(claims)}) but no normative promotion text requires it; CONFORMANCE.md:{promo} lists the compared inputs without GUIDE-01 and makes informative-guide edits optional (MAY)")
        sys.exit(0)
    print("RESULT: NOT-CONFIRMED normative text states the GUIDE-01 requirement or no claim found"); sys.exit(1)
except Exception as e:
    print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
