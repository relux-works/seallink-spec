#!/usr/bin/env python3
"""F-06: rcN -> v1.0.0 promotion allowlist — SPEC-00 §5.1 item 5 allows "strictly non-normative editorial errata outside
the 41 normative files and vectors/" to land between rcN and v1.0.0 (if hashes/regtest evidence stay identical), whereas
CONFORMANCE.md §4 restricts the whole-tree diff to label-only normative diffs + GUIDE-01 header bump (zero prose edits)
+ independent-verification.json + README.md/CHANGELOG.md ONLY, with zero changes under decisions/**, tools/**, .github/**
(enforced fail-closed by tools/verify_rc1_gate.py --promoted-from).

Usage: python3 -I f06_promotion_allowlist_conflict.py [REPO_ROOT]   -> RESULT: CONFIRMED if both statements are present.
"""
import pathlib
import sys

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d27-cold-ced2a8-f")


def find(rel, needle):
    for i, l in enumerate((ROOT / rel).read_text("utf-8").splitlines(), 1):
        if needle in l:
            return i
    return None


a = find("spec/SPEC-00-architecture.md", "strictly non-normative editorial errata outside the 41 normative files and `vectors/` may land only if all hashes and live regtest evidence remain byte-identical")
b = find("CONFORMANCE.md", "and (4) non-normative `README.md` / `CHANGELOG.md` ONLY. Zero changes are permitted anywhere under")
c = find("CONFORMANCE.md", "header-line bump on `guides/GUIDE-01-custody-and-signers.md` (zero prose edits)")
d = find("CONFORMANCE.md", "`decisions/**`, `ALLOWED_SIGNERS`, or `.github/**`")
print(f"SPEC-00 permissive errata clause: spec/SPEC-00-architecture.md:{a}")
print(f"CONFORMANCE README/CHANGELOG-only clause: CONFORMANCE.md:{b}; GUIDE-01 zero-prose clause: {c}; decisions/** zero-change clause: {d}")
gate = (ROOT / "tools/verify_rc1_gate.py").read_text("utf-8")
print(f"[gate] _PROMO_NON_NORMATIVE_ALLOWLIST = {{'README.md','CHANGELOG.md'}} present: {'_PROMO_NON_NORMATIVE_ALLOWLIST = frozenset({\"README.md\", \"CHANGELOG.md\"})' in gate}")
print("RESULT: CONFIRMED" if (a and b and c and d) else "RESULT: REFUTED")
