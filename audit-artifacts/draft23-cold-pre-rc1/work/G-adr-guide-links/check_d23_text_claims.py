#!/usr/bin/env python3
"""Slice G (draft.23): CHANGELOG D23-FIX-01..17 claims that specific normative text was added -> do the named terms
exist in the named normative files (and were they added/changed between 20750ef and 945e99c)? Presence only;
semantics are other slices'. Read-only; uses `git show 20750ef:<path>` for the draft.22 baseline.
One RESULT line; exit 0 if any claimed text is missing, 1 if all present, 2 on error.
"""
import re, subprocess, sys

CLAIMS = [
    ("D23-FIX-01", "profiles/PROFILE-artifact-v1.md", ["longest-prefix", "D23-FIX-01", "ARTIFACT_POLICY_DENIED"]),
    ("D23-FIX-04", "spec/SPEC-02-ledger-and-names.md", ["OP_NOP", "mainnet-standard `OP_NOP`-only separators"]),
    ("D23-FIX-05", "spec/SPEC-05-contracts-and-credentials.md", ["ancestor_log_ids` is MANDATORY", "D23-FIX-05"]),
    ("D23-FIX-05", "schemas/log.schema.json", ["ancestor_log_ids"]),
    ("D23-FIX-07a", "schemas/profile-artifact.schema.json", ["custody_broken"]),
    ("D23-FIX-07a", "profiles/PROFILE-artifact-v1.md", ["custody_broken", "D23-FIX-07a"]),
    ("D23-FIX-07b", "spec/SPEC-02-ledger-and-names.md", ["h_seg", "D23-FIX-07b"]),
    ("D23-FIX-07b", "spec/SPEC-05-contracts-and-credentials.md", ["h_seg", "min_log_root_height"]),
    ("D23-FIX-07b", "schemas/invocation.schema.json", ["min_log_root_height"]),
    ("D23-FIX-07c", "spec/SPEC-06-grants-and-delegation.md", ["superseded", "extend"]),
    ("D23-FIX-07d", "spec/SPEC-07-services-and-portability.md", ["wallet.dat", "id_rsa", "id_ed25519", "id_ecdsa", "2045"]),
    ("D23-FIX-07e", "spec/SPEC-01-wire-and-crypto.md", ["trailing", "effective_port"]),
    ("D23-FIX-07e", "registry/locator-schemes.json", ["trailing"]),
    ("D23-FIX-07f", "spec/SPEC-03-identity-and-custody.md", ["started_height", "state: \"pending\""]),  # CHANGELOG cites no file; the `0 <= started_height <= tip_height` check has no SPEC-03 text (cross-slice note)
    ("D23-FIX-08", "spec/SPEC-05-contracts-and-credentials.md", ["2.1.4.2"]),
    ("D23-FIX-08", "spec/SPEC-06-grants-and-delegation.md", ["exempt from the `exp <= decision_now + 3600`"]),
    ("D23-FIX-11", "vectors/RUNNERS.md", ["trusted_origin_issuer_pins", "trusted_epoch_anchor"]),
    ("D23-FIX-11", "schemas/runner-contract.schema.json", ["trusted_origin_issuer_pins", "trusted_epoch_anchor"]),
    ("D23-FIX-12", "spec/SPEC-04-origin-and-guardianship.md", ["D23-FIX-12", "ORIGIN_BINDING_INVALID"]),
    ("D23-FIX-17", "CONFORMANCE.md", ["rel:sha256", "RELEASE_VERSION", "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a"]),
]


def main():
    missing, rows = [], 0
    for fid, path, terms in CLAIMS:
        cur = open(path, encoding="utf-8").read()
        old = subprocess.run(["git", "show", f"20750ef:{path}"], capture_output=True, text=True).stdout
        for t in terms:
            rows += 1
            n_new, n_old = cur.count(t), old.count(t)
            st = "OK" if n_new else "MISSING"
            if not n_new:
                missing.append(f"{fid} {path} '{t}'")
            print(f"{st:8} {fid:11} {path}: '{t}' now={n_new} draft22={n_old}{'  (new in draft.23)' if n_new and not n_old else ''}")
    if missing:
        print(f"RESULT: CONFIRMED {len(missing)}/{rows} claimed text items missing: " + "; ".join(missing))
        return 0
    print(f"RESULT: NOT-CONFIRMED all {rows} claimed draft.23 text items are present in the named files")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
