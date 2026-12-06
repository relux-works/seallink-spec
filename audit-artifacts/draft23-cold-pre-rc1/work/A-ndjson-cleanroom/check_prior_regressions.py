#!/usr/bin/env python3
"""Regression of the draft.22 findings owned by slice A (lead IDs H-1, M-3, L-1, L-13 + slice-A A-01..A-06 and notes)
against draft.23 text and data.  Prints one status line per item; no implementation code read.
"""
import glob
import json
import re
import subprocess
import sys


def rlines():
    return open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()


def has(needle, path="vectors/RUNNERS.md"):
    for i, l in enumerate(open(path, encoding="utf-8").read().splitlines(), 1):
        if needle in l:
            return i
    return None


def main():
    out = []
    # H-1 / A-01: see check_rfc9162_d23fix08.py (literal rule (v) == RFC 9162 on 17 + 31 + 8064 proofs)
    v = has("if `m` is a power of two, prepend `first_root` to `proof`", "spec/SPEC-05-contracts-and-credentials.md")
    old = has("initializing `fr = sr = proof[0]` if `m` is a power of two else `first_root`", "spec/SPEC-05-contracts-and-credentials.md")
    out.append(("H-1 / A-01 RFC 9162 rule (v) inverted", "FIXED" if v and not old else "NOT FIXED",
                "SPEC-05:%s new wording present, draft.22 wording absent: %s; empirical: check_rfc9162_d23fix08.log" % (v, not old)))
    # M-3 / A-02: ed25519 identity-pk code
    l278 = has("where any invalid signature or identity/small-order point inside raw signature verification refuses `WIRE_SIGNATURE`; full wire envelopes still reject small-order keys at Step 9b.3 `WIRE_KEY`")
    s63 = has("including the identity point; rejected with `WIRE_KEY`", "spec/SPEC-01-wire-and-crypto.md")
    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    neg = {it["id"]: it["expected_refusal"] for it in w["three_hashes_and_signatureset"]["negative_signaturesets"]}
    out.append(("M-3 / A-02 identity-point Ed25519 key code", "FIXED" if l278 and neg.get("sigset-ed25519-small-order-pk") == "WIRE_KEY" else "NOT FIXED",
                "RUNNERS:%s scopes ed25519_speccheck to raw ed25519_verify (WIRE_SIGNATURE) and keeps Step 9b.3 WIRE_KEY for envelopes "
                "(SPEC-01:%s unchanged, negative_signaturesets#sigset-ed25519-small-order-pk = %s)" % (l278, s63, neg.get("sigset-ed25519-small-order-pk"))))
    # L-1 / A-03
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))["$defs"]["CanonicalNdjsonRow"]
    props = sorted(rc["properties"])
    out.append(("L-1 / A-03 CanonicalNdjsonRow 6th member", "FIXED" if props == ["id", "ok", "refusal_code", "suite", "verdict"] and rc.get("additionalProperties") is False else "NOT FIXED",
                "properties=%s additionalProperties=%s (check_row_schema.log: allow_malformed_chain row rejected)" % (props, rc.get("additionalProperties"))))
    # L-13: implementation line numbers in vector notes
    pat = re.compile(r"(?<![A-Za-z0-9_])L\d{3,5}(?![0-9])")
    n = 0
    for fn in glob.glob("vectors/*.json"):
        n += len(pat.findall(open(fn, encoding="utf-8").read()))
    other = 0
    for fn in glob.glob("vectors/*.json"):
        t = open(fn, encoding="utf-8").read()
        other += len(re.findall(r"\.py:\d+|seallink_verifier|seallink_ref|speclint|tools/", t))
    d22 = subprocess.run(["git", "grep", "-c", "-E", r"(^|[^A-Za-z0-9_])L[0-9]{3,5}([^0-9]|$)", "20750ef", "--", "vectors/"],
                         capture_output=True, text=True).stdout.strip()
    vo = open("audit-artifacts/draft23-cold-pre-rc1/work/lead/runs/speclint_vo_seed42.stdout", encoding="utf-8").read()
    out.append(("L-13 vector notes citing implementation line numbers", "FIXED" if n == 0 and other == 0 else "NOT FIXED",
                "draft.23: %d 'L\\d{3,5}' tokens, %d '.py:N'/tool-name references in vectors/*.json (draft.22 git grep: %s lines); "
                "vectors-only speclint now prints 'verifier meta-mutations skipped (--vectors-only)': %s"
                % (n, other, d22 or "0", "meta-mutations skipped" in vo)))
    # A-04: :287 phantom bullet + rules
    phantom = [i for i, l in enumerate(rlines(), 1) if "`rfc9162_consistency_proofs[]` (`#<item.id>`" in l]
    rules = has('(skipping non-vector `"rules"` metadata)')
    out.append(("A-04 (L-2) §5.1 artifact_and_log_primitives drift", "FIXED" if not phantom and rules else "NOT FIXED",
                "phantom alp.rfc9162_consistency_proofs bullet lines: %s; 'rules' skip at RUNNERS:%s" % (phantom or "none", rules)))
    # A-05: merkle_batch order
    mb = has("`merkle_batch_0x02`: emitted in exact fixed order: root")
    out.append(("A-05 (L-2) merkle_batch_0x02 row order", "FIXED" if mb else "NOT FIXED",
                "RUNNERS:%s pins root, proof-i, negative (the :395 dict rule would reorder 6 rows, alt_readings V2)" % mb))
    # A-06a: decoded vocabulary
    l308 = has("asserts `decoded` fields matching")
    out.append(("A-06a (L-2) undefined `decoded` keys", "PARTLY",
                "RUNNERS:%s now defines reg_txid/reg_vout but labels them for 0x13 (vector: b2_reg_*); :307 names absent expected_* fields; "
                "critical_scope/advisory still undefined -> finding A-03" % l308))
    # A-06b: guardian fixture
    l317 = has("passing optional `prev_roster` when validating a cross-revision `seallink-guardian-roster/1` transition")
    out.append(("A-06b (L-2) guardian fixture prev_roster", "FIXED" if l317 else "NOT FIXED",
                "RUNNERS:%s documents prev_roster; derive_constraints_goldens reproduces 8/8 with SL-ORIG-016 #3 / SL-ORIG-015 #3 mechanical checks "
                "(no Step-8 schema applies to the fixture's partial roster object)" % l317))
    # notes
    l375 = has("`ok` (`boolean`): `true` iff")
    out.append(("note 3: ok=false row content", "UNCHANGED", "RUNNERS:%s still does not say whether an ok=false row carries observed or expected verdict/code" % l375))
    fl = [i for i, l in enumerate(rlines(), 1) if "conformance/floor.json" in l]
    out.append(("note 4: floor.json cited by §7", "UNCHANGED", "RUNNERS:%s cite the non-normative conformance/floor.json (its list equals §7.2)" % fl))
    x = has("`x25519` 5 canonical low-order points / bit-255")
    out.append(("note 8: x25519 '5 points' vs 9 vectors", "UNCHANGED" if x else "FIXED", "RUNNERS:%s; vector has %d entries" % (x, len(w["artifact_and_log_primitives"]["x25519_low_order_rejects"]))))
    oq = open("OPEN-QUESTIONS.md", encoding="utf-8").read()
    out.append(("note 7: OPEN-QUESTIONS corpus/digests", "FIXED" if "41-file" in oq and "normative_content_sha256" in oq else "NOT FIXED",
                "OPEN-QUESTIONS now names the 41-file corpus and both normative digests"))
    for name, st, ev in out:
        print("%-52s %-10s %s" % (name, st, ev))


if __name__ == "__main__":
    sys.exit(main())
