#!/usr/bin/env python3
"""PoC A-03 (LOW): RUNNERS §5 now names per-row assertion fields / members that the vectors do not carry.

(a) RUNNERS.md:277 device_signature_algorithms: "plus `*_bad_sig` cryptographic-equation negatives refusing
    `WIRE_SIGNATURE`" -- no `*_bad_sig` member (or any '_bad_sig' string) exists in any vectors/*.json; the draft.23
    equation negatives were added to three_hashes_and_signatureset.negative_signaturesets[] instead.
(b) RUNNERS.md:307 opreturn_criticality "asserts `expected_action`, `expected_criticality`, `expected_loc_type`" -- the
    7 items carry none of these; they carry `decoded.{action, critical_scope}` / `decoded.{action, advisory, ...}`, and
    `critical_scope` / `advisory` occur in none of the 41 normative files.
(d) RUNNERS.md:276 negative_signaturesets[] says nothing about module gating, yet the two draft.23 fido2 negatives carry
    "module": "webauthn-fido2" and only reproduce WIRE_SIGNATURE with the module enabled (core-only gating -> Step 9a
    ACTION_UNSUPPORTED); §2.1 module selection is defined only for matrix/security cases, :277/:279 only say entries
    "carry" the tag.
(c) RUNNERS.md:308 opreturn_frames "asserts `decoded` fields matching ... `reg_txid`/`reg_vout` [on `0x0c`/`0x13`]" -- the
    two 0x13 items carry `b2_reg_txid`/`b2_reg_vout` (SPEC-02 §5.2 naming), not reg_txid/reg_vout.
Runs from the repo root, offline, deterministic.  Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import glob
import json
import sys

CORPUS = (sorted(glob.glob("spec/SPEC-0*.md")) + sorted(glob.glob("schemas/*.schema.json")) + sorted(glob.glob("registry/*.json"))
          + ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md",
             "conformance/schemas/chainview.schema.json", "conformance/schemas/independent-verification.schema.json",
             "CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"])


def line_of(needle):
    for i, l in enumerate(open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines(), 1):
        if needle in l:
            return i
    return None


def main():
    assert len(CORPUS) == 41, len(CORPUS)
    res = {}
    la = line_of("plus `*_bad_sig` cryptographic-equation negatives refusing `WIRE_SIGNATURE`")
    hits = [fn for fn in glob.glob("vectors/*.json") if "_bad_sig" in open(fn, encoding="utf-8").read()]
    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    dsa_keys = sorted(k for k in w["device_signature_algorithms"] if k != "rule")
    new_negs = [it["id"] for it in w["three_hashes_and_signatureset"]["negative_signaturesets"] if it["id"].endswith("tampered-sig") or "namespace" in it["id"]]
    res["a"] = bool(la) and not hits
    print("(a) RUNNERS.md:%s documents *_bad_sig members; vector files containing '_bad_sig': %s; device_signature_algorithms keys: %s; "
          "equation negatives actually shipped in negative_signaturesets: %s" % (la, hits or "none", dsa_keys, new_negs))
    lb = line_of("asserts `expected_action`, `expected_criticality`, `expected_loc_type`")
    led = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))
    crit = led["opreturn_criticality"]
    have = sorted({k for it in crit for k in it})
    dec_keys = sorted({k for it in crit for k in it["decoded"]})
    undefined = [k for k in ("critical_scope", "advisory") if not any(('"%s"' % k) in open(f, encoding="utf-8").read() or ("`%s`" % k) in open(f, encoding="utf-8").read() for f in CORPUS)]
    res["b"] = bool(lb) and not any(k in have for k in ("expected_action", "expected_criticality", "expected_loc_type")) and bool(undefined)
    print("(b) RUNNERS.md:%s names expected_action/expected_criticality/expected_loc_type; item keys: %s; decoded keys: %s; "
          "decoded keys defined in none of the 41 normative files: %s" % (lb, have, dec_keys, undefined))
    lc = line_of("`reg_txid`/`reg_vout` [on `0x0c`/`0x13`]")
    f13 = [it for it in led["opreturn_frames"] if it["action"] == "0x13"]
    miss = [(it["id"], sorted(it["decoded"])) for it in f13 if "reg_txid" not in it["decoded"]]
    res["c"] = bool(lc) and len(miss) == len(f13) > 0
    print("(c) RUNNERS.md:%s asserts reg_txid/reg_vout on 0x13; 0x13 items lacking them: %s" % (lc, miss))
    import os
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import cl23_pipeline as PL
    l276 = line_of("plus `negative_signaturesets[]` (`id = \"negative_signaturesets#<item.id>\"`, `verdict = \"REFUSE\"`)")
    txt276 = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()[l276 - 1] if l276 else ""
    tagged = [it for it in w["three_hashes_and_signatureset"]["negative_signaturesets"] if it.get("module")]
    gate = [(it["id"], PL.wire_pipeline(it["object"], enabled_modules=("core",)), PL.wire_pipeline(it["object"], enabled_modules=("core", it["module"])),
             it["expected_refusal"]) for it in tagged]
    res["d"] = bool(tagged) and "module" not in txt276 and all(g[1] != g[3] and g[2] == g[3] for g in gate)
    print("(d) RUNNERS.md:%s mentions module gating: %s; module-tagged negatives (id, core-only, core+module, expected): %s"
          % (l276, "module" in txt276, gate))
    if all(res.values()):
        print("RESULT: CONFIRMED RUNNERS §5 names members/assertion fields absent from the vectors: *_bad_sig (:%d, 0 members), "
              "expected_action/expected_criticality/expected_loc_type (:%d, 0 of %d items), reg_txid/reg_vout on 0x13 (:%d, 0 of %d items); "
              "critical_scope/advisory remain undefined in the 41-file corpus; :276 omits the webauthn-fido2 gating its 2 tagged negatives need"
              % (la, lb, len(crit), lc, len(f13)))
        return 0
    print("RESULT: NOT-CONFIRMED %s" % res)
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as ex:  # noqa
        import traceback
        traceback.print_exc()
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        sys.exit(2)
