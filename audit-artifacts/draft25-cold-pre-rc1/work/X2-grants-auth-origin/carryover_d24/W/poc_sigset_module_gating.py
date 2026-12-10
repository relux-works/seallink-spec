#!/usr/bin/env python3
"""PoC W-04: RUNNERS §5.1 states module enablement for device_signature_algorithms and fido2_wire_checks, but not for
three_hashes_and_signatureset.negative_signaturesets, 3 of whose 20 entries (1 new in draft.24) carry
"module": "webauthn-fido2".  §2.1 module selection is defined for runner-dispatched `case.module` only.  Under the
SPEC-01 §7 pipeline a core-only runner refuses ACTION_UNSUPPORTED (Step 9a); the canonical rows need WIRE_SIGNATURE.
(draft.23 slice A A-03(d) / slice H H-04(b), carried into lead M-3.)
Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wcl_pipeline as P  # noqa: E402


def main():
    lines = open("vectors/RUNNERS.md", encoding="utf-8").read().split("\n")
    th = next((i, l) for i, l in enumerate(lines, 1) if l.startswith("- `three_hashes_and_signatureset`"))
    dsa = next((i, l) for i, l in enumerate(lines, 1) if l.startswith("- `device_signature_algorithms`"))
    fw = next((i, l) for i, l in enumerate(lines, 1) if l.startswith("- `fido2_wire_checks[]`"))
    s21 = next((i, l) for i, l in enumerate(lines, 1) if l.startswith("Every case carries `case.module") or l.startswith("Every runner-dispatched case carries `case.module"))  # X2 d25 adapter
    print("RUNNERS.md:%d three_hashes bullet mentions module enablement: %r" % (th[0], "module" in th[1]))
    print("RUNNERS.md:%d device_signature_algorithms: %r; :%d fido2_wire_checks: %r" % (
        dsa[0], "module enabled" in dsa[1], fw[0], "module enabled" in fw[1]))
    print("RUNNERS.md:%d §2.1 scope: %s" % (s21[0], s21[1][:90]))
    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    neg = w["three_hashes_and_signatureset"]["negative_signaturesets"]
    tagged = [x for x in neg if x.get("module")]
    out = []
    for x in tagged:
        core = P.run(x["object"], enabled_modules=frozenset({"core"}))[:2]
        mod = P.run(x["object"], enabled_modules=frozenset({"core", x["module"]}))[:2]
        out.append((x["id"], core, mod, x["expected_refusal"]))
        print("%-45s core-only=%s  with-module=%s  expected=%s" % (x["id"], core, mod, x["expected_refusal"]))
    flips = [o for o in out if o[1] == ("REFUSE", "ACTION_UNSUPPORTED") and o[2] == ("REFUSE", o[3])]
    if "module" not in th[1] and len(tagged) == 3 and len(flips) == 3:
        print("RESULT: CONFIRMED RUNNERS.md:%d gives no module rule for negative_signaturesets; 3/3 webauthn-fido2-tagged "
              "entries refuse ACTION_UNSUPPORTED core-only vs canonical WIRE_SIGNATURE" % th[0])
        return 0
    print("RESULT: NOT-CONFIRMED (%d tagged, %d flips)" % (len(tagged), len(flips)))
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (e,))
        sys.exit(2)
