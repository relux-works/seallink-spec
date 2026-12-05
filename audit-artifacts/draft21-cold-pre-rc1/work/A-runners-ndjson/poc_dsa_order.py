#!/usr/bin/env python3
"""PoC A-01: the canonical NDJSON orders `device_signature_algorithms#*` rows differently from the
order RUNNERS.md §5.1 (line 266) and §7.2 (line 385) make normative ("sorted member name" /
"sorted member key order"), so a clean-room runner that follows RUNNERS cannot reproduce
canonical_ndjson_sha256 = a785619c...89738.

Run from repo root:  <venv-python> audit-artifacts/draft21-cold-pre-rc1/work/A-runners-ndjson/poc_dsa_order.py
Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.path.join(HERE, "reference_full.ndjson")
REF_SHA = "a785619c1d5586c41bf22b2862502709a6b8b7e46581c51dc65da8329fc89738"


def main():
    try:
        raw = open(REF, "rb").read()
        if hashlib.sha256(raw).hexdigest() != REF_SHA:
            print("RESULT: NOT-CONFIRMED reference NDJSON sha256 mismatch (wrong input file)")
            return 2
        md = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
        l266 = md[265]
        l385 = md[384]
        assert l266.startswith("- `device_signature_algorithms`"), l266[:60]
        assert "sorted member key order" in l385 and "device_signature_algorithms" in l385
        listed = re.findall(r"`(owner_command_[a-z0-9_]+)`", l266)
        doc = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
        keys = [k for k in doc["device_signature_algorithms"] if k != "rule"]
        ref_rows = []
        for n, line in enumerate(raw.decode("utf-8").splitlines(), 1):
            r = json.loads(line)
            if r["suite"] == "wire-jcs-and-hashes.json" and r["id"].startswith("device_signature_algorithms#"):
                ref_rows.append((n, r["id"].split("#", 1)[1]))
        ref_order = [k for _, k in ref_rows]
    except Exception as ex:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (ex,))
        return 2
    print("RUNNERS.md:266 explicit order : %s" % listed)
    print("RUNNERS.md:385                : %s" % l385.strip()[:200])
    print("sorted(vector member keys)    : %s" % sorted(keys))
    print("vector file member order      : %s" % keys)
    print("reference NDJSON order (lines %s): %s" % ([n for n, _ in ref_rows], ref_order))
    confirmed = (listed == sorted(keys)) and (ref_order != sorted(keys)) and (sorted(ref_order) == sorted(keys))
    if confirmed:
        moved = [k for i, k in enumerate(ref_order) if sorted(keys)[i] != k]
        print("rows at a different position than RUNNERS mandates: %d (%s)" % (len(moved), moved))
        print("RESULT: CONFIRMED reference emits device_signature_algorithms in a non-sorted order contradicting RUNNERS §5.1/§7.2")
        return 0
    print("RESULT: NOT-CONFIRMED reference order matches RUNNERS sorted order")
    return 1


if __name__ == "__main__":
    sys.exit(main())
