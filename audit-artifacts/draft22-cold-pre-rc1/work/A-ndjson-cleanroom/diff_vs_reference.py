#!/usr/bin/env python3
"""Diff the clean-room derived NDJSON against the reference canonical NDJSON (gz).

Run AFTER derive_ndjson.py.  Reports byte identity, row-set / value / order differences.
Usage (repo root): PY diff_vs_reference.py [derived.ndjson] [reference.ndjson.gz]
Exit 0 if byte-identical, 1 if not, 2 on error.
"""
import gzip
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EXPECTED_SHA = "d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc"


def main():
    der_p = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "derived.ndjson")
    ref_p = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "..", "lead", "runs", "canonical_full_seed1.ndjson.gz")
    try:
        der = open(der_p, "rb").read()
        ref = gzip.open(ref_p, "rb").read()
    except Exception as ex:  # noqa
        print("ERROR %r" % ex)
        sys.exit(2)
    out = []
    out.append("reference: %s rows=%d sha256=%s (brief says %s: %s)" % (
        os.path.relpath(ref_p), ref.count(b"\n"), hashlib.sha256(ref).hexdigest(), EXPECTED_SHA[:12],
        hashlib.sha256(ref).hexdigest() == EXPECTED_SHA))
    out.append("derived  : %s rows=%d sha256=%s" % (os.path.relpath(der_p), der.count(b"\n"), hashlib.sha256(der).hexdigest()))
    out.append("byte-identical: %s" % (der == ref))
    rl = ref.decode("utf-8").splitlines(keepends=True)
    dl = der.decode("utf-8").splitlines(keepends=True)
    rr = [json.loads(x) for x in rl]
    dr = [json.loads(x) for x in dl]
    rk = [(r["suite"], r["id"]) for r in rr]
    dk = [(r["suite"], r["id"]) for r in dr]
    rs, ds = set(rk), set(dk)
    missing = [k for k in rk if k not in ds]
    extra = [k for k in dk if k not in rs]
    out.append("rows in reference not derived: %d" % len(missing))
    out += ["  MISSING %s %s" % k for k in missing]
    out.append("rows derived not in reference: %d" % len(extra))
    out += ["  EXTRA %s %s" % k for k in extra]
    dm = {(r["suite"], r["id"]): r for r in dr}
    vd = [(k, r, dm[k]) for r in rr for k in [(r["suite"], r["id"])] if k in dm and dm[k] != r]
    out.append("value differences: %d" % len(vd))
    for k, r, d in vd:
        out.append("  VALUE %s ref=%s der=%s" % (k, json.dumps(r, sort_keys=True), json.dumps(d, sort_keys=True)))
    cr = [k for k in rk if k in ds]
    cd = [k for k in dk if k in rs]
    od = [(i, a, b) for i, (a, b) in enumerate(zip(cr, cd)) if a != b]
    out.append("order differences among common rows: %d" % len(od))
    out += ["  ORDER pos=%d ref=%s der=%s" % x for x in od[:40]]
    line_diff = [i for i, (a, b) in enumerate(zip(rl, dl)) if a != b]
    out.append("differing lines: %d%s" % (len(line_diff), "" if not line_diff else " first=%d" % (line_diff[0] + 1)))
    extra_keys = sorted({k for r in rr for k in r} - {"id", "ok", "refusal_code", "suite", "verdict"})
    out.append("reference rows with keys beyond the 5 of RUNNERS §7.1: %s" % (extra_keys or "none"))
    text = "\n".join(out) + "\n"
    sys.stdout.write(text)
    sys.exit(0 if der == ref else 1)


if __name__ == "__main__":
    main()
