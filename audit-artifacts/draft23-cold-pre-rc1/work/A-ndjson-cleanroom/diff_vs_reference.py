#!/usr/bin/env python3
"""Diff the clean-room derived NDJSON against the canonical reference gz (diagnosis only, never an input).

Reports: byte equality, sha256 of both, row counts, missing / extra (suite,id) keys, per-key value diffs
(verdict / refusal_code / ok / member set), order diffs (position of every common key), and line framing checks
(LF-only, no CR, no BOM, final LF, each line == Restricted-JCS re-serialization of its parsed object).
Usage (repo root): PY diff_vs_reference.py [derived.ndjson] [reference.ndjson.gz]
Exit 0 if identical, 1 if any difference, 2 on error.
"""
import gzip
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DER = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "derived.ndjson")
REF = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "..", "lead", "runs", "canonical_full_seed1.ndjson.gz")


def jcs_str(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif o < 0x20 or o == 0x7F or 0x80 <= o <= 0x9F or 0xD800 <= o <= 0xDFFF:
            raise ValueError("unrepresentable %r" % s)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs(v):
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, str):
        return jcs_str(v)
    if isinstance(v, dict):
        return "{" + ",".join(jcs_str(k) + ":" + jcs(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    raise TypeError(type(v))


def framing(raw, label):
    issues = []
    if raw.startswith(b"\xef\xbb\xbf"):
        issues.append("BOM")
    if b"\r" in raw:
        issues.append("CR present")
    if not raw.endswith(b"\n"):
        issues.append("no final LF")
    lines = raw.split(b"\n")[:-1]
    noncanon = 0
    for ln in lines:
        o = json.loads(ln.decode("utf-8"))
        if jcs(o).encode("utf-8") != ln:
            noncanon += 1
    if noncanon:
        issues.append("%d non-JCS lines" % noncanon)
    print("%-9s framing: %s" % (label, "OK (LF-terminated, no CR/BOM, every line == Restricted-JCS of its object)" if not issues else issues))
    return [json.loads(x) for x in lines], issues


def main():
    der = open(DER, "rb").read()
    ref = gzip.open(REF, "rb").read()
    print("derived   : %s  %d bytes  sha256=%s" % (os.path.relpath(DER), len(der), hashlib.sha256(der).hexdigest()))
    print("reference : %s  %d bytes  sha256=%s" % (os.path.relpath(REF), len(ref), hashlib.sha256(ref).hexdigest()))
    dr, di = framing(der, "derived")
    rr, ri = framing(ref, "reference")
    print("rows: derived %d, reference %d" % (len(dr), len(rr)))
    kd = [(r["suite"], r["id"]) for r in dr]
    kr = [(r["suite"], r["id"]) for r in rr]
    sd, sr = set(kd), set(kr)
    missing = [k for k in kr if k not in sd]
    extra = [k for k in kd if k not in sr]
    md = {(r["suite"], r["id"]): r for r in dr}
    mr = {(r["suite"], r["id"]): r for r in rr}
    vdiff = [(k, md[k], mr[k]) for k in kr if k in md and md[k] != mr[k]]
    common_d = [k for k in kd if k in sr]
    common_r = [k for k in kr if k in sd]
    odiff = sum(1 for a, b in zip(common_d, common_r) if a != b)
    members = {tuple(sorted(r)) for r in rr}
    print("missing (in reference, not derived): %d %s" % (len(missing), missing[:10]))
    print("extra   (in derived, not reference): %d %s" % (len(extra), extra[:10]))
    print("value diffs: %d %s" % (len(vdiff), vdiff[:5]))
    print("order diffs among common keys: %d" % odiff)
    print("reference member sets: %s" % sorted(members))
    print("reference rows with ok != true: %d" % sum(1 for r in rr if r["ok"] is not True))
    same = der == ref
    print("byte-identical: %s" % same)
    sys.exit(0 if same and not (missing or extra or vdiff or odiff or di or ri) else 1)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as ex:  # noqa
        print("ERROR %r" % ex)
        sys.exit(2)
