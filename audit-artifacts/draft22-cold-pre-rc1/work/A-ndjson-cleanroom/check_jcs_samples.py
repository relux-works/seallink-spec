#!/usr/bin/env python3
"""Task 4: RUNNERS §7.3 sample rows verbatim + Restricted-JCS / no-HTML-escaping properties of the canonical NDJSON.

Usage (repo root): PY check_jcs_samples.py
"""
import collections
import gzip
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
from derive_ndjson import jcs  # noqa: E402  (our own Restricted-JCS serializer)


def main():
    raw = gzip.open(os.path.join(HERE, "..", "lead", "runs", "canonical_full_seed1.ndjson.gz")).read()
    out = ["canonical sha256=%s bytes=%d" % (hashlib.sha256(raw).hexdigest(), len(raw))]
    lines = raw.split(b"\n")
    assert lines[-1] == b"", "file must end with LF"
    lines = lines[:-1]
    # §7.3 samples, parsed from RUNNERS.md (the ```jsonl block of §7.3)
    md = open("vectors/RUNNERS.md", encoding="utf-8").read()
    sec = md[md.index("### 7.3 Normative Sample Output"):]
    block = re.search(r"```jsonl\n(.*?)```", sec, re.S).group(1)
    samples = [s for s in block.split("\n") if s.strip()]
    lineset = set(lines)
    for s in samples:
        out.append("§7.3 sample present verbatim: %-5s %s" % (s.encode("utf-8") in lineset, s))
    # the §7.1 shape example
    out.append("§7.1 shape example keys == every row's keys: %s" % all(
        list(json.loads(l).keys()) == ["id", "ok", "refusal_code", "suite", "verdict"] for l in lines))
    # byte-level properties
    non_ascii = [l for l in lines if any(b > 0x7E or b < 0x20 for b in l)]
    html = [l for l in lines if any(c in l for c in (b"<", b">", b"&"))]
    esc = [l for l in lines if b"\\" in l]
    u2028 = [l for l in lines if b"\xe2\x80\xa8" in l or b"\xe2\x80\xa9" in l]
    cr = raw.count(b"\r")
    out.append("rows with non-ASCII or C0 bytes: %d" % len(non_ascii))
    out.append("rows containing < > &: %d" % len(html))
    out.append("rows containing any backslash escape: %d" % len(esc))
    out.append("rows containing U+2028/2029: %d" % len(u2028))
    out.append("CR bytes: %d; BOM: %s; blank lines: %d" % (cr, raw.startswith(b"\xef\xbb\xbf"), sum(1 for l in lines if not l)))
    # every line == our Restricted-JCS re-serialization of its parsed value
    mism = [l for l in lines if jcs(json.loads(l)).encode("utf-8") != l]
    out.append("lines whose bytes != Restricted-JCS(parse(line)) by our serializer: %d/%d" % (len(mism), len(lines)))
    # what a Go-default (HTML-escaping, ensure_ascii) serializer would produce on THIS file
    def go_default(v):
        s = json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return s.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    diff_go = [l for l in lines if go_default(json.loads(l)).encode("utf-8") != l]
    out.append("lines that an HTML-escaping/ASCII-escaping serializer would change: %d (=> the 'NO HTML-escaping' rule is not exercised by the canonical file)" % len(diff_go))
    # characters used in ids
    chars = collections.Counter(ch for l in lines for ch in json.loads(l)["id"])
    out.append("distinct id characters: %s" % "".join(sorted(chars)))
    # our serializer on adversarial strings (sanity: RFC 8785 behaviour)
    probes = {"html": "a<b>&c", "nonascii": "é中\U0001F600", "u2028": "x y", "quote_bs": 'q"\\'}
    for k, s in probes.items():
        out.append("jcs probe %-9s -> %s" % (k, jcs({"id": s})))
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
