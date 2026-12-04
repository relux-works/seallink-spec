#!/usr/bin/env python3
"""poc_chainview_negative_fixture_code_split.py - the 17 negative ChainView-ABI fixtures carry three mutually
contradictory refusal codes: the vector file, the canonical NDJSON (rc1 dual-implementation gate) and the prose.

  vector   vectors/constraints-and-schemas.json negative_chainview_schema_fixtures[*].expected_refusal == "WIRE_MEMBER"
  NDJSON   tools/speclint.py emits refusal_code = "CHAIN_UNHEALTHY" for every one of them (hard-coded constant) and never
           compares the fixture's expected_refusal (unlike the sibling negative_schema_fixtures loop, which does)
  prose    SPEC-02 §2.2 maps omitted fields to field-specific codes: health fields -> CHAIN_UNHEALTHY (:63),
           clock fields -> CHAIN_CLOCK_ERROR (:64), missing bracket -> CHAIN_OBSERVATION_VOID (:66)
RUNNERS.md §7.1 defines `refusal_code` as the "exact observed registered refusal code" and §7.3/:300 requires Go and Rust
to reproduce Python's NDJSON digest byte-for-byte; RUNNERS.md never mentions negative_chainview_schema_fixtures.

Usage: python3 -B poc_chainview_negative_fixture_code_split.py [--repo PATH] [--ndjson PATH]
  --ndjson: an NDJSON file produced by `tools/speclint.py --require-jsonschema --emit-ndjson PATH` on the tag (run it in a
            private clone); if given, its rows for these fixtures are checked too.
Offline, read-only. Last line CONFIRMED (exit 0) / NOT REPRODUCED (exit 1).
"""
import argparse
import collections
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gate_harness as gh  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    ap.add_argument("--ndjson")
    a = ap.parse_args()
    repo = gh.find_repo(["--repo", a.repo] if a.repo else [])
    doc = json.load(open(os.path.join(repo, "vectors", "constraints-and-schemas.json"), encoding="utf-8"))
    fx = doc.get("negative_chainview_schema_fixtures", [])
    exp = collections.Counter(f.get("expected_refusal") for f in fx)
    print("vectors/constraints-and-schemas.json negative_chainview_schema_fixtures: %d fixtures, expected_refusal = %s" % (len(fx), dict(exp)))

    lint = open(os.path.join(repo, "tools", "speclint.py"), encoding="utf-8").read().splitlines()
    loop = next(i for i, s in enumerate(lint) if 'vdoc.get("negative_chainview_schema_fixtures"' in s)
    body = lint[loop:loop + 8]
    emit = next(loop + j for j, s in enumerate(body) if "_emit_ndjson_row" in s)
    const = re.search(r'"(CHAIN_[A-Z_]+)" if ok_ncv', lint[emit])
    compares = any("expected_refusal" in s for s in body)
    sib = max(i for i, s in enumerate(lint[:loop]) if 'neg["expected_refusal"]' in s)
    print("tools/speclint.py:%d  %s" % (emit + 1, lint[emit].strip()[:170]))
    print("   -> constant refusal_code %r for every fixture; loop %d-%d compares expected_refusal: %s (sibling negative_schema_fixtures loop does, line %d)" % (
        const.group(1) if const else None, loop + 1, loop + 8, compares, sib + 1))

    spec = open(os.path.join(repo, "spec", "SPEC-02-ledger-and-names.md"), encoding="utf-8").read().splitlines()
    def find(pat):
        return next(i + 1 for i, s in enumerate(spec) if pat in s)
    l63 = find("ALL four fields are REQUIRED (omitted or non-conforming type fails closed `CHAIN_UNHEALTHY`)")
    l64 = find("are ALL REQUIRED (`CHAIN_CLOCK_ERROR` if omitted)")
    l66 = find("Missing bracket, `consistent != true`")
    prose = {"chainview-missing-txindex": ("CHAIN_UNHEALTHY", l63), "chainview-missing-in-ibd": ("CHAIN_UNHEALTHY", l63),
             "chainview-missing-node-reachable": ("CHAIN_UNHEALTHY", l63), "chainview-missing-best-header-height": ("CHAIN_UNHEALTHY", l63),
             "chainview-missing-clock-watermark": ("CHAIN_CLOCK_ERROR", l64), "chainview-missing-observation-bracket": ("CHAIN_OBSERVATION_VOID", l66)}
    runners = open(os.path.join(repo, "vectors", "RUNNERS.md"), encoding="utf-8").read()
    print("RUNNERS.md mentions negative_chainview_schema_fixtures: %s" % ("negative_chainview_schema_fixtures" in runners))

    rows = {}
    if a.ndjson:
        raw = open(a.ndjson, "rb").read()
        print("NDJSON %s: %d rows, sha256=%s" % (a.ndjson, raw.count(b"\n"), hashlib.sha256(raw).hexdigest()))
        for line in raw.decode("utf-8").splitlines():
            r = json.loads(line)
            if r["id"].startswith("negative_chainview_schema_fixtures#"):
                rows[r["id"].split("#", 1)[1]] = r

    print("\n%-44s %-12s %-16s %-24s" % ("fixture", "vector", "NDJSON", "SPEC-02 prose"))
    split = 0
    for f in fx:
        p = prose.get(f["id"])
        nd = rows.get(f["id"], {}).get("refusal_code", "(%s)" % (const.group(1) if const else "?"))
        codes = {f["expected_refusal"], nd.strip("()")} | ({p[0]} if p else set())
        split += len(codes) > 1
        print("%-44s %-12s %-16s %-24s" % (f["id"], f["expected_refusal"], nd, ("%s (:%d)" % p) if p else "-"))
    ok = (len(fx) >= 17 and set(exp) == {"WIRE_MEMBER"} and const is not None and const.group(1) != "WIRE_MEMBER" and not compares
          and (not rows or all(r["refusal_code"] != "WIRE_MEMBER" for r in rows.values())))
    if ok:
        print("CONFIRMED: all %d negative ChainView-ABI fixtures declare WIRE_MEMBER, the canonical NDJSON emits %s for every one "
              "(never checking the declared code), and SPEC-02 assigns field-specific codes to %d of them" % (len(fx), const.group(1), len(prose)))
        return 0
    print("NOT REPRODUCED: vector / NDJSON / prose codes agree")
    return 1


if __name__ == "__main__":
    sys.exit(main())
