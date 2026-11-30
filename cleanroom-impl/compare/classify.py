#!/usr/bin/env python3
"""Classify cross-implementation disagreements on mutated security cases.

Usage: classify.py <dir-with-dumps> <roots-dir> <out.json>
Expects <dir>/go-<op>.jsonl and <dir>/rust-<op>.jsonl for op in OPS, and
<roots-dir>/<op>/mutation-sites.json (from mutate.py).

Harness-level expectation-failure labels (Go: STEP_MISMATCH / POSTCONDITION /
EXPECTATION_FAILED; Rust: HARNESS_ERROR) are normalised to MISMATCH: for multi-step and
post-condition runners both mean "a sub-step no longer meets its recorded expectation".
A disagreement is VERDICT-level when exactly one side admits (or exactly one side reports
MISMATCH), otherwise CODE-level (both refuse with different codes).
"""
import json, sys
OPS = ["sig", "hplus", "hminus", "tplus", "tminus", "dropopt"]
H = {"STEP_MISMATCH", "POSTCONDITION", "EXPECTATION_FAILED", "HARNESS_ERROR"}

def norm(v, r):
    if (r or "") in H or v == "EXPECTATION_FAILED":
        return ("MISMATCH", "")
    return (v, r or "")

def main():
    d, roots, out = sys.argv[1], sys.argv[2], sys.argv[3]
    res, table = [], []
    for op in OPS:
        a = {json.loads(l)["id"]: json.loads(l) for l in open(f"{d}/go-{op}.jsonl")}
        b = {json.loads(l)["id"]: json.loads(l) for l in open(f"{d}/rust-{op}.jsonl")}
        sites = json.load(open(f"{roots}/{op}/mutation-sites.json"))
        mutated = [k for k in a if sites.get(k)]
        raw = norm_n = v_n = 0
        for k in mutated:
            x, y = a[k], b[k]
            if (x["verdict"], x.get("refusal") or "") != (y["verdict"], y.get("refusal") or ""):
                raw += 1
            ga, rb = norm(x["verdict"], x.get("refusal")), norm(y["verdict"], y.get("refusal"))
            if ga == rb:
                continue
            adm = lambda o: o[0].startswith("ADMIT")
            kind = "VERDICT" if adm(ga) != adm(rb) or (ga[0] == "MISMATCH") != (rb[0] == "MISMATCH") else "CODE"
            norm_n += 1; v_n += kind == "VERDICT"
            res.append(dict(op=op, runner=x["group"], id=k, go=ga, rust=rb, site=sites.get(k), kind=kind))
        table.append(dict(op=op, mutated=len(mutated), raw_disagree=raw, disagree=norm_n, verdict=v_n, code=norm_n - v_n))
    json.dump(dict(table=table, disagreements=res), open(out, "w"), indent=1)
    for t in table:
        print(t)

if __name__ == "__main__":
    main()
