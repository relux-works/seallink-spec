#!/usr/bin/env python3
"""Independent NDJSON audit: format (JCS, sorted keys, LF), closed verdict enum + refusal invariant,
suite/row ordering, and ok==true rows vs vector expectations for runner-dispatched suites.
Usage: check_ndjson_vs_vectors_d27.py <repo> <ndjson>"""
import json, sys, os, collections
repo, path = sys.argv[1], sys.argv[2]
codes = {c["code"] for c in json.load(open(os.path.join(repo, "registry/refusal-codes.json")))["codes"]}
raw = open(path, "rb").read()
assert raw.endswith(b"\n")
lines = raw.split(b"\n")[:-1]
rows = []
problems = collections.Counter()
for ln in lines:
    o = json.loads(ln)
    canon = json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if canon != ln: problems["non_canonical_line"] += 1
    if set(o) != {"id", "ok", "refusal_code", "suite", "verdict"}: problems["bad_keys"] += 1
    v, rc = o["verdict"], o["refusal_code"]
    if v == "REFUSE":
        if rc not in codes: problems["refuse_without_registered_code"] += 1
    else:
        if rc != "": problems["nonrefuse_with_code"] += 1
    rows.append(o)
DIRECT = {"constraints-and-schemas.json", "ledger-scripts-and-opreturn.json", "wire-jcs-and-hashes.json"}
DISP = {"refusal-coverage-matrix.json", "security-conformance-01-wire-identity-origin.json",
        "security-conformance-02-logs-contracts-spv.json", "security-conformance-03-grants-sessions-modules.json"}
for o in rows:
    allowed = {"PASS", "FAIL", "REFUSE"} if o["suite"] in DIRECT else {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "UNCERTAIN", "REFUSE"}
    if o["verdict"] not in allowed: problems["verdict_outside_enum"] += 1
suites = [o["suite"] for o in rows]
order = []
for s in suites:
    if not order or order[-1] != s: order.append(s)
problems["suite_order_ok"] = int(order == sorted(set(suites)) and len(order) == 11)
# compare runner-dispatched rows to expectations
contradict = []
for s in sorted(DISP):
    doc = json.load(open(os.path.join(repo, "vectors", s)))
    cases = doc["cases"]
    srows = [o for o in rows if o["suite"] == s]
    if len(srows) != len(cases): problems[f"count_mismatch_{s}"] += 1
    for o, c in zip(srows, cases):
        cid = c["code"] if s == "refusal-coverage-matrix.json" else c["id"]
        if o["id"] != cid: problems["id_order_mismatch"] += 1
        if s == "refusal-coverage-matrix.json":
            ev, er = "REFUSE", c["code"]
            if "expected_verdict" in c: ev = c["expected_verdict"]
            if "expected_refusal" in c: er = c["expected_refusal"]
        else:
            ev = c.get("expected_verdict"); er = c.get("expected_refusal")
        er = er or ""
        if o["ok"] and (o["verdict"] != ev or o["refusal_code"] != er):
            contradict.append((s, cid, o["verdict"], o["refusal_code"], ev, er))
print(json.dumps({"rows": len(rows), "problems": dict(problems), "ok_false_rows": sum(1 for o in rows if not o["ok"]),
                  "contradictory_ok_true_runner_rows": contradict[:20], "n_contradictory": len(contradict),
                  "verdict_hist": collections.Counter(o["verdict"] for o in rows)}, indent=1, default=str))
