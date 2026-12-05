#!/usr/bin/env python3
"""PoC A-04: RUNNERS.md §4 per-runner Required/Optional input columns are out of sync with the vectors
and with the closed runner-contract schema.

 (1) input keys used by vectors that are documented neither in the runner's §4 Required/Optional columns
     nor in the §2 global default table (counts + examples), and the cases whose expected outcome
     depends on such a key;
 (2) keys RUNNERS §4 documents for a runner that the closed per-runner `inputs` schema REJECTS
     (additionalProperties:false), proven by validating a minimal mutated real case;
 (3) Required keys missing from cases.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import collections
import copy
import json
import os
import re
import sys

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


def parse_md():
    lines = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
    glob = set()
    in2 = False
    for ln in lines:
        if ln.startswith("## 2."):
            in2 = True
            continue
        if ln.startswith("### 2.0"):
            in2 = False
        if in2 and ln.startswith("| ") and not ln.startswith("| ---") and not ln.startswith("| Parameter"):
            cols = [c.strip() for c in ln.strip().strip("|").split(" | ")]
            glob |= set(re.findall(r"`([a-z_.]+)`", cols[1]))
    rows = {}
    in4 = False
    for ln in lines:
        if ln.startswith("## 4."):
            in4 = True
            continue
        if ln.startswith("## 5."):
            break
        if not in4 or not ln.startswith("| `"):
            continue
        cols = [c.strip() for c in ln.strip().strip("|").split(" | ")]
        name = re.findall(r"`([^`]+)`", cols[0])[0]
        req = set(re.findall(r"`([^`]+)`", cols[2]))
        opt = set(re.findall(r"`([^`]+)`", cols[3]))
        rows[name] = (req, opt, cols[2])
    return glob, rows


def registry():
    res = []
    paths = [os.path.join("schemas", f) for f in sorted(os.listdir("schemas")) if f.endswith(".schema.json")]
    paths.append("conformance/schemas/chainview.schema.json")
    for p in paths:
        s = json.load(open(p, encoding="utf-8"))
        res.append((s["$id"], Resource.from_contents(s)))
    return Registry().with_resources(res)


def main():
    try:
        glob, md = parse_md()
        sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))
        mat = json.load(open("vectors/refusal-coverage-matrix.json", encoding="utf-8"))
        reg = registry()
        rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))
        VC = Draft202012Validator({"$ref": rc["$id"] + "#/$defs/SecurityCase"}, registry=reg)
    except Exception as ex:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (ex,))
        return 2
    print("§2 global override keys parsed: %d" % len(glob))
    undoc = collections.defaultdict(lambda: collections.defaultdict(list))
    missing_req = collections.defaultdict(list)
    for suite, doc in (("security", sec), ("matrix", mat)):
        for c in doc["cases"]:
            r = c["runner"]
            req, opt, reqcol = md[r]
            documented = req | opt
            for k in c["inputs"]:
                if k not in documented and k not in glob:
                    undoc[(suite, r)][k].append((c.get("id") or c.get("code"), c.get("expected_verdict", "REFUSE"), c.get("expected_refusal")))
            if "*(" not in reqcol:
                for k in req:
                    if k not in c["inputs"]:
                        missing_req[(suite, r, k)].append((c.get("id") or c.get("code"), c.get("expected_verdict", "REFUSE"), c.get("expected_refusal")))
    total_uses = sum(len(v) for d in undoc.values() for v in d.values())
    keys = sorted({k for d in undoc.values() for k in d})
    print("(1) undocumented input keys (not in §4 columns, not in §2 table): %d distinct keys, %d (suite,runner) pairs, %d key-uses" % (len(keys), len(undoc), total_uses))
    for (suite, r), d in sorted(undoc.items()):
        for k, uses in sorted(d.items()):
            print("    %-8s %-16s %-22s x%d  e.g. %s" % (suite, r, k, len(uses), uses[0]))
    # outcome-determinative examples (RUNNERS documents a *different* key for the same concept)
    det = {
        ("security", "statement", "expected_host_id"): "RUNNERS §4.2 / SPEC-03:196 name the input `local_host_id`; root-cancel needs subject.host_id == local_host_id",
        ("security", "auth_challenge", "account_upgraded"): "RUNNERS §4.3 documents `upgraded_accounts` only",
        ("security", "bearer_session", "raw_body_hex"): "RUNNERS §4.6 documents `raw_payload_bytes`/`raw_payload_hex` (rejected by the closed schema, see (2))",
        ("security", "origin_status", "origin_bundles_by_oid"): "not documented for origin_status (only §2.2 Bundle)",
        ("security", "assent", "origin_bundles_by_oid"): "not documented for assent",
        ("security", "credential", "origin_bundles_by_oid"): "not documented for credential",
    }
    print("    outcome-relevant uses (the expected verdict/refusal is produced by the check the key drives):")
    det_rows = 0
    only = {("security", "bearer_session", "raw_body_hex"): "raw-body-digest"}  # other 2 uses refuse earlier (QUOTA_EXCEEDED)
    for (s, r, k), why in det.items():
        for u in undoc.get((s, r), {}).get(k, []):
            if (s, r, k) in only and only[(s, r, k)] not in u[0]:
                continue
            det_rows += 1
            print("      %s.%s %s -> %s/%s   [%s]" % (r, k, u[0], u[1], u[2], why))
    # (2) documented keys rejected by the closed schema: mutate a real case of that runner
    probes = [("auth_upgrade", "allowed_fido2_origins", []), ("bearer_session", "raw_payload_hex", "00"),
              ("bearer_session", "raw_payload_bytes", "00"), ("federation", "local_executor", {"name": "id/x"}),
              ("log_checkpoint", "expect_pos", 1), ("log_checkpoint", "restart_before", True),
              ("multi_step_journal", "quota_key", ["a", "b", "c", "d"]), ("multi_step_journal", "account_upgraded", True),
              ("name_resolve", "reg_key", "x"), ("name_resolve", "anchoring_txid_active", True),
              ("notary_act", "risk_class", 2)]
    by_runner = {}
    for c in sec["cases"]:
        by_runner.setdefault(c["runner"], c)
    rejected = []
    for r, k, v in probes:
        req, opt, _ = md[r]
        assert k in (req | opt), (r, k)
        c = copy.deepcopy(by_runner[r])
        assert VC.is_valid(c), r
        c["inputs"][k] = v
        errs = list(VC.iter_errors(c))
        ok = any("Additional properties" in e.message or "unexpected" in e.message for e in errs)
        print("(2) %-18s documented key %-22s -> %s" % (r, k, "REJECTED by closed schema" if ok else "accepted"))
        if ok:
            rejected.append((r, k))
    # (3)
    for (s, r, k), uses in sorted(missing_req.items()):
        print("(3) %s %s Required key `%s` missing in %d case(s): %s" % (s, r, k, len(uses), uses))
    if keys and det_rows >= 10 and len(rejected) >= 8:
        print("RESULT: CONFIRMED %d undocumented input keys (%d uses) incl. %d outcome-relevant case uses; %d RUNNERS-documented keys are rejected by the closed schema"
              % (len(keys), total_uses, det_rows, len(rejected)))
        return 0
    print("RESULT: NOT-CONFIRMED RUNNERS §4 columns, vectors and schema agree")
    return 1


if __name__ == "__main__":
    sys.exit(main())
