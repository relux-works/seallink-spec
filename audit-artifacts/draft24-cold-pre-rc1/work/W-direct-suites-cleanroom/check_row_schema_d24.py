#!/usr/bin/env python3
"""Slice W task 3 extra: validate every canonical NDJSON row (lead artifact, compare-only) against
runner-contract CanonicalNdjsonRow and the RUNNERS §7.1 invariants; check row framing is Restricted JCS + LF."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import wcl_wire as W
v = W.validator_for("schemas/runner-contract.schema.json#/$defs/CanonicalNdjsonRow")
raw = open("audit-artifacts/draft24-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson", "rb").read()
lines = raw.split(b"\n")
assert lines[-1] == b"", "file must end with LF"
rows = lines[:-1]
bad_schema = bad_jcs = bad_inv = 0
direct = {"constraints-and-schemas.json", "ledger-scripts-and-opreturn.json", "wire-jcs-and-hashes.json"}
for b in rows:
    r = json.loads(b)
    if not v.is_valid(r): bad_schema += 1
    if W.jcs_bytes(r) != b: bad_jcs += 1
    rc, vd = r["refusal_code"], r["verdict"]
    if (vd == "REFUSE") != (rc != ""): bad_inv += 1
    if r["suite"] in direct and vd not in ("PASS", "FAIL", "REFUSE"): bad_inv += 1
    if r["suite"] not in direct and vd in ("PASS", "FAIL"): bad_inv += 1
print("rows=%d schema_invalid=%d non_JCS=%d invariant_violations=%d CR=%d" % (len(rows), bad_schema, bad_jcs, bad_inv, raw.count(b"\r")))
sys.exit(0 if not (bad_schema or bad_jcs or bad_inv) else 1)
