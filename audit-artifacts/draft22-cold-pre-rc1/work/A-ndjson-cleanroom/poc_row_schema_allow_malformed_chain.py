#!/usr/bin/env python3
"""PoC A-03: draft.22 added an optional `allow_malformed_chain` property to the closed CanonicalNdjsonRow schema.
RUNNERS §7.1/§7.3 define exactly 5 row members and never mention it; the canonical file never emits it.  A runner that
copies the case-level flag (RUNNERS §2.3: 'Optional boolean on SecurityCase and MatrixCase') into its rows produces
schema-valid rows whose bytes (and the file sha256) differ from the canonical NDJSON.

Runs from the repo root, offline, deterministic (jsonschema 4.23 Draft 2020-12, $refs resolved from schemas/).
Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import glob
import gzip
import hashlib
import json
import os
import subprocess
import sys

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    res = []
    for p in sorted(glob.glob("schemas/*.schema.json")) + sorted(glob.glob("conformance/schemas/*.schema.json")):
        s = json.load(open(p, encoding="utf-8"))
        res.append((s["$id"], Resource.from_contents(s)))
    reg = Registry().with_resources(res)
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))
    v = Draft202012Validator({"$ref": rc["$id"] + "#/$defs/CanonicalNdjsonRow"}, registry=reg)
    props = sorted(rc["$defs"]["CanonicalNdjsonRow"]["properties"])
    line = next(i for i, l in enumerate(open("schemas/runner-contract.schema.json", encoding="utf-8"), 1) if '"CanonicalNdjsonRow"' in l)
    d21 = subprocess.run(["git", "show", "v1.0.0-draft.21:schemas/runner-contract.schema.json"], capture_output=True, text=True)
    d21_props = sorted(json.loads(d21.stdout)["$defs"]["CanonicalNdjsonRow"]["properties"]) if d21.returncode == 0 else "n/a"
    runners = open("vectors/RUNNERS.md", encoding="utf-8").read()
    s71 = runners[runners.index("### 7.1"):runners.index("### 7.2")]
    s73 = runners[runners.index("### 7.3"):]
    print("schemas/runner-contract.schema.json:%d CanonicalNdjsonRow properties (draft.22): %s" % (line, props))
    print("same $def in v1.0.0-draft.21: %s" % d21_props)
    print("RUNNERS §7.1 mentions allow_malformed_chain: %s; §7.3 mentions it: %s" % ("allow_malformed_chain" in s71, "allow_malformed_chain" in s73))
    raw = gzip.open(os.path.join(HERE, "..", "lead", "runs", "canonical_full_seed1.ndjson.gz")).read()
    rows = [json.loads(l) for l in raw.decode().splitlines()]
    print("canonical rows carrying allow_malformed_chain: %d" % sum("allow_malformed_chain" in r for r in rows))
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))
    flagged = [c["id"] for c in sec["cases"] if "allow_malformed_chain" in c]
    print("security cases carrying allow_malformed_chain: %d (e.g. %s)" % (len(flagged), flagged[:2]))
    # variant runner: copies the case flag into the row (schema-valid)
    out, invalid = [], 0
    fl = set(flagged)
    for r in rows:
        r2 = dict(r)
        if r["suite"] == "security-conformance.json" and r["id"] in fl:
            r2["allow_malformed_chain"] = True
            if list(v.iter_errors(r2)):
                invalid += 1
        out.append(json.dumps(r2, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    data = "".join(out).encode()
    print("variant file: rows=%d schema-invalid rows=%d sha256=%s (canonical %s)" % (
        len(out), invalid, hashlib.sha256(data).hexdigest(), hashlib.sha256(raw).hexdigest()))
    extra_rejected = bool(list(v.iter_errors(dict(rows[0], extra=True))))
    if ("allow_malformed_chain" in props and "allow_malformed_chain" not in s71 and invalid == 0 and flagged
            and data != raw and extra_rejected):
        print("RESULT: CONFIRMED CanonicalNdjsonRow accepts an undocumented 6th member allow_malformed_chain (any other extra key is "
              "rejected); %d schema-valid rows of a flag-copying runner change the NDJSON sha256" % len(flagged))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
