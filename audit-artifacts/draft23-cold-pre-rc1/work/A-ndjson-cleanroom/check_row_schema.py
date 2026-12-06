#!/usr/bin/env python3
"""Slice A (draft.23 re-run of the draft.22 script): which RUNNERS §7.1 invariants does schemas/runner-contract.schema.json#/$defs/CanonicalNdjsonRow enforce?

* builds a `referencing` registry over schemas/*.schema.json + conformance/schemas/*.schema.json (by $id),
  validates with jsonschema 4.23 Draft202012Validator (format checking off, as for all SealLink schemas);
* validates all reference rows (gz) and the derived rows;
* checks the schema's registered-code enum == registry/refusal-codes.json and suite enum == RUNNERS §7.2;
* validates crafted rows, each violating exactly one §7.1 invariant (or probing an undefined extension),
  and prints SCHEMA-ENFORCED / PROSE-ONLY per invariant.
Usage (repo root): PY check_row_schema.py
"""
import glob
import gzip
import json
import os
import sys

import jsonschema
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

HERE = os.path.dirname(os.path.abspath(__file__))


def registry():
    res = []
    for p in sorted(glob.glob("schemas/*.schema.json")) + sorted(glob.glob("conformance/schemas/*.schema.json")):
        s = json.load(open(p, encoding="utf-8"))
        res.append((s["$id"], Resource.from_contents(s)))
    return Registry().with_resources(res)


def main():
    reg = registry()
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))
    row_schema = {"$schema": "https://json-schema.org/draft/2020-12/schema",
                  "$ref": rc["$id"] + "#/$defs/CanonicalNdjsonRow"}
    Draft202012Validator.check_schema(rc)
    v = Draft202012Validator(row_schema, registry=reg)
    out = ["jsonschema %s" % __import__("importlib.metadata").metadata.version("jsonschema")]

    # 1. registry parity
    defn = rc["$defs"]["CanonicalNdjsonRow"]
    reg_codes = sorted(c["code"] for c in json.load(open("registry/refusal-codes.json"))["codes"])
    enum_codes = sorted(x for x in defn["properties"]["refusal_code"]["enum"] if x)
    then_codes = sorted(defn["allOf"][0]["then"]["properties"]["refusal_code"]["enum"])
    out.append("registry codes=%d schema refusal_code enum (non-empty)=%d then-enum=%d; enum==registry: %s; then==registry: %s" % (
        len(reg_codes), len(enum_codes), len(then_codes), enum_codes == reg_codes, then_codes == reg_codes))
    out.append("schema suite enum == RUNNERS §7.2 list: %s" % (defn["properties"]["suite"]["enum"] == [
        "constraints-and-schemas.json", "ledger-scripts-and-opreturn.json", "refusal-coverage-matrix.json",
        "security-conformance.json", "trace-01-mail-offline-revoke.json", "trace-02-guardian-succession-assent.json",
        "trace-03-delegation-pool-single-use.json", "trace-04-agent-guardian-intake.json", "wire-jcs-and-hashes.json"]))
    out.append("schema properties: %s (RUNNERS §7.1 defines 5: id, ok, refusal_code, suite, verdict)" % sorted(defn["properties"]))

    # 2. reference + derived rows
    ref = gzip.open(os.path.join(HERE, "..", "lead", "runs", "canonical_full_seed1.ndjson.gz")).read().decode("utf-8")
    der = open(os.path.join(HERE, "derived.ndjson"), encoding="utf-8").read()
    for name, text in (("reference", ref), ("derived", der)):
        bad = [ln for ln in text.splitlines() if list(v.iter_errors(json.loads(ln)))]
        out.append("%s rows valid vs CanonicalNdjsonRow: %d/%d" % (name, text.count("\n") - len(bad), text.count("\n")))

    base = {"id": "predicate_matches#eq-str-ok", "ok": True, "refusal_code": "", "suite": "constraints-and-schemas.json", "verdict": "PASS"}

    def mk(**kw):
        r = dict(base)
        for k, val in kw.items():
            if val is KeyError:
                r.pop(k, None)
            else:
                r[k] = val
        return r

    sec = {"suite": "security-conformance.json", "id": "some-case"}
    probes = [
        # (invariant from §7.1, crafted row)
        ("REFUSE with unregistered code", mk(verdict="REFUSE", refusal_code="NOT_A_REAL_CODE", id="jcs_negative#x", suite="wire-jcs-and-hashes.json")),
        ("REFUSE with empty refusal_code", mk(verdict="REFUSE", refusal_code="", id="jcs_negative#x", suite="wire-jcs-and-hashes.json")),
        ("PASS with non-empty refusal_code", mk(refusal_code="WIRE_MEMBER")),
        ("ADMIT with non-empty refusal_code", mk(verdict="ADMIT", refusal_code="WIRE_MEMBER", **sec)),
        ("UNCERTAIN with non-empty refusal_code", mk(verdict="UNCERTAIN", refusal_code="JOURNAL_LOST", **sec)),
        ("refusal_code null", mk(refusal_code=None)),
        ("PASS in runner suite (security)", mk(verdict="PASS", **sec)),
        ("PASS in trace suite", mk(verdict="PASS", suite="trace-01-mail-offline-revoke.json", id="trace-01#step-1")),
        ("ADMIT_WARD in direct suite", mk(verdict="ADMIT_WARD")),
        ("UNCERTAIN in direct suite", mk(verdict="UNCERTAIN")),
        ("FAIL outside predicate_matches (same suite)", mk(verdict="FAIL", id="predicate_narrowing#x")),
        ("FAIL in another direct suite", mk(verdict="FAIL", suite="wire-jcs-and-hashes.json", id="predicate_matches#x")),
        ("FAIL in runner suite", mk(verdict="FAIL", **sec)),
        ("verdict not in enum (lowercase pass)", mk(verdict="pass")),
        ("unknown suite", mk(suite="bogus.json")),
        ("suite given as stem without .json", mk(suite="constraints-and-schemas")),
        ("extra key", mk(extra=1)),
        ("extra key allow_malformed_chain=true (schema-declared, NOT in §7.1)", mk(allow_malformed_chain=True, **sec, verdict="REFUSE", refusal_code="CHAIN_UNHEALTHY")),
        ("missing ok", mk(ok=KeyError)),
        ("ok as string", mk(ok="true")),
        ("id empty", mk(id="")),
        ("id length 257", mk(id="predicate_matches#" + "x" * 239)),
        ("id length 256 (boundary, legal)", mk(id="predicate_matches#" + "x" * 238)),
        ("id containing LF", mk(id="predicate_matches#a\nb")),
        ("id containing CR (not Restricted-JCS-representable)", mk(id="predicate_matches#a\rb")),
        ("id containing TAB (not Restricted-JCS-representable)", mk(id="predicate_matches#a\tb")),
        ("id containing NUL (not Restricted-JCS-representable)", mk(id="predicate_matches#a\x00b")),
        ("id/suite mismatch (trace id in security suite)", mk(id="trace-01#step-1", verdict="ADMIT", suite="security-conformance.json")),
        ("direct-suite id without '#'", mk(id="predicate_matches")),
        ("trace id not of form trace-0N#step-n", mk(id="step-1", verdict="ADMIT", suite="trace-01-mail-offline-revoke.json")),
        ("matrix row with ADMIT (matrix cases always REFUSE, RUNNERS:177)", mk(id="WIRE_MEMBER", verdict="ADMIT", suite="refusal-coverage-matrix.json")),
        ("ok:false row (legal shape; conformance failure)", mk(ok=False)),
    ]
    out.append("")
    out.append("%-75s %s" % ("crafted row (violated §7.1 invariant / probe)", "schema verdict"))
    enforced, prose_only = [], []
    for label, row in probes:
        errs = list(v.iter_errors(row))
        legal = label.endswith("legal)") or "legal shape" in label
        verdict = "rejected" if errs else "ACCEPTED"
        out.append("%-75s %s" % (label, verdict))
        if not legal:
            (enforced if errs else prose_only).append(label)
    out.append("")
    out.append("SCHEMA-ENFORCED (%d): %s" % (len(enforced), "; ".join(enforced)))
    out.append("PROSE-ONLY / NOT ENFORCED (%d): %s" % (len(prose_only), "; ".join(prose_only)))
    text = "\n".join(out) + "\n"
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
