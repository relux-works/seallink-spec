#!/usr/bin/env python3
"""Instance-level check of the D27-FIX-08 / D27-FIX-04.1 schema claims (independent of tools/).

  * journal_cas_fence `anyOf(append_kind | use_closure_helper == true)` + required append_body;
  * MultiStepJournalStep.expect_root_log_id (Hex64) inside the closed step schema;
  * ActionProfileOverride.arg_types (closed enum map) ;
  * inventory of how the pinned vectors use these fields.

Validates mutated copies of real pinned S3 cases against
runner-contract.schema.json#/$defs/SecurityCase with a `referencing` registry built only from the
17 normative schema files.  Prints RESULT: CONFIRMED if every claim behaves as documented,
RESULT: REFUTED otherwise (and lists the deviating probes).
"""
from __future__ import annotations

import copy
import glob
import json
import os

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-b")
files = sorted(glob.glob(os.path.join(WT, "schemas/*.schema.json"))) + sorted(
    glob.glob(os.path.join(WT, "conformance/schemas/*.schema.json"))
)
docs = [json.load(open(f)) for f in files]
reg = Registry()
for d in docs:
    reg = reg.with_resource(d["$id"], Resource.from_contents(d, default_specification=DRAFT202012))
rc_id = next(d["$id"] for d in docs if d["$id"].endswith("/schemas/runner-contract.schema.json"))
V = Draft202012Validator({"$ref": rc_id + "#/$defs/SecurityCase"}, registry=reg)


def ok(inst):
    return V.is_valid(inst)


S3 = json.load(open(os.path.join(WT, "vectors/security-conformance-03-grants-sessions-modules.json")))["cases"]
jcf = [c for c in S3 if c["runner"] == "journal_cas_fence"]
inv = {"append_kind_only": 0, "helper_true_only": 0, "helper_true_and_kind": 0, "helper_false_and_kind": 0, "neither": 0}
for c in jcf:
    i = c["inputs"]
    k = "append_kind" in i
    h = i.get("use_closure_helper")
    if k and h is True:
        inv["helper_true_and_kind"] += 1
    elif k and h is False:
        inv["helper_false_and_kind"] += 1
    elif k:
        inv["append_kind_only"] += 1
    elif h is True:
        inv["helper_true_only"] += 1
    else:
        inv["neither"] += 1
print("journal_cas_fence cases in S3:", len(jcf), json.dumps(inv))
print("all pinned journal_cas_fence cases schema-valid:", all(ok(c) for c in jcf))

base = next(c for c in jcf if "append_kind" in c["inputs"] and "use_closure_helper" not in c["inputs"])
probes = []


def probe(name, mutate, want):
    c = copy.deepcopy(base)
    mutate(c["inputs"])
    got = ok(c)
    probes.append((name, want, got))


probe("append_kind only (ordinary branch)", lambda i: None, True)
probe("neither append_kind nor use_closure_helper", lambda i: i.pop("append_kind"), False)
probe("use_closure_helper:false, no append_kind", lambda i: (i.pop("append_kind"), i.__setitem__("use_closure_helper", False)), False)
probe("use_closure_helper:true, no append_kind", lambda i: (i.pop("append_kind"), i.__setitem__("use_closure_helper", True)), True)
probe("use_closure_helper:true + append_kind (both branches)", lambda i: i.__setitem__("use_closure_helper", True), True)
probe("use_closure_helper:false + append_kind", lambda i: i.__setitem__("use_closure_helper", False), True)
probe("append_body missing", lambda i: i.pop("append_body"), False)
probe("append_body with arbitrary extra members (open object)", lambda i: i.__setitem__("append_body", {"zzz": 1}), True)
probe("unknown input member", lambda i: i.__setitem__("zzz", 1), False)

msj = next(c for c in S3 if c["id"] == "d27-sbug021-root-seq1-honest-reanchor-updates-lrh")
print("d27-sbug021 case schema-valid:", ok(msj))
lc_idx = next(n for n, s in enumerate(msj["inputs"]["steps"]) if "expect_root_log_id" in s)


def msj_probe(name, mutate, want):
    c = copy.deepcopy(msj)
    mutate(c["inputs"]["steps"])
    probes.append((name, want, ok(c)))


msj_probe("expect_root_log_id valid Hex64", lambda st: None, True)
msj_probe("expect_root_log_id uppercase hex", lambda st: st[lc_idx].__setitem__("expect_root_log_id", st[lc_idx]["expect_root_log_id"].upper()), False)
msj_probe("expect_root_log_id 63 chars", lambda st: st[lc_idx].__setitem__("expect_root_log_id", st[lc_idx]["expect_root_log_id"][:63]), False)
msj_probe("expect_root_log_id integer", lambda st: st[lc_idx].__setitem__("expect_root_log_id", 5), False)
msj_probe("misspelled expect_root_logid (closed step)", lambda st: st[lc_idx].__setitem__("expect_root_logid", "0" * 64), False)
# allowed (schema-wise) on a non-log_checkpoint step kind -> semantics undefined in RUNNERS.md
other_kind = next((n for n, s in enumerate(msj["inputs"]["steps"]) if s["kind"] != "log_checkpoint"), None)
if other_kind is not None:
    msj_probe("expect_root_log_id on non-log_checkpoint step (schema-permitted)", lambda st: st[other_kind].__setitem__("expect_root_log_id", "0" * 64), True)

sb = next(c for c in S3 if c["id"] == "d27-sbug001-uint53-eq-prefix-narrowing-refuse")
print("d27-sbug001 refuse case schema-valid:", ok(sb))


def ap_probe(name, at, want):
    c = copy.deepcopy(sb)
    prof = c["inputs"]["executor_cfg"]["action_profiles"]["org.example/paged-read"]
    if at is None:
        prof.pop("arg_types")
    else:
        prof["arg_types"] = at
    probes.append((name, want, ok(c)))


ap_probe("arg_types omitted (optional)", None, True)
ap_probe("arg_types value 'boolean' (not in enum)", {"folder": "string", "page": "boolean"}, False)
ap_probe("arg_types value 'uint64_str' (not in enum)", {"folder": "string", "page": "uint64_str"}, False)
ap_probe("arg_types names arg absent from args_schema (not checked)", {"folder": "string", "page": "uint53", "ghost": "string"}, True)
ap_probe("arg_types contradicts args_schema (page integer declared 'string', not checked)", {"folder": "string", "page": "string"}, True)

bad = [p for p in probes if p[1] != p[2]]
for name, want, got in probes:
    print(f"  {'OK ' if want == got else 'DEV'} {name:75s} want_valid={want!s:5s} got_valid={got}")
print("RESULT: CONFIRMED" if not bad else "RESULT: REFUTED")
