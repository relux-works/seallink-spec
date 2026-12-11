#!/usr/bin/env python3
"""Schema closure / $ref / metaschema audit of the 17 normative Draft 2020-12 schemas (independent of tools/).

Checks
  1. every schema validates against the Draft 2020-12 metaschema (jsonschema 4.23 check_schema);
  2. every `$ref` (local and cross-file, relative or absolute `$id`) resolves via a `referencing`
     Registry built ONLY from the 17 files' own `$id`s;
  3. closure: classifies EVERY subschema whose `type` admits "object":
        closed        additionalProperties:false or unevaluatedProperties:false
        typed-map     additionalProperties:<schema> / patternProperties (user-keyed map: keys free by design)
        composite     no own closure but every oneOf/anyOf/allOf/$ref branch is closed/typed-map
        OPEN          anything else (bare {"type":"object"}, properties without closure, ...)
     plus schema nodes WITHOUT `type` that declare `properties` and are not closed (fragments).
Outputs a JSON report next to this script (schema_closure_report.json) and a text summary.
"""
from __future__ import annotations

import glob
import json
import os
import sys

import jsonschema
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-b")
OUT = os.path.dirname(os.path.abspath(__file__))

files = sorted(glob.glob(os.path.join(WT, "schemas/*.schema.json"))) + sorted(
    glob.glob(os.path.join(WT, "conformance/schemas/*.schema.json"))
)
docs = {f: json.load(open(f)) for f in files}

# 1. metaschema
meta_fail = {}
for f, d in docs.items():
    try:
        Draft202012Validator.check_schema(d)
    except jsonschema.exceptions.SchemaError as e:  # noqa: PERF203
        meta_fail[os.path.relpath(f, WT)] = str(e)[:300]

# 2. registry & $ref resolution
reg = Registry()
for f, d in docs.items():
    reg = reg.with_resource(d["$id"], Resource.from_contents(d, default_specification=DRAFT202012))

SCHEMA_MAP_KW = ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas")
SCHEMA_ARR_KW = ("allOf", "anyOf", "oneOf", "prefixItems")
SCHEMA_ONE_KW = ("items", "additionalProperties", "unevaluatedProperties", "unevaluatedItems", "propertyNames",
                 "contains", "not", "if", "then", "else", "contentSchema")


def walk(node, ptr, base):
    """Yield (ptr, node, base_uri) for every schema object position."""
    if not isinstance(node, dict):
        return
    if isinstance(node.get("$id"), str) and ptr != "":
        base = node["$id"]
    yield ptr, node, base
    for kw in SCHEMA_MAP_KW:
        if isinstance(node.get(kw), dict):
            for k, sub in node[kw].items():
                yield from walk(sub, f"{ptr}/{kw}/{k.replace('~', '~0').replace('/', '~1')}", base)
    for kw in SCHEMA_ARR_KW:
        if isinstance(node.get(kw), list):
            for i, sub in enumerate(node[kw]):
                yield from walk(sub, f"{ptr}/{kw}/{i}", base)
    for kw in SCHEMA_ONE_KW:
        if isinstance(node.get(kw), dict):
            yield from walk(node[kw], f"{ptr}/{kw}", base)


ref_total = 0
ref_fail = []
nodes = []
for f, d in docs.items():
    rel = os.path.relpath(f, WT)
    for ptr, node, base in walk(d, "", d["$id"]):
        nodes.append((rel, ptr, node, base))
        if isinstance(node.get("$ref"), str):
            ref_total += 1
            try:
                reg.resolver(base_uri=base).lookup(node["$ref"])
            except Exception as e:  # noqa: BLE001
                ref_fail.append((rel, ptr, node["$ref"], type(e).__name__))


def resolve(node, base):
    r = reg.resolver(base_uri=base).lookup(node["$ref"])
    return r.contents, r.resolver._base_uri if hasattr(r.resolver, "_base_uri") else base


def admits_object(node):
    t = node.get("type")
    return t == "object" or (isinstance(t, list) and "object" in t)


def classify(node, base, depth=0):
    if depth > 20:
        return "OPEN"
    if node is True or node == {}:
        return "OPEN"
    if not isinstance(node, dict):
        return "n/a"
    if node.get("additionalProperties") is False or node.get("unevaluatedProperties") is False:
        return "closed"
    if isinstance(node.get("additionalProperties"), dict) or isinstance(node.get("patternProperties"), dict):
        return "typed-map"
    branches = []
    if isinstance(node.get("$ref"), str):
        try:
            sub, b2 = resolve(node, base)
            branches.append((sub, b2))
        except Exception:  # noqa: BLE001
            return "OPEN"
    for kw in ("oneOf", "anyOf", "allOf"):
        for sub in node.get(kw, []) or []:
            branches.append((sub, base))
    if branches:
        cls = []
        for sub, b in branches:
            if isinstance(sub, dict) and not admits_object(sub) and "type" in sub:
                cls.append("non-object")  # e.g. {"type":"null"} / string branch: cannot accept an object
                continue
            cls.append(classify(sub, b, depth + 1))
        obj_cls = [c for c in cls if c != "non-object"]
        if node.get("allOf") and any(c in ("closed", "typed-map", "composite") for c in obj_cls):
            return "composite"
        if obj_cls and all(c in ("closed", "typed-map", "composite") for c in obj_cls):
            return "composite"
    return "OPEN"


report = {"files": [os.path.relpath(f, WT) for f in files], "metaschema_failures": meta_fail,
          "ref_total": ref_total, "ref_failures": ref_fail, "object_nodes": {}, "open_object_nodes": [],
          "open_property_fragments": []}
counts = {}
for rel, ptr, node, base in nodes:
    if admits_object(node):
        c = classify(node, base)
        counts[c] = counts.get(c, 0) + 1
        if c == "OPEN":
            report["open_object_nodes"].append({"file": rel, "ptr": ptr, "node": json.dumps(node)[:200]})
    elif "properties" in node and not admits_object(node):
        if node.get("additionalProperties") is not False and node.get("unevaluatedProperties") is not False:
            report["open_property_fragments"].append({"file": rel, "ptr": ptr, "keys": sorted(node.keys())[:12]})
report["object_nodes"] = counts
json.dump(report, open(os.path.join(OUT, "schema_closure_report.json"), "w"), indent=1, sort_keys=True)

print(f"schemas: {len(files)}  metaschema failures: {len(meta_fail)}  $ref total: {ref_total}  $ref failures: {len(ref_fail)}")
print("object-admitting subschemas by class:", json.dumps(counts, sort_keys=True))
print(f"OPEN object subschemas: {len(report['open_object_nodes'])}")
for o in report["open_object_nodes"]:
    print("   OPEN", o["file"], o["ptr"], o["node"][:140])
print(f"property fragments without type (applicator-level, informational): {len(report['open_property_fragments'])}")
for rf in ref_fail:
    print("   REF-FAIL", rf)
if meta_fail:
    print("   META-FAIL", meta_fail)
