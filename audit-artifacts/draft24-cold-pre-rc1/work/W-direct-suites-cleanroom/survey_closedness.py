#!/usr/bin/env python3
"""Slice W task 2c: closedness census of every object subschema in the 15 schemas + 2 conformance schemas.

Classification of each object-describing subschema (a dict with "properties", or type == "object"):
  closed        additionalProperties: false  or  unevaluatedProperties: false
  typed-map     additionalProperties: <schema>  (values typed; keys constrained iff propertyNames present)
  open          properties present but neither keyword (default additionalProperties: true)
  bare-object   {"type": "object"} with no properties / additionalProperties / propertyNames
Subschemas that are branches of a oneOf/anyOf/allOf whose parent is closed, or 'if' / 'not' / 'dependentSchemas'
fragments, are reported separately (they never admit instances on their own).
Output: survey_closedness.json + stdout table of every non-closed object.
"""
import glob
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
FRAGMENT_KEYS = {"if", "then", "else", "not", "contains", "propertyNames", "dependentSchemas"}


def classify(node):
    ap = node.get("additionalProperties", None)
    up = node.get("unevaluatedProperties", None)
    if ap is False or up is False:
        return "closed"
    if isinstance(ap, dict) and ap != {}:
        return "typed-map" + ("+keys" if "propertyNames" in node or "patternProperties" in node else "")
    if "properties" in node:
        return "open"
    if node.get("type") == "object":
        if any(k in node for k in ("oneOf", "anyOf", "allOf", "$ref")):
            return "composed"
        return "bare-object"
    return None


def walk(node, ptr, out, in_fragment=False):
    if isinstance(node, dict):
        c = classify(node)
        if c is not None:
            out.append((ptr, c, in_fragment, sorted(node.get("properties", {}).keys())[:12], node.get("description", "")[:140]))
        for k, v in node.items():
            walk(v, ptr + "/" + k, out, in_fragment or k in FRAGMENT_KEYS)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, ptr + "/" + str(i), out, in_fragment)


def main():
    files = sorted(glob.glob("schemas/*.schema.json")) + sorted(glob.glob("conformance/schemas/*.schema.json"))
    res = {}
    tot = {}
    for f in files:
        s = json.load(open(f, encoding="utf-8"))
        out = []
        walk(s, "#", out)
        res[f] = out
        for _, c, frag, _, _ in out:
            key = c + (" (fragment)" if frag else "")
            tot[key] = tot.get(key, 0) + 1
    json.dump(res, open(os.path.join(HERE, "survey_closedness.json"), "w"), indent=1)
    print("totals:", json.dumps(tot, sort_keys=True))
    for f, out in res.items():
        nc = [o for o in out if not o[1].startswith("closed") and not o[2]]
        ndefs = sum(1 for o in out if o[0].count("/") == 2 and o[0].startswith("#/$defs/"))
        print("== %s: %d object subschemas, %d top-level $defs objects, %d non-closed (non-fragment)" % (f, len(out), ndefs, len(nc)))
        for ptr, c, frag, props, desc in nc:
            print("   %-12s %-110s props=%s" % (c, ptr[:110], props[:8]))


if __name__ == "__main__":
    main()
