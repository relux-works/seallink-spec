#!/usr/bin/env python3
"""Task 3c: enumerate open schema placeholders reachable from
   runner-contract #/$defs/JournalSeed   and from every runner `inputs` subschema
   (SecurityCase / MatrixCase allOf[if runner==X].then.properties.inputs).

A reachable subschema is reported as
  TRUE_SCHEMA        : `true` or `{}` (accepts anything)
  BARE_OBJECT        : {"type":"object"} with no properties/patternProperties/additionalProperties/
                       unevaluatedProperties/$ref/allOf/anyOf/oneOf/if/propertyNames (accepts any object)
  OPEN_PROPERTIES    : has `properties` but neither additionalProperties:false nor unevaluatedProperties:false
                       and no closing composition sibling
  OPEN_MAP_ANY_VALUE : object with additionalProperties `true`/`{}`/absent and no properties (an open map)
  UNTYPED_ITEMS      : array whose `items` is absent/true/{} (any element)
$refs are followed across files via the registry (pure-python, no network).
Run from repo root. Prints a summary JSON and writes open_placeholders.json next to this script.
"""
import json
import os
from urllib.parse import urldefrag, urljoin

HERE = os.path.dirname(os.path.abspath(__file__))


def load_all():
    docs = {}
    paths = [os.path.join("schemas", f) for f in sorted(os.listdir("schemas")) if f.endswith(".schema.json")]
    paths.append("conformance/schemas/chainview.schema.json")
    for p in paths:
        s = json.load(open(p, encoding="utf-8"))
        docs[s["$id"]] = (p, s)
    return docs


def resolve_pointer(doc, frag):
    node = doc
    if not frag:
        return node
    for part in frag.lstrip("/").split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        node = node[int(part)] if isinstance(node, list) else node[part]
    return node


CLOSING = ("$ref", "allOf", "anyOf", "oneOf", "if")


def classify(node):
    if node is True or node == {}:
        return "TRUE_SCHEMA"
    if not isinstance(node, dict):
        return None
    t = node.get("type")
    is_obj = t == "object" or (isinstance(t, list) and "object" in t)
    if is_obj:
        has_props = "properties" in node
        ap = node.get("additionalProperties", None)
        up = node.get("unevaluatedProperties", None)
        closed = ap is False or up is False
        comp = any(k in node for k in CLOSING)
        if not has_props and "patternProperties" not in node and ap in (None, True, {}) and up in (None, True, {}) \
                and not comp and "propertyNames" not in node:
            return "BARE_OBJECT"
        if has_props and not closed and not comp:
            return "OPEN_PROPERTIES"
        if not has_props and ap in (True, {}) and not comp:
            return "OPEN_MAP_ANY_VALUE"
    if t == "array" or (isinstance(t, list) and "array" in t):
        it = node.get("items", None)
        if ("prefixItems" not in node) and (it is None or it is True or it == {}):
            return "UNTYPED_ITEMS"
    return None


def walk(docs, base_uri, node, loc, visited, out, path, depth=0):
    if depth > 60:
        return
    c = classify(node)
    if c:
        out.append({"kind": c, "at": loc, "via": path})
    if not isinstance(node, dict):
        return
    if "$ref" in node:
        target = urljoin(base_uri, node["$ref"])
        uri, frag = urldefrag(target)
        key = uri + "#" + frag
        if key not in visited:
            visited.add(key)
            p, doc = docs[uri]
            tnode = resolve_pointer(doc, frag)
            walk(docs, uri, tnode, "%s#%s" % (p, frag), visited, out, path + " -> $ref " + node["$ref"].split("/")[-1], depth + 1)
    for k in ("properties", "patternProperties", "$defs_never"):
        if k in node and isinstance(node[k], dict):
            for pk, pv in node[k].items():
                walk(docs, base_uri, pv, loc + "/%s/%s" % (k, pk), visited, out, path + "." + pk, depth + 1)
    for k in ("additionalProperties", "unevaluatedProperties", "items", "contains", "not", "if", "then", "else", "propertyNames"):
        if k in node and isinstance(node[k], (dict, bool)) and k != "propertyNames":
            if isinstance(node[k], dict):
                walk(docs, base_uri, node[k], loc + "/" + k, visited, out, path + "[" + k + "]", depth + 1)
            elif node[k] is True and k in ("items", "additionalProperties"):
                out.append({"kind": "TRUE_SCHEMA", "at": loc + "/" + k, "via": path + "[" + k + "]"})
    for k in ("allOf", "anyOf", "oneOf", "prefixItems"):
        if k in node and isinstance(node[k], list):
            for i, sub in enumerate(node[k]):
                walk(docs, base_uri, sub, loc + "/%s/%d" % (k, i), visited, out, path + "<%s%d>" % (k, i), depth + 1)


def main():
    docs = load_all()
    rc_id = [i for i, (p, _) in docs.items() if p.endswith("runner-contract.schema.json")][0]
    rc = docs[rc_id][1]
    result = {}
    # JournalSeed
    out = []
    walk(docs, rc_id, rc["$defs"]["JournalSeed"], "runner-contract#/$defs/JournalSeed", set(), out, "JournalSeed")
    result["JournalSeed"] = out
    # runner inputs
    for case_def in ("SecurityCase", "MatrixCase"):
        for i, br in enumerate(rc["$defs"][case_def]["allOf"]):
            r = br["if"]["properties"]["runner"]["const"]
            inp = br["then"]["properties"]["inputs"]
            out = []
            walk(docs, rc_id, inp, "runner-contract#/$defs/%s/allOf/%d/then/properties/inputs" % (case_def, i), set(), out, "%s.%s.inputs" % (case_def, r))
            result["%s:%s" % (case_def, r)] = out
    # summary
    summ = {}
    direct_top = {}
    for k, lst in result.items():
        kinds = {}
        for it in lst:
            kinds[it["kind"]] = kinds.get(it["kind"], 0) + 1
        summ[k] = kinds
        # direct (depth-1) input keys that are open placeholders
        if k != "JournalSeed":
            tops = sorted({it["via"].split(".inputs.", 1)[1] for it in lst
                           if ".inputs." in it["via"] and "." not in it["via"].split(".inputs.", 1)[1]
                           and "[" not in it["via"].split(".inputs.", 1)[1] and "->" not in it["via"].split(".inputs.", 1)[1]
                           and "<" not in it["via"].split(".inputs.", 1)[1]})
            if tops:
                direct_top[k] = tops
    uniq_locs = {}
    for k, lst in result.items():
        for it in lst:
            uniq_locs.setdefault(it["at"], it["kind"])
    report = {"per_entry_counts": summ, "unique_open_locations": len(uniq_locs),
              "unique_by_kind": {kk: sum(1 for v in uniq_locs.values() if v == kk) for kk in set(uniq_locs.values())},
              "top_level_open_input_keys": direct_top,
              "journalseed_open": result["JournalSeed"]}
    with open(os.path.join(HERE, "open_placeholders.json"), "w", encoding="utf-8") as f:
        json.dump({"report": report, "detail": result, "unique_locations": uniq_locs}, f, indent=1, sort_keys=True)
    print(json.dumps({"unique_open_locations": report["unique_open_locations"], "unique_by_kind": report["unique_by_kind"],
                      "journalseed_open": report["journalseed_open"], "top_level_open_input_keys": direct_top}, indent=1))


if __name__ == "__main__":
    main()
