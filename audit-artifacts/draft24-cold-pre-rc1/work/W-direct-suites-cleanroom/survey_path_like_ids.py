#!/usr/bin/env python3
"""Slice W task 2b: compare the draft.24 ReleaseRecord.product_id dot-segment ban with every other path-like string in
the 17 schemas.  For each string-typed property whose name suggests a path/identifier hierarchy, report whether the schema
accepts '.', '..', 'a/../b', 'a/./b', '../x', 'x/..', '%2e%2e', backslash and ':' (NTFS ADS) segments.
Schema-only (third-party jsonschema), no implementation code.
"""
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wcl_wire as W  # noqa: E402
from jsonschema import Draft202012Validator  # noqa: E402

NAME_HINT = re.compile(r"(path|prefix|product|folder|resource|file|dir|key$|_id$|^id$|label|target|section|kind|action|uri|url|name$)", re.I)
PROBES = {"dot": ".", "dotdot": "..", "a/../b": "a/../b", "a/./b": "a/./b", "../x": "../x", "x/..": "x/..",
          "pct": "a/%2e%2e/b", "backslash": "a\\..\\b", "ntfs": "a/b:stream", "ok": "org.example/app"}


def resolve(schema_file, node, reg_id):
    return node


def iter_props(schema_path, node, ptr, out):
    if isinstance(node, dict):
        props = node.get("properties")
        if isinstance(props, dict):
            for k, v in props.items():
                out.append((schema_path, ptr + "/properties/" + k, k, v))
        for k, v in node.items():
            iter_props(schema_path, v, ptr + "/" + k, out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            iter_props(schema_path, v, ptr + "/" + str(i), out)


def main():
    out = []
    files = sorted(glob.glob("schemas/*.schema.json")) + sorted(glob.glob("conformance/schemas/*.schema.json"))
    for f in files:
        s = json.load(open(f, encoding="utf-8"))
        iter_props(f, s, "#", out)
    reg = W.schema_registry()
    rows = []
    for f, ptr, name, sub in out:
        if not NAME_HINT.search(name) or f.endswith("runner-contract.schema.json"):
            continue
        sid = W._IDS[f]
        v = Draft202012Validator({"$ref": sid + ptr}, registry=reg)
        acc = {}
        try:
            for pk, pv in PROBES.items():
                acc[pk] = v.is_valid(pv)
        except Exception as e:  # unresolvable pointer (e.g. inside oneOf with $defs) -> skip
            continue
        if not acc.get("ok") and not any(acc.get(k) for k in ("dotdot", "a/../b", "../x")):
            continue  # not a free-form hierarchical string at all
        if any(acc[k] for k in ("dot", "dotdot", "a/../b", "a/./b", "../x", "x/..")):
            rows.append((f, ptr, name, acc))
    seen = set()
    for f, ptr, name, acc in rows:
        key = (f, name, tuple(sorted(acc.items())))
        if key in seen:
            continue
        seen.add(key)
        print("%-40s %-38s %-90s %s" % (f.split("/")[-1], name, ptr[:90],
                                         " ".join(k for k, ok in acc.items() if ok and k != "ok")))
    v = W.validator_for("schemas/log.schema.json#/$defs/ReleaseRecord")
    pid = json.load(open("schemas/log.schema.json"))["$defs"]["ReleaseRecord"]
    print("\nReleaseRecord.product_id probes (accepted):",
          [p for p in ("org.example/app", "org.example/./app", "org.example/../app", "a/..", "../a", "a..b/c", "a/.x")
           if re.fullmatch(r"^[a-z0-9._-]+/[a-z0-9._-]+(/[a-z0-9._-]+)*$", p)
           and not re.search(r"(^|/)\.{1,2}(/|$)", p)])


if __name__ == "__main__":
    main()
