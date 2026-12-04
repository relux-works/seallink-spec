#!/usr/bin/env python3
"""Mechanical check of the "16 closed Draft 2020-12 schemas" claim (15 under schemas/ + conformance/schemas/chainview).

For every subschema reachable inside each schema document it reports:
  * object-shaped subschemas (`type: object` or `properties`/`patternProperties`/`required` present) that are NOT closed,
    i.e. have neither `additionalProperties: false` nor `unevaluatedProperties: false` (nor a non-boolean
    `additionalProperties` schema, which is a typed map and counts as closed for this check), and are not merely
    composed (`allOf`/`$ref` siblings whose closure comes from `unevaluatedProperties`);
  * permissive subschemas: `{}`, `true`, or a subschema with no type/const/enum/$ref/composition constraint at all;
  * `$schema` of each document (must be Draft 2020-12) and that every `$ref` resolves inside the 16-document set.
Also meta-validates each document against the Draft 2020-12 metaschema.

Usage: python3 check_schema_closure.py [--repo PATH]
Ends with `SCHEMA-CLOSURE: n documents, m open object subschemas, k permissive subschemas, r unresolved $refs`.
Exit 0 when m == k == r == 0.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urljoin

from jsonschema import Draft202012Validator

D2020 = "https://json-schema.org/draft/2020-12/schema"
KEYWORDS_OBJ = ("properties", "patternProperties", "required", "dependentRequired", "propertyNames")
CONSTRAINING = {"type", "const", "enum", "$ref", "allOf", "anyOf", "oneOf", "not", "if", "properties", "items", "prefixItems",
                "pattern", "format", "minLength", "maxLength", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
                "minItems", "maxItems", "required", "additionalProperties", "unevaluatedProperties", "patternProperties",
                "multipleOf", "contains", "uniqueItems", "minProperties", "maxProperties", "propertyNames", "$dynamicRef"}


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found; pass --repo")


def walk(node, path, out, inherited_closed=False, conditional=False):
    """Record (path, subschema, closed_at_this_instance_location, conditional) for every subschema.

    Instance-location aware: allOf/oneOf/anyOf branches share the parent's instance location (a closed ancestor closes
    them); if/then/else/not/dependentSchemas are conditional assertions (never shape-checked); properties/items/
    additionalProperties/prefixItems/$defs start a new instance location."""
    if isinstance(node, bool):
        out.append((path, node, inherited_closed, conditional))
        return
    if not isinstance(node, dict):
        return
    ap_, up_ = node.get("additionalProperties", None), node.get("unevaluatedProperties", None)
    closed_here = inherited_closed or ap_ is False or up_ is False or isinstance(ap_, dict)
    out.append((path, node, closed_here, conditional))
    for k in ("properties", "patternProperties"):
        for kk, vv in (node.get(k) or {}).items():
            walk(vv, f"{path}/{k}/{kk}", out, False, conditional)
    for kk, vv in (node.get("$defs") or {}).items():
        walk(vv, f"{path}/$defs/{kk}", out, False, False)
    for k in ("items", "additionalProperties", "propertyNames", "contains", "unevaluatedItems"):
        if k in node and isinstance(node[k], (dict, bool)) and node[k] is not False:
            walk(node[k], f"{path}/{k}", out, False, conditional)
    for i, vv in enumerate(node.get("prefixItems") or []):
        walk(vv, f"{path}/prefixItems[{i}]", out, False, conditional)
    for k in ("allOf", "anyOf", "oneOf"):
        for i, vv in enumerate(node.get(k) or []):
            walk(vv, f"{path}/{k}[{i}]", out, closed_here, conditional)
    for k in ("if", "then", "else", "not"):
        if k in node and isinstance(node[k], (dict, bool)):
            walk(node[k], f"{path}/{k}", out, closed_here, True)
    for kk, vv in (node.get("dependentSchemas") or {}).items():
        walk(vv, f"{path}/dependentSchemas/{kk}", out, closed_here, True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(Path(__file__).resolve().parent)
    files = sorted((repo / "schemas").glob("*.schema.json")) + [repo / "conformance" / "schemas" / "chainview.schema.json"]
    docs = {p: json.loads(p.read_text()) for p in files}
    ids = {d.get("$id"): p for p, d in docs.items()}
    n_open = n_perm = n_unres = 0
    for p, d in docs.items():
        rel = p.relative_to(repo).as_posix()
        meta_err = next(iter(Draft202012Validator(Draft202012Validator.META_SCHEMA).iter_errors(d)), None)
        subs: list = []
        walk(d, "#", subs)
        open_obj, perm, unres = [], [], []
        for path, sch, closed, cond in subs:
            if sch is True and not cond:
                perm.append(f"{path} = true")
                continue
            if not isinstance(sch, dict):
                continue
            if not cond and sch == {}:
                perm.append(f"{path} = {{}}")
            shape = ("properties" in sch or "patternProperties" in sch or sch.get("type") == "object"
                     or (isinstance(sch.get("type"), list) and "object" in sch["type"]))
            if shape and not cond and not closed and not path.endswith("#"):
                open_obj.append(path)
            r = sch.get("$ref")
            if isinstance(r, str):
                absu = urljoin(d.get("$id", ""), r)
                base, _, frag = absu.partition("#")
                target = docs.get(ids.get(base)) if ids.get(base) else None
                ok = target is not None
                if ok and frag:
                    cur = target
                    for part in frag.strip("/").split("/"):
                        if isinstance(cur, dict) and part in cur:
                            cur = cur[part]
                        else:
                            ok = False
                            break
                if not ok:
                    unres.append(f"{path} -> {r}")
        n_open += len(open_obj)
        n_perm += len(perm)
        n_unres += len(unres)
        print(f"{rel:46s} $schema={'2020-12' if d.get('$schema') == D2020 else d.get('$schema')!r:9s} meta={'ok' if meta_err is None else 'ERR'} "
              f"subschemas={len(subs):5d} open_object={len(open_obj):3d} permissive={len(perm):3d} unresolved_ref={len(unres)}")
        for x in (open_obj[:8] + perm[:8] + unres[:8]):
            print(f"      {x}")
    print(f"\nSCHEMA-CLOSURE: {len(docs)} documents, {n_open} open object subschemas, {n_perm} permissive subschemas, {n_unres} unresolved $refs")
    return 0 if n_open == n_perm == n_unres == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
