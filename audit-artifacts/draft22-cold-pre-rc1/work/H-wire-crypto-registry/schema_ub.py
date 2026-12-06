# Copied read-only from draft.21 audit work/B-wire-maxima/schema_ub.py (generic, corpus-only); unchanged logic.
"""Sound-ish upper bound on Restricted-JCS byte size of any instance of a schema node.

Rules (over-approximating):
  * object: every property that appears anywhere in the node (properties, allOf/oneOf/anyOf/if/then/else
    branches, $ref-merged) is assumed present at its own maximum (max over its definitions);
    additionalProperties/patternProperties maps count maxProperties entries (unbounded -> inf);
  * array: maxItems * item UB (no maxItems -> inf);
  * string: const/enum exact; else max length from maxLength / regex max width; bytes per code point
    = 1 if the regex admits ASCII only, else 4 (UTF-8 astral; JCS escapes \\" \\\\ \\n are 2 bytes);
  * integer: digits of maximum (default 2^53-1); boolean 5.
Reports the JSON paths of unbounded leaves.
"""
import json
import math
import os
import re
import sys

try:
    import re._parser as sre_parse  # py3.11+
    import re._constants as sre_c
except ImportError:  # pragma: no cover
    import sre_parse
    import sre_constants as sre_c

INF = math.inf


def regex_info(p):
    """(max_len, ascii_only) for a pattern (anchored ^...$ expected)."""
    try:
        tree = sre_parse.parse(p)
    except Exception:
        return INF, False
    lo, hi = tree.getwidth()
    if hi >= sre_c.MAXREPEAT or hi > 10 ** 9:
        hi = INF
    ascii_only = [True]

    def walk(t):
        for op, av in t:
            if op is sre_c.LITERAL and av > 127:
                ascii_only[0] = False
            elif op is sre_c.NOT_LITERAL or op is sre_c.ANY:
                ascii_only[0] = False
            elif op is sre_c.IN:
                neg = any(o is sre_c.NEGATE for o, _ in av)
                if neg:
                    ascii_only[0] = False
                for o, a in av:
                    if o is sre_c.RANGE and a[1] > 127:
                        ascii_only[0] = False
                    elif o is sre_c.LITERAL and a > 127:
                        ascii_only[0] = False
                    elif o is sre_c.CATEGORY:
                        ascii_only[0] = False
            elif op is sre_c.CATEGORY:
                ascii_only[0] = False
            elif op in (sre_c.MAX_REPEAT, sre_c.MIN_REPEAT, getattr(sre_c, "POSSESSIVE_REPEAT", None)):
                walk(av[2])
            elif op is sre_c.SUBPATTERN:
                walk(av[-1])
            elif op is sre_c.BRANCH:
                for b in av[1]:
                    walk(b)
            elif op in (sre_c.ASSERT, sre_c.ASSERT_NOT):
                pass
    walk(tree)
    return hi, ascii_only[0]


class UB:
    def __init__(self, schemas):
        self.by_id = {s["$id"]: (fn, s) for fn, s in schemas.items()}
        self.by_fn = schemas
        self.unbounded = []
        self.overrides = {}

    def resolve(self, ref, base_fn):
        fn, _, frag = ref.partition("#")
        fn = os.path.basename(fn) if fn else base_fn
        node = self.by_fn[fn]
        for part in [p for p in frag.split("/") if p]:
            node = node[part.replace("~1", "/").replace("~0", "~")]
        return node, fn

    def collect(self, node, fn, seen=None):
        """Flatten a node: returns list of (node, fn) for itself and all applicator subschemas."""
        out = []
        stack = [(node, fn)]
        while stack:
            n, f = stack.pop()
            if not isinstance(n, dict):
                continue
            out.append((n, f))
            if "$ref" in n:
                r, rf = self.resolve(n["$ref"], f)
                stack.append((r, rf))
            for k in ("allOf", "oneOf", "anyOf"):
                for sub in n.get(k, []):
                    stack.append((sub, f))
            for k in ("then", "else"):
                if k in n:
                    stack.append((n[k], f))
        return out

    def ub(self, node, fn, path="$", depth=0):
        if depth > 60:
            return INF
        if path in self.overrides:
            return self.overrides[path]
        parts = self.collect(node, fn)
        consts = [p for p, _ in parts if "const" in p]
        if consts:
            return max(len(json.dumps(p["const"], ensure_ascii=False, separators=(",", ":")).encode()) for p in consts)
        enums = [p for p, _ in parts if "enum" in p]
        if enums:
            return max(len(json.dumps(v, ensure_ascii=False).encode()) for p in enums for v in p["enum"])
        types = set()
        for p, _ in parts:
            t = p.get("type")
            if isinstance(t, str):
                types.add(t)
            elif isinstance(t, list):
                types.update(t)
        has_props = any("properties" in p or "additionalProperties" in p or "required" in p for p, _ in parts)
        has_items = any("items" in p or "maxItems" in p or "prefixItems" in p for p, _ in parts)
        if "object" in types or (not types and has_props):
            return self.ub_object(parts, path, depth)
        if "array" in types or (not types and has_items):
            return self.ub_array(parts, path, depth)
        if "string" in types:
            return self.ub_string(parts, path)
        if "integer" in types:
            mx = min([p.get("maximum", 9007199254740991) for p, _ in parts] + [9007199254740991])
            return len(str(int(mx)))
        if "boolean" in types:
            return 5
        if not types and any("pattern" in p or "maxLength" in p for p, _ in parts):
            return self.ub_string(parts, path)
        self.unbounded.append((path, "untyped"))
        return INF

    def ub_string(self, parts, path):
        maxlen = INF
        ascii_only = False
        for p, _ in parts:
            if "maxLength" in p:
                maxlen = min(maxlen, p["maxLength"])
            if "pattern" in p:
                hi, asc = regex_info(p["pattern"])
                maxlen = min(maxlen, hi)
                ascii_only = ascii_only or asc
        if maxlen == INF:
            self.unbounded.append((path, "string"))
            return INF
        # JCS: ascii worst case is 2 bytes for '"' or '\\' or '\n' escapes if allowed by pattern; assume 2
        per = 2 if ascii_only else 4
        return 2 + per * maxlen

    def ub_array(self, parts, path, depth):
        maxitems = INF
        item_nodes = []
        for p, f in parts:
            if "maxItems" in p:
                maxitems = min(maxitems, p["maxItems"])
            if "items" in p and isinstance(p["items"], dict):
                item_nodes.append((p["items"], f))
        if maxitems == INF:
            self.unbounded.append((path, "array"))
            return INF
        if maxitems == 0:
            return 2
        if not item_nodes:
            self.unbounded.append((path + "[]", "array-items-untyped"))
            return INF
        iu = max(self.ub(n, f, path + "[]", depth + 1) for n, f in item_nodes)
        return 2 + maxitems * iu + (maxitems - 1)

    def ub_object(self, parts, path, depth):
        props = {}
        addl = []
        maxprops = INF
        for p, f in parts:
            for k, v in p.get("properties", {}).items():
                props.setdefault(k, []).append((v, f))
            ap = p.get("additionalProperties")
            if isinstance(ap, dict):
                addl.append((ap, f, p.get("propertyNames"), p))
            if "maxProperties" in p:
                maxprops = min(maxprops, p["maxProperties"])
        total = 2
        n = 0
        for k, defs in props.items():
            vals = []
            for v, f in defs:
                if v is False:
                    continue
                if v is True or v == {}:
                    continue
                vals.append(self.ub(v, f, path + "." + k, depth + 1))
            if not vals:
                continue
            v = max(vals)
            total += len(json.dumps(k).encode()) + 1 + v
            n += 1
        if addl:
            if maxprops == INF:
                self.unbounded.append((path + ".*", "map"))
                return INF
            best = 0
            for ap, f, pn, p in addl:
                kub = INF
                if pn:
                    pnn = pn if "$ref" not in pn else self.resolve(pn["$ref"], f)[0]
                    kub = self.ub_string([(pnn, f)], path + ".<key>")
                else:
                    self.unbounded.append((path + ".<key>", "map-key"))
                vub = self.ub(ap, f, path + ".*", depth + 1)
                best = max(best, kub + 1 + vub)
            total += maxprops * best
            n += maxprops
        total += max(0, n - 1)
        return total


def load_schemas(repo):
    out = {}
    for fn in sorted(os.listdir(os.path.join(repo, "schemas"))):
        if fn.endswith(".schema.json"):
            with open(os.path.join(repo, "schemas", fn), encoding="utf-8") as f:
                out[fn] = json.load(f)
    return out
