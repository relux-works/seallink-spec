#!/usr/bin/env python3
"""Check (slice H, task 1): 41-file version labels, root $id, offline $ref resolution, registry schema targets.

- every Markdown corpus file carries exactly one `- **Version:** `<RELEASE>``; RUNNERS.md line 1 tag;
- every registry/*.json "version" == 1.0.0-draft.22;
- every schema root "$id" == https://seallink.org/releases/v1.0.0-draft.22/<corpus path>;
- every "$ref" in the 17 schemas resolves OFFLINE to a corpus schema + valid JSON pointer / $anchor;
- every registry/object-types.json "schema" target and every vectors/*.json "schema" pointer resolves;
- stale release labels (draft.N != 22) anywhere in the 41 files are listed.
RESULT: CONFIRMED iff any defect is found (prints each).
"""
import json
import os
import re
import sys
from urllib.parse import urljoin, urldefrag, unquote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import (CORPUS, MD_FILES, REGISTRIES, ALL_SCHEMAS, VECTOR_FILES, RELEASE, ID_PREFIX, read_text,
                  load_json, schema_docs, OBJECT_TYPES, LOGDIR, write_json, result, line_of)

defects, clean = [], []

# ---- 1. Markdown version labels
for rel in MD_FILES:
    t = read_text(rel)
    labels = re.findall(r"^- \*\*Version:\*\* `([^`]*)`", t, re.M)
    if labels != [RELEASE]:
        defects.append(f"{rel}: Version labels {labels}")
    else:
        clean.append(f"{rel}: Version `{RELEASE}`")
r1 = read_text("vectors/RUNNERS.md").split("\n", 1)[0]
if f"`v{RELEASE}`" not in r1:
    defects.append(f"vectors/RUNNERS.md:1 tag line {r1!r}")
else:
    clean.append("vectors/RUNNERS.md:1 tag")

# ---- 2. registry versions
for rel in REGISTRIES:
    v = load_json(rel).get("version")
    (clean if v == RELEASE else defects).append(f"{rel}: version {v}")

# ---- 3. schema $id
docs = schema_docs()
by_id = {}
for rel, d in docs.items():
    want = ID_PREFIX + rel
    (clean if d.get("$id") == want else defects).append(f"{rel}: $id {d.get('$id')}")
    by_id[d["$id"]] = (rel, d)
if len(docs) != 17:
    defects.append(f"schema count {len(docs)} != 17")


# ---- 4. $ref resolution
def walk(node, base, path, out, anchors):
    if isinstance(node, dict):
        if "$id" in node and path:
            base = urljoin(base, node["$id"])
            out.append(("nested-$id", path, node["$id"], base))
        if "$anchor" in node:
            anchors.add((base, node["$anchor"]))
        for k, v in node.items():
            if k == "$ref" and isinstance(v, str):
                out.append(("ref", path, v, base))
            elif k in ("enum", "const", "examples", "default"):
                continue
            else:
                walk(v, base, path + [k], out, anchors)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, base, path + [i], out, anchors)


def resolve_pointer(doc, frag):
    if frag == "":
        return True, doc
    if not frag.startswith("/"):
        return False, None
    cur = doc
    for tok in frag[1:].split("/"):
        tok = unquote(tok).replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and tok in cur:
            cur = cur[tok]
        elif isinstance(cur, list) and tok.isdigit() and int(tok) < len(cur):
            cur = cur[int(tok)]
        else:
            return False, None
    return True, cur


nrefs = 0
ref_kinds = {}
all_anchors = set()
items = []
for rel, d in docs.items():
    out = []
    walk(d, d["$id"], [], out, all_anchors)
    items.append((rel, out))
for rel, out in items:
    for kind, path, ref, base in out:
        if kind == "nested-$id":
            defects.append(f"{rel}: nested $id at {path}: {ref}")
            continue
        nrefs += 1
        absu = urljoin(base, ref)
        docu, frag = urldefrag(absu)
        style = "absolute" if re.match(r"^[a-z]+://", ref) else ("local" if ref.startswith("#") else "relative")
        ref_kinds.setdefault(rel, {}).setdefault(style, 0)
        ref_kinds[rel][style] += 1
        if docu not in by_id:
            defects.append(f"{rel}: $ref {ref!r} at {'/'.join(map(str, path))} -> {docu} NOT in corpus")
            continue
        tdoc = by_id[docu][1]
        if frag and not frag.startswith("/"):
            if (docu, frag) not in all_anchors:
                defects.append(f"{rel}: $ref {ref!r} anchor not found")
            continue
        ok, _ = resolve_pointer(tdoc, frag)
        if not ok:
            defects.append(f"{rel}: $ref {ref!r} at {'/'.join(map(str, path))} -> pointer {frag!r} unresolved in {by_id[docu][0]}")
        if style == "absolute" and not ref.startswith(ID_PREFIX):
            defects.append(f"{rel}: absolute $ref with foreign release prefix {ref!r}")
clean.append(f"{nrefs} $ref resolved offline across {len(docs)} schemas; styles={ref_kinds}")

# ---- 5. registry object-types schema targets + vectors schema pointers
for t, e in OBJECT_TYPES.items():
    p, _, frag = e["schema"].partition("#")
    if p not in docs:
        defects.append(f"object-types {t}: schema file {p} not a corpus schema")
        continue
    ok, node = resolve_pointer(docs[p], frag)
    if not ok:
        defects.append(f"object-types {t}: pointer {e['schema']} unresolved")
nvec = 0
for vf in VECTOR_FILES:
    if vf.endswith("security-conformance.json"):
        continue  # 74 MB; covered by other slices
    def vwalk(n, path):
        global nvec
        if isinstance(n, dict):
            for k, v in n.items():
                if k == "schema" and isinstance(v, str) and ".schema.json" in v:
                    p, _, frag = v.partition("#")
                    nvec += 1
                    if p not in docs:
                        defects.append(f"{vf}: schema ref {v} at {path} -> file not in corpus")
                    elif not resolve_pointer(docs[p], frag)[0]:
                        defects.append(f"{vf}: schema ref {v} at {path} -> pointer unresolved")
                else:
                    vwalk(v, path + [k])
        elif isinstance(n, list):
            for i, v in enumerate(n):
                vwalk(v, path + [i])
    vwalk(load_json(vf), [])
clean.append(f"{nvec} vectors schema pointers resolved (excluding security-conformance.json)")

# ---- 6. stale release labels inside the 41 files
stale = []
for rel in CORPUS:
    t = read_text(rel)
    for m in re.finditer(r"(?:1\.0\.0-|v1\.0\.0-)?draft\.(\d+)", t):
        if m.group(1) != RELEASE.rsplit(".", 1)[1]:
            ctx = t[max(0, m.start() - 60): m.end() + 40].replace("\n", " ")
            stale.append({"file": rel, "line": line_of(t, m.start()), "label": m.group(0), "ctx": ctx})
write_json(os.path.join(LOGDIR, "versions_ids_refs.json"), {"defects": defects, "clean": clean, "stale_labels": stale})
for c in clean:
    print("OK  ", c)
for dfx in defects:
    print("BAD ", dfx)
print(f"stale draft.N (N != current) mentions in the 41 files: {len(stale)} (historical references; see logs/versions_ids_refs.json)")
result(bool(defects), f"{len(defects)} version/$id/$ref defect(s)" if defects else
       f"41/41 labels, 17/17 $id, {nrefs}/{nrefs} $ref offline-resolvable")
